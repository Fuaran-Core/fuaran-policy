// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

import {
  contentHash,
  normalizeDocument,
  parseCanonicalInteger,
  previewDigest,
  sortUniqueOrdinal,
} from "./codec.ts";
import type {
  ActionPolicy,
  ApprovalGrantPresentation,
  DestinationPattern,
  EffectCeiling,
  EgressPolicy,
  EntityRef,
  JVal,
  PolicyClause,
  PolicyDocument,
  PolicyEvaluation,
  PolicyRequest,
  PolicyVerdict,
  PrincipalCeiling,
  RequestContext,
  RequestDestination,
  Result,
  WindowCounter,
} from "./types.ts";
import {
  denyVerdict,
  EGRESS_ANY_ACTION,
  EMPTY_WINDOW_COUNTER,
  err,
  joinVerdict,
  MAX_INT32,
  MAX_INT64,
  normalizeHost,
  ok,
  POLICY_HASH_PREFIX,
} from "./types.ts";

interface ParsedArguments {
  readonly scalars: ReadonlyMap<string, string>;
  readonly uncheckable: ReadonlySet<string>;
}

function readScalar(v: JVal): string | undefined {
  switch (v.kind) {
    case "str":
      return v.value;
    case "int":
      return v.value.toString(10);
    case "float":
      if (
        Number.isFinite(v.value) &&
        v.value >= -9007199254740991 &&
        v.value <= 9007199254740991 &&
        Math.floor(v.value) === v.value
      ) {
        return BigInt(v.value).toString(10);
      }
      return undefined;
    case "bool":
    case "arr":
    case "obj":
      return undefined;
  }
}

function parseArguments(args: JVal): Result<ParsedArguments, PolicyVerdict> {
  if (args.kind !== "obj") {
    return err(
      denyVerdict("arguments-not-object", "Request context.arguments must be a JSON object."),
    );
  }
  const scalars = new Map<string, string>();
  const uncheckable = new Set<string>();
  for (const [k, v] of args.fields) {
    if (scalars.has(k) || uncheckable.has(k)) {
      return err(
        denyVerdict(
          "arguments-malformed",
          "Request context.arguments contains a duplicate argument name.",
        ),
      );
    }
    const s = readScalar(v);
    if (s !== undefined) scalars.set(k, s);
    else uncheckable.add(k);
  }
  return ok({ scalars, uncheckable });
}

export function underPrefix(prefix: string, value: string): boolean {
  if (prefix.length === 0) return false;
  const isSep = (c: string): boolean => c === "/" || c === "\\";
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) === 0) return false;
    if (i + 1 < value.length && isSep(value[i]) && isSep(value[i + 1])) return false;
  }
  const segments = value.split(/[/\\]/);
  if (segments.some((seg) => seg === "..")) return false;
  if (value.length < prefix.length || !value.startsWith(prefix)) return false;
  return (
    prefix[prefix.length - 1] === "/" ||
    value.length === prefix.length ||
    value[prefix.length] === "/"
  );
}

function destinationMatchesPattern(pattern: DestinationPattern, dest: RequestDestination): boolean {
  if (pattern.$type === "local" && dest.$type === "local") return true;
  if (pattern.$type === "remote" && dest.$type === "remote") {
    return normalizeHost(dest.host) !== "";
  }
  if (pattern.$type === "exactHost" && dest.$type === "remote") {
    const ne = normalizeHost(pattern.host);
    const nh = normalizeHost(dest.host);
    return ne !== "" && nh === ne;
  }
  if (pattern.$type === "hostSuffix" && dest.$type === "remote") {
    const ns = normalizeHost(pattern.suffix);
    const nh = normalizeHost(dest.host);
    return ns !== "" && (nh === ns || nh.endsWith(`.${ns}`));
  }
  return false;
}

export function withinWindow(since: bigint, windowTicks: number, now: bigint): boolean {
  const w = BigInt(windowTicks);
  if (now < since) return true;
  if (since <= MAX_INT64 - w) return now < since + w;
  return true;
}

function saturatingAddNonNegative(a: bigint, b: bigint): bigint {
  return a > MAX_INT64 - b ? MAX_INT64 : a + b;
}

type CeilingDecision =
  | { readonly kind: "allow" }
  | { readonly kind: "needsApproval" }
  | { readonly kind: "deny"; readonly verdict: PolicyVerdict };

function joinCeiling(left: CeilingDecision, right: CeilingDecision): CeilingDecision {
  if (left.kind === "deny") return left;
  if (right.kind === "deny") return right;
  if (left.kind === "needsApproval" || right.kind === "needsApproval") {
    return { kind: "needsApproval" };
  }
  return { kind: "allow" };
}

function evaluateCeiling(
  label: string,
  ceiling: EffectCeiling,
  requireApprovalClasses: readonly string[],
  effectiveClasses: readonly string[],
): CeilingDecision {
  if (ceiling.$type === "bounded") {
    const allowedSet = new Set(ceiling.classes);
    const firstExceeding = effectiveClasses.find((c) => !allowedSet.has(c));
    if (firstExceeding !== undefined) {
      return {
        kind: "deny",
        verdict: denyVerdict(
          "class-outside-ceiling",
          `Effect class '${firstExceeding}' exceeds the ${label} ceiling.`,
          ceiling.classes,
        ),
      };
    }
  }
  const approvalSet = new Set(requireApprovalClasses);
  if (effectiveClasses.some((c) => approvalSet.has(c))) {
    return { kind: "needsApproval" };
  }
  return { kind: "allow" };
}

function matchesPrincipal(entity: EntityRef, pc: PrincipalCeiling): boolean {
  return (
    pc.principalType === entity.entityType &&
    (pc.principalId === undefined || pc.principalId === entity.id)
  );
}

function entitiesEqual(a: EntityRef, b: EntityRef): boolean {
  return a.entityType === b.entityType && a.id === b.id;
}

function checkEgress(
  egress: EgressPolicy,
  actionId: string,
  dest: RequestDestination,
): PolicyVerdict | undefined {
  switch (dest.$type) {
    case "absent":
      return undefined;
    case "rejected":
      return denyVerdict(
        "destination-unparseable",
        "Destination could not be parsed or failed the scheme floor.",
      );
    case "local":
      return egress.allowLocal
        ? undefined
        : denyVerdict(
            "destination-local-refused",
            `Action '${actionId}' is not permitted to target a local destination.`,
          );
    case "nonNetwork":
      return egress.allowNonNetwork
        ? undefined
        : denyVerdict(
            "destination-scheme-refused",
            `Action '${actionId}' is not permitted to target a non-network URI scheme.`,
          );
    case "remote": {
      const normHost = normalizeHost(dest.host);
      if (normHost === "") {
        return denyVerdict(
          "destination-unparseable",
          "Remote destination carries an empty hostname.",
        );
      }
      if (egress.allowAnyOrigin) return undefined;
      const normalizedRemote: RequestDestination = { $type: "remote", host: normHost };
      const permitted = egress.rules.some(
        (r) =>
          (r.actions.includes(actionId) || r.actions.includes(EGRESS_ANY_ACTION)) &&
          destinationMatchesPattern(r.origin, normalizedRemote),
      );
      return permitted
        ? undefined
        : denyVerdict(
            "destination-host-refused",
            `Action '${actionId}' is not permitted to reach the requested remote host.`,
          );
    }
  }
}

function evaluateClause(
  args: ParsedArguments,
  ctx: RequestContext,
  counters: Map<string, WindowCounter>,
  clause: PolicyClause,
): PolicyVerdict | undefined {
  switch (clause.$type) {
    case "label":
      return undefined;
    case "byteCeiling":
      if (clause.maxBytes < 0) {
        return denyVerdict("clause-invalid", "Declared byteCeiling maxBytes cannot be negative.");
      }
      return ctx.payloadBytes <= clause.maxBytes
        ? undefined
        : denyVerdict(
            "payload-over-ceiling",
            `Request payload exceeds declared byte ceiling of ${clause.maxBytes} bytes.`,
          );
    case "required":
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Required argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      return args.scalars.has(clause.argument)
        ? undefined
        : denyVerdict("argument-required", `Required argument '${clause.argument}' is missing.`);
    case "allowList": {
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Constrained argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      const v = args.scalars.get(clause.argument);
      if (v === undefined || clause.permitted.includes(v)) return undefined;
      return denyVerdict(
        "argument-not-allowed",
        `Argument '${clause.argument}' is outside its declared allowList.`,
        clause.permitted,
      );
    }
    case "denyList": {
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Constrained argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      const v = args.scalars.get(clause.argument);
      if (v === undefined || !clause.refused.includes(v)) return undefined;
      return denyVerdict(
        "argument-not-allowed",
        `Argument '${clause.argument}' matched a refused entry in its declared denyList.`,
      );
    }
    case "allowPrefix": {
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Constrained argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      const v = args.scalars.get(clause.argument);
      if (v === undefined || clause.prefixes.some((p) => underPrefix(p, v))) return undefined;
      return denyVerdict(
        "argument-not-allowed",
        `Argument '${clause.argument}' is not strictly under any declared path prefix.`,
        clause.prefixes,
      );
    }
    case "atMost": {
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Constrained integer argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      const text = args.scalars.get(clause.argument);
      if (text === undefined) return undefined;
      const n = parseCanonicalInteger(text);
      if (n === undefined) {
        return denyVerdict(
          "argument-not-integer",
          `Argument '${clause.argument}' is not a canonical base-10 integer.`,
        );
      }
      return n <= clause.limit
        ? undefined
        : denyVerdict(
            "integer-above-maximum",
            `Argument '${clause.argument}' exceeds declared maximum ${clause.limit}.`,
          );
    }
    case "atLeast": {
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Constrained integer argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      const text = args.scalars.get(clause.argument);
      if (text === undefined) return undefined;
      const n = parseCanonicalInteger(text);
      if (n === undefined) {
        return denyVerdict(
          "argument-not-integer",
          `Argument '${clause.argument}' is not a canonical base-10 integer.`,
        );
      }
      return n >= clause.limit
        ? undefined
        : denyVerdict(
            "integer-below-minimum",
            `Argument '${clause.argument}' is below declared minimum ${clause.limit}.`,
          );
    }
    case "destination":
      if (ctx.destination.$type === "rejected") {
        return denyVerdict(
          "destination-unparseable",
          "Destination could not be parsed or failed the scheme floor.",
        );
      }
      if (ctx.destination.$type === "absent") {
        return denyVerdict(
          "destination-required",
          "Action declares a destination constraint, but the request carries no destination.",
        );
      }
      if (ctx.destination.$type === "nonNetwork") {
        return denyVerdict(
          "destination-not-allowed",
          "Action destination constraint does not admit non-network URI schemes.",
        );
      }
      return clause.allowed.some((p) => destinationMatchesPattern(p, ctx.destination))
        ? undefined
        : denyVerdict(
            "destination-not-allowed",
            "Request destination does not match any allowed destination pattern on this action.",
          );
    case "minDwell": {
      if (clause.minTicks <= 0) {
        return denyVerdict(
          "window-invalid",
          `Clause '${clause.clauseId}' declares a non-positive minDwell.`,
        );
      }
      if (ctx.now === undefined) {
        return denyVerdict(
          "window-no-clock",
          `Windowed clause '${clause.clauseId}' cannot be judged without context.now.`,
        );
      }
      const current = counters.get(clause.clauseId) ?? EMPTY_WINDOW_COUNTER;
      if (current.lastAt !== undefined && withinWindow(current.lastAt, clause.minTicks, ctx.now)) {
        return denyVerdict(
          "within-dwell",
          `Clause '${clause.clauseId}' requires a minimum dwell of ${clause.minTicks} ticks.`,
        );
      }
      counters.set(clause.clauseId, { ...current, lastAt: ctx.now });
      return undefined;
    }
    case "countPerWindow": {
      if (clause.windowTicks <= 0 || clause.maxCount < 0) {
        return denyVerdict(
          "window-invalid",
          `Clause '${clause.clauseId}' declares invalid countPerWindow bounds.`,
        );
      }
      if (ctx.now === undefined) {
        return denyVerdict(
          "window-no-clock",
          `Windowed clause '${clause.clauseId}' cannot be judged without context.now.`,
        );
      }
      const current = counters.get(clause.clauseId) ?? EMPTY_WINDOW_COUNTER;
      const inWin =
        current.count > 0 && withinWindow(current.since, clause.windowTicks, ctx.now);
      const since = inWin ? current.since : ctx.now;
      const activeCount = inWin ? current.count : 0;
      if (BigInt(activeCount) + 1n > BigInt(clause.maxCount)) {
        return denyVerdict(
          "count-over-window",
          `Clause '${clause.clauseId}' allows at most ${clause.maxCount} admissions per ${clause.windowTicks} ticks.`,
        );
      }
      const nextCount =
        BigInt(activeCount) >= MAX_INT32 ? Number(MAX_INT32) : activeCount + 1;
      counters.set(clause.clauseId, {
        ...current,
        since,
        count: nextCount,
        lastAt: ctx.now,
      });
      return undefined;
    }
    case "quantityPerWindow": {
      if (clause.windowTicks <= 0 || clause.maxQuantity < 0n) {
        return denyVerdict(
          "window-invalid",
          `Clause '${clause.clauseId}' declares invalid quantityPerWindow bounds.`,
        );
      }
      if (args.uncheckable.has(clause.argument)) {
        return denyVerdict(
          "argument-type-unexpected",
          `Quantity argument '${clause.argument}' has an uncheckable JSON value type.`,
        );
      }
      let qty = 0n;
      const text = args.scalars.get(clause.argument);
      if (text !== undefined) {
        const parsed = parseCanonicalInteger(text);
        if (parsed === undefined || parsed < 0n) {
          return denyVerdict(
            "quantity-invalid",
            `Quantity argument '${clause.argument}' must be a non-negative canonical base-10 integer.`,
          );
        }
        qty = parsed;
      }
      if (ctx.now === undefined) {
        return denyVerdict(
          "window-no-clock",
          `Windowed clause '${clause.clauseId}' cannot be judged without context.now.`,
        );
      }
      const current = counters.get(clause.clauseId) ?? EMPTY_WINDOW_COUNTER;
      const inWin =
        current.quantity > 0n &&
        withinWindow(current.quantitySince, clause.windowTicks, ctx.now);
      const qSince = inWin ? current.quantitySince : ctx.now;
      const activeSum = inWin ? current.quantity : 0n;
      if (activeSum > clause.maxQuantity || qty > clause.maxQuantity - activeSum) {
        return denyVerdict(
          "quantity-over-window",
          `Clause '${clause.clauseId}' allows at most ${clause.maxQuantity} of '${clause.argument}' per ${clause.windowTicks} ticks.`,
        );
      }
      counters.set(clause.clauseId, {
        ...current,
        quantitySince: qSince,
        quantity: saturatingAddNonNegative(activeSum, qty),
        lastAt: ctx.now,
      });
      return undefined;
    }
  }
}

function validateGrant(
  policyHash: string,
  expectedDigest: string,
  request: PolicyRequest,
  grant: ApprovalGrantPresentation,
): PolicyVerdict | undefined {
  if (grant.grantId.length === 0) {
    return denyVerdict("grant-id-empty", "Presented approval grant carries an empty grantId.");
  }
  if (request.consumedGrantIds.has(grant.grantId)) {
    return denyVerdict(
      "grant-replayed",
      "Presented single-use approval grant has already been consumed.",
    );
  }
  if (grant.previewDigest !== expectedDigest) {
    return denyVerdict(
      "grant-digest-mismatch",
      "Presented approval grant previewDigest does not match this request.",
    );
  }
  if (grant.policyHash !== undefined && grant.policyHash !== policyHash) {
    return denyVerdict(
      "grant-policy-mismatch",
      "Presented approval grant was issued against a different policyHash.",
    );
  }
  if (
    grant.approver !== undefined &&
    (entitiesEqual(grant.approver, request.principal) ||
      (request.context.programAuthor !== undefined &&
        entitiesEqual(grant.approver, request.context.programAuthor)))
  ) {
    return denyVerdict(
      "grant-self-approval",
      "Request principal or program author cannot self-approve a restricted action.",
    );
  }
  if (grant.expiresAt !== undefined) {
    if (request.context.now === undefined || request.context.now > grant.expiresAt) {
      return denyVerdict("grant-expired", "Presented approval grant has expired.");
    }
  }
  return undefined;
}

export function evaluateWithCounters(
  policy: PolicyDocument,
  request: PolicyRequest,
): PolicyEvaluation {
  const fallbackHash = POLICY_HASH_PREFIX + "0".repeat(64);
  const unchanged = (hash: string, verdict: PolicyVerdict): PolicyEvaluation => ({
    verdict,
    updatedCounters: request.windowCounters,
    policyHash: hash,
  });

  const normRes = normalizeDocument(policy);
  if (!normRes.ok) {
    return unchanged(
      fallbackHash,
      denyVerdict("policy-invalid", `Invalid policy document: ${normRes.error}`),
    );
  }
  const normPolicy = normRes.value;
  const hashRes = contentHash(normPolicy);
  if (!hashRes.ok) {
    return unchanged(fallbackHash, denyVerdict("policy-unencodable", hashRes.error));
  }
  const policyHash = hashRes.value;

  if (request.principal.entityType === "" || request.principal.id === "") {
    return unchanged(
      policyHash,
      denyVerdict("principal-invalid", "Request principal must be non-empty."),
    );
  }
  if (request.action.id === "") {
    return unchanged(
      policyHash,
      denyVerdict("action-invalid", "Request action.id must be non-empty."),
    );
  }
  if (request.resource.entityType === "" || request.resource.id === "") {
    return unchanged(
      policyHash,
      denyVerdict("resource-invalid", "Request resource must be non-empty."),
    );
  }
  if (request.context.payloadBytes < 0) {
    return unchanged(
      policyHash,
      denyVerdict("payload-bytes-invalid", "Request context.payloadBytes cannot be negative."),
    );
  }
  for (const [, c] of request.windowCounters) {
    if (c.count < 0 || c.quantity < 0n) {
      return unchanged(
        policyHash,
        denyVerdict(
          "window-counter-invalid",
          "Window counter carries a negative count or negative cumulative quantity.",
        ),
      );
    }
  }

  const parsedArgsRes = parseArguments(request.context.arguments);
  if (!parsedArgsRes.ok) return unchanged(policyHash, parsedArgsRes.error);
  const parsedArgs = parsedArgsRes.value;

  const declaredAction: ActionPolicy | undefined = normPolicy.actions.find(
    (a) => a.actionId === request.action.id,
  );
  if (declaredAction === undefined && !normPolicy.permitUndeclared) {
    return unchanged(
      policyHash,
      denyVerdict(
        "undeclared-action",
        `Action '${request.action.id}' is not declared in policy '${normPolicy.policyId}'.`,
        normPolicy.actions.map((a) => a.actionId),
      ),
    );
  }

  const effectiveClasses =
    declaredAction !== undefined
      ? sortUniqueOrdinal([...request.action.classes, ...declaredAction.classes])
      : sortUniqueOrdinal(request.action.classes);

  const decisions: CeilingDecision[] = [
    evaluateCeiling(
      "host",
      normPolicy.hostCeiling,
      normPolicy.requireApprovalClasses,
      effectiveClasses,
    ),
    ...normPolicy.principalCeilings
      .filter((pc) => matchesPrincipal(request.principal, pc))
      .map((pc) =>
        evaluateCeiling(
          `principal '${pc.principalType}'`,
          pc.ceiling,
          pc.requireApprovalClasses,
          effectiveClasses,
        ),
      ),
    ...(request.context.programAuthor !== undefined
      ? normPolicy.principalCeilings
          .filter((pc) => matchesPrincipal(request.context.programAuthor!, pc))
          .map((pc) =>
            evaluateCeiling(
              `program author '${pc.principalType}'`,
              pc.ceiling,
              pc.requireApprovalClasses,
              effectiveClasses,
            ),
          )
      : []),
    declaredAction !== undefined && declaredAction.requireApproval
      ? { kind: "needsApproval" }
      : { kind: "allow" },
  ];

  const combinedCeiling = decisions.reduce<CeilingDecision>(joinCeiling, { kind: "allow" });
  if (combinedCeiling.kind === "deny") return unchanged(policyHash, combinedCeiling.verdict);
  const requiresApproval = combinedCeiling.kind === "needsApproval";

  const egressDeny = checkEgress(
    normPolicy.egress,
    request.action.id,
    request.context.destination,
  );
  if (egressDeny !== undefined) return unchanged(policyHash, egressDeny);

  const nextCounters = new Map<string, WindowCounter>(request.windowCounters);
  const clauses = declaredAction !== undefined ? declaredAction.clauses : [];
  for (const clause of clauses) {
    const deny = evaluateClause(parsedArgs, request.context, nextCounters, clause);
    if (deny !== undefined) return unchanged(policyHash, deny);
  }

  const digestRes = previewDigest(policyHash, effectiveClasses, request);
  if (!digestRes.ok) {
    return unchanged(
      policyHash,
      denyVerdict("request-unencodable", `Request cannot be canonically digested: ${digestRes.error}`),
    );
  }

  if (request.grant !== undefined) {
    const grantDeny = validateGrant(policyHash, digestRes.value, request, request.grant);
    if (grantDeny !== undefined) return unchanged(policyHash, grantDeny);
    return {
      verdict: { $type: "allow" },
      updatedCounters: nextCounters,
      policyHash,
    };
  }

  if (requiresApproval) {
    return unchanged(policyHash, { $type: "needsApproval", previewDigest: digestRes.value });
  }

  return {
    verdict: { $type: "allow" },
    updatedCounters: nextCounters,
    policyHash,
  };
}

export function evaluate(policy: PolicyDocument, request: PolicyRequest): PolicyVerdict {
  return evaluateWithCounters(policy, request).verdict;
}

export function composeSecondaryEvaluator(
  secondaryGate: (request: PolicyRequest) => PolicyVerdict,
  policy: PolicyDocument,
  request: PolicyRequest,
): PolicyEvaluation {
  const primary = evaluateWithCounters(policy, request);
  const joined = joinVerdict(primary.verdict, secondaryGate(request));
  return {
    verdict: joined,
    updatedCounters: joined.$type === "allow" ? primary.updatedCounters : request.windowCounters,
    policyHash: primary.policyHash,
  };
}
