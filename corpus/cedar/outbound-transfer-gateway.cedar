// Target: AWS Cedar (one-way export from Fuaran.Policy)
// PolicyId: outbound-transfer-gateway
// PolicyHash: fuaran-policy-sha256-v1:1274272bae746dd3d204e3d3513da0974ff42d05331b9c8f9ef990cc6c130bca
// Divergence [FailClosedErrorsVsCedarSkip] (outbound-transfer-gateway): Fuaran.Policy fails closed (Deny) on malformed, missing, or mistyped arguments and unparseable destinations; AWS Cedar skips policies that encounter evaluation errors, so exported permit statements guard presence positively and forbid statements enforce structural payload and destination floors.
// Divergence [UnsupportedClauseDetail] (files.fetch.path): AllowPrefix on 'path' enforces NUL-free, backslash-normalized, non-traversing ('..') segment boundaries in Fuaran.Policy; Cedar 'like' patterns approximate prefix bounds over pre-normalized path strings.
// Divergence [NeedsApprovalMappedToForbidOrAdvice] (outbound-transfer-gateway): Three-way NeedsApproval(previewDigest) has no native third verdict in two-way Cedar or Dogwood; exported forbid rules carry @advice("needs-approval") and block execution unless context.approvalGrantValid == true (verified single-use digest-bound grant).
// Divergence [FixedVsSlidingWindowStrictness] (payments.transfer:hourly-spend): Fixed-window quantityPerWindow 'hourly-spend' (250000 of 'amountMinor' per 3600 ticks) runs in constant space in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters.hourly_spend, while Dogwood enforces a sliding history sum over window 3600 (strictly at least as tight as fixed windows).

@id("outbound-transfer-gateway-permit-files.fetch")
permit (
    principal,
    action == Action::"files.fetch",
    resource
)
when {
    context has payloadBytes && context.payloadBytes >= 0 &&
    (context has arguments && context.arguments has "path") &&
    (!(context has arguments && context.arguments has "path") || ((context.arguments.path like "/srv/reports/*" || (context.arguments.path == "/srv/public" || context.arguments.path like "/srv/public/*")) && !(context.arguments.path like "*..*") && !(context.arguments.path like "*//*"))) &&
    (!(context has arguments && context.arguments has "format") || !(context.arguments.format in ["raw-dump"]))
};

@id("outbound-transfer-gateway-permit-payments.transfer")
permit (
    principal,
    action == Action::"payments.transfer",
    resource
)
when {
    context has payloadBytes && context.payloadBytes >= 0 &&
    (context has arguments && context.arguments has "amountMinor") &&
    (!(context has arguments && context.arguments has "currency") || context.arguments.currency in ["GBP", "EUR"]) &&
    (!(context has arguments && context.arguments has "amountMinor") || context.arguments.amountMinor >= 1) &&
    (!(context has arguments && context.arguments has "amountMinor") || context.arguments.amountMinor <= 100000) &&
    (context has destinationKind && ((context.destinationKind == "remote" && context has destinationHost && context.destinationHost == "ledger.example.com")))
};

@id("outbound-transfer-gateway-permit-webhook.dispatch")
permit (
    principal,
    action == Action::"webhook.dispatch",
    resource
)
when {
    context has payloadBytes && context.payloadBytes >= 0 &&
    context.payloadBytes <= 4096 &&
    (context has destinationKind && ((context.destinationKind == "remote" && context has destinationHost && (context.destinationHost == "hooks.example.com" || context.destinationHost like "*.hooks.example.com"))))
};

@id("outbound-transfer-gateway-forbid-fail-closed-floor")
forbid (
    principal,
    action,
    resource
)
when {
    !(context has payloadBytes) || context.payloadBytes < 0 || (context has destinationKind && context.destinationKind == "rejected")
};

@id("outbound-transfer-gateway-forbid-host-ceiling-dynamic")
forbid (
    principal,
    action,
    resource
)
when {
    context has exceedsHostCeiling && context.exceedsHostCeiling == true
};

@id("outbound-transfer-gateway-approval-principal-0")
@advice("needs-approval")
forbid (
    principal == Agent::"planner-1",
    action == Action::"webhook.dispatch",
    resource
)
unless {
    context has approvalGrantValid && context.approvalGrantValid == true
};

@id("outbound-transfer-gateway-approval-author-0")
@advice("needs-approval")
forbid (
    principal,
    action == Action::"webhook.dispatch",
    resource
)
when {
    context has programAuthor && context.programAuthor.entityType == "Agent" && context.programAuthor.id == "planner-1"
}
unless {
    context has approvalGrantValid && context.approvalGrantValid == true
};

@id("outbound-transfer-gateway-approval-actions")
@advice("needs-approval")
forbid (
    principal,
    action == Action::"payments.transfer",
    resource
)
unless {
    context has approvalGrantValid && context.approvalGrantValid == true
};

@id("outbound-transfer-gateway-forbid-egress-non-network")
forbid (
    principal,
    action,
    resource
)
when {
    context has destinationKind && context.destinationKind == "nonNetwork"
};

@id("outbound-transfer-gateway-forbid-egress-remote")
forbid (
    principal,
    action,
    resource
)
when {
    context has destinationKind && context.destinationKind == "remote"
}
unless {
    (action == Action::"payments.transfer" && (context.destinationKind == "remote" && context has destinationHost && context.destinationHost == "ledger.example.com")) || (action == Action::"webhook.dispatch" && (context.destinationKind == "remote" && context has destinationHost && (context.destinationHost == "hooks.example.com" || context.destinationHost like "*.hooks.example.com")))
};

@id("outbound-transfer-gateway-window-quantity-hourly-spend")
forbid (
    principal,
    action == Action::"payments.transfer",
    resource
)
unless {
    context has now && context has windowCounters && context.windowCounters has "hourly-spend" && ((! (context has arguments && context.arguments has "amountMinor") && context.windowCounters.hourly_spend.activeQuantity <= 250000) || (context has arguments && context.arguments has "amountMinor" && context.arguments.amountMinor >= 0 && context.windowCounters.hourly_spend.activeQuantity + context.arguments.amountMinor <= 250000))
};
