// Target: AWS Cedar (one-way export from Fuaran.Policy)
// PolicyId: device-chiller-envelope
// PolicyHash: fuaran-policy-sha256-v1:e666aa17626b5fda7c0726377353b858ae329962a352ff53a5a6a74690f64dd9
// Divergence [FailClosedErrorsVsCedarSkip] (device-chiller-envelope): Fuaran.Policy fails closed (Deny) on malformed, missing, or mistyped arguments and unparseable destinations; AWS Cedar skips policies that encounter evaluation errors, so exported permit statements guard presence positively and forbid statements enforce structural payload and destination floors.
// Divergence [FixedVsSlidingWindowStrictness] (chiller.setSetpoint:setpoint-dwell): MinDwell 'setpoint-dwell' (5000 ticks) uses a single lastAt timestamp in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters.setpoint_dwell, while Dogwood queries history.last(chiller.setSetpoint).timestamp.
// Divergence [FixedVsSlidingWindowStrictness] (chiller.setSetpoint:setpoint-rate): Fixed-window countPerWindow 'setpoint-rate' (6 per 60000 ticks) runs in constant space in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters.setpoint_rate, while Dogwood enforces a sliding history window of length 60000 (strictly at least as tight as fixed windows).

@id("device-chiller-envelope-permit-chiller.readTemp")
@label("telemetry-safe")
permit (
    principal,
    action == Action::"chiller.readTemp",
    resource
)
when {
    context has payloadBytes && context.payloadBytes >= 0
};

@id("device-chiller-envelope-permit-chiller.setSetpoint")
permit (
    principal,
    action == Action::"chiller.setSetpoint",
    resource
)
when {
    context has payloadBytes && context.payloadBytes >= 0 &&
    (context has arguments && context.arguments has "setpointMilliC") &&
    (!(context has arguments && context.arguments has "setpointMilliC") || context.arguments.setpointMilliC >= -30000) &&
    (!(context has arguments && context.arguments has "setpointMilliC") || context.arguments.setpointMilliC <= 8000) &&
    context.payloadBytes <= 256
};

@id("device-chiller-envelope-forbid-fail-closed-floor")
forbid (
    principal,
    action,
    resource
)
when {
    !(context has payloadBytes) || context.payloadBytes < 0 || (context has destinationKind && context.destinationKind == "rejected")
};

@id("device-chiller-envelope-forbid-host-ceiling-dynamic")
forbid (
    principal,
    action,
    resource
)
when {
    context has exceedsHostCeiling && context.exceedsHostCeiling == true
};

@id("device-chiller-envelope-forbid-principal-ceiling-0")
forbid (
    principal is Technician,
    action == Action::"chiller.setSetpoint",
    resource
);

@id("device-chiller-envelope-forbid-author-ceiling-0")
forbid (
    principal,
    action == Action::"chiller.setSetpoint",
    resource
)
when {
    context has programAuthor && context.programAuthor.entityType == "Technician"
};

@id("device-chiller-envelope-forbid-egress-non-network")
forbid (
    principal,
    action,
    resource
)
when {
    context has destinationKind && context.destinationKind == "nonNetwork"
};

@id("device-chiller-envelope-forbid-egress-remote")
forbid (
    principal,
    action,
    resource
)
when {
    context has destinationKind && context.destinationKind == "remote"
};

@id("device-chiller-envelope-window-dwell-setpoint-dwell")
forbid (
    principal,
    action == Action::"chiller.setSetpoint",
    resource
)
unless {
    context has now && (!(context has windowCounters && context.windowCounters has "setpoint-dwell" && context.windowCounters.setpoint_dwell has lastAt) || context.now - context.windowCounters.setpoint_dwell.lastAt >= 5000)
};

@id("device-chiller-envelope-window-count-setpoint-rate")
forbid (
    principal,
    action == Action::"chiller.setSetpoint",
    resource
)
unless {
    context has now && context has windowCounters && context.windowCounters has "setpoint-rate" && context.windowCounters.setpoint_rate.activeCount + 1 <= 6
};
