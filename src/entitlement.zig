const std = @import("std");

/// Mirrors `components.schemas.Entitlement` in spec/openapi.yaml.
///
/// What an API key is entitled to, and what it has spent. Everything here
/// describes the key that asked: there is no way to enquire about another
/// organization, because the credential IS the question.
pub const Entitlement = struct {
    /// The organization the key belongs to.
    org_id: []const u8,
    apikey: EntitlementApikey,
    plan: EntitlementPlan,
    usage: EntitlementUsage,
};

/// The credential itself. The key is never echoed back - only its ID, which is
/// what the console shows and what you can act on.
pub const EntitlementApikey = struct {
    id: []const u8,
    /// Null for a key with no end date, which is the normal case.
    expires: ?[]const u8,
    /// The source addresses this key may be used from. EMPTY means
    /// unrestricted, never "deny all".
    allowed_cidrs: []const []const u8,
};

/// The plan behind the key, and the field tier it buys.
///
/// `tier` stays a string rather than a Zig enum, for the same reason
/// `Database.license_type` does: a tier added to the API after this release
/// would otherwise fail the whole response to parse.
pub const EntitlementPlan = struct {
    /// The plan the organization is on, as an identifier that is never renamed
    /// or reused: `free` for the free plan, or a paid plan's key, e.g. `data_4`.
    /// Compare against this, and show `name`.
    key: []const u8,
    /// The plan's name as the site and console show it: `Free` for the
    /// free plan. Show this rather than a name built from `key`, since a plan's
    /// name can change and its key never does. Every answer carries it; the
    /// default only lets you build a plan by hand.
    name: []const u8 = "",
    /// The field tier, which decides how much of a lookup answer comes back:
    /// `free`, `starter`, `scale` or `max`.
    tier: []const u8,
};

/// Consumption against the plan's quota, in the current window.
pub const EntitlementUsage = struct {
    /// Requests counted in the current window. The same number a lookup is
    /// gated on, and it can lag by a few seconds.
    requests: i64,
    /// What the plan includes. Zero on a plan that includes none.
    quota: i64,
    /// Where answers stop: past it a key is refused with a 429, and on the free
    /// plan it is the quota. Null means NEVER, which is the normal state of a
    /// paid plan with no overage cap and is not the same as zero. Above the
    /// quota and below this, requests are served and billed as overage.
    hard_limit: ?i64,
    /// When the current quota's window began.
    window_start: []const u8,
    /// When the quota next resets.
    window_end: []const u8,
};
