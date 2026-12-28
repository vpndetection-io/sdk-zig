const std = @import("std");

const strict = @import("strict.zig");

const Allocator = std.mem.Allocator;

/// What the API answers for one address, exactly as the spec describes it.
///
/// **An optional member is one your plan does not include.** It never means "we
/// could not check", so `null` and `false` are genuinely different answers:
/// `null` is "not in your plan", `false` is "checked, and no". This is the
/// single most important semantic in the library, and it is why every
/// tier-gated flag is a `?bool` rather than a `bool`. `orelse` is the reader
/// for callers who only want to know whether an address is flagged:
///
/// ```
/// if (result.value.is_hosting orelse false) { ... }
/// ```
///
/// A detail object that is present but empty (every field null) means the flag
/// above it is false. A populated one carries every member your plan answers,
/// empty values included.
///
/// An answer whose `cap_reached` is true is never returned by a lookup: the
/// call fails with `error.QuotaExceeded` and the answer, typed as this, is in
/// `Diagnostics.result`.
///
/// Mirrors `components.schemas.LookupResponse` in spec/openapi.yaml. Field names
/// are the wire names, so `std.json` matches them without a rename table, and a
/// spec change is picked up by editing this struct.
pub const Answer = struct {
    ip: []const u8,
    is_bogon: ?bool = null,
    /// Whether the address is a VPN's. Null when the answer leaves it out: that
    /// means "not in this answer", never "not a VPN".
    is_vpn: ?bool = null,
    is_hosting: ?bool = null,
    is_relay: ?bool = null,
    is_tor: ?bool = null,
    is_cdn: ?bool = null,
    /// Whether an automated client uses the address: a search engine's or an AI
    /// company's crawler, an uptime monitor, an internet scanner, a webhook
    /// sender. On a plan that answers it; null otherwise.
    is_bot: ?bool = null,
    is_resproxy: ?bool = null,
    is_dcproxy: ?bool = null,
    is_mobproxy: ?bool = null,
    /// Whether the address is one an ISP proxy service sells or runs on: a proxy
    /// server in a datacenter, on address space an internet service provider
    /// registers or announces. On a plan that answers it; null otherwise.
    is_ispproxy: ?bool = null,
    is_pubproxy: ?bool = null,
    /// Announced from many places at once. Every answer carries it.
    is_anycast: ?bool = null,
    is_carrier: ?bool = null,
    is_satellite: ?bool = null,
    is_ssh: ?bool = null,
    is_smtp: ?bool = null,
    is_web: ?bool = null,
    is_dns_resolver: ?bool = null,
    is_bittorrent: ?bool = null,
    vpn: ?VpnDetail = null,
    hosting: ?ClassDetail = null,
    relay: ?ClassDetail = null,
    tor: ?ClassDetail = null,
    cdn: ?ClassDetail = null,
    /// Whose bot uses the address, on a plan that answers it; empty when `is_bot`
    /// is false.
    bot: ?BotDetail = null,
    /// The agent the `user_agent` sent with the lookup names, and whether the
    /// address bears it out; on a plan that answers it, and only when one was sent. A
    /// bogon is answered locally and never carries one.
    user_agent: ?UserAgentVerdict = null,
    resproxy: ?ProxyDetail = null,
    dcproxy: ?ProxyDetail = null,
    mobproxy: ?ProxyDetail = null,
    /// The address in ISP Proxy IP, on a plan that answers it; empty when
    /// `is_ispproxy` is false.
    ispproxy: ?IspproxyDetail = null,
    pubproxy: ?PubproxyDetail = null,
    carrier: ?CarrierDetail = null,
    satellite: ?SatelliteDetail = null,
    ssh: ?SshDetail = null,
    smtp: ?SmtpDetail = null,
    /// A row per port a web server answered on; empty when `is_web` is false.
    web: ?[]const WebDetail = null,
    dns_resolver: ?DnsResolverDetail = null,
    bittorrent: ?BitTorrentDetail = null,
    /// Where the address is. Every answer carries it.
    location: ?Location = null,
    /// The AS announcing the address. Every answer carries it.
    asn: ?Asn = null,
    /// Who uses the address, on a plan that answers it.
    company: ?Company = null,
    /// The name the address's reverse DNS (PTR) record points to, empty when it
    /// has none. Every answer carries it.
    hostname: ?[]const u8 = null,
    /// Where to report abuse from the address, on a plan that answers it.
    abuse: ?AbuseContact = null,
    /// No longer sent: a key past its organization's quota, or a paid key past
    /// its overage cap, is refused with a 429 rather than answered. The member
    /// stays for code that reads it, and a lookup still raises
    /// `error.QuotaExceeded` for a true one, so a returned answer's is false or
    /// null.
    cap_reached: ?bool = null,
};

/// Dates arrive as `YYYY-MM-DD` strings and stay strings: Zig has no date type
/// in its standard library, and inventing one here would decide the calendar
/// question for every consumer.
pub const VpnDetail = struct {
    provider: ?[]const u8 = null,
    /// The name the provider catalog gives `provider`, the ID to key on.
    provider_name: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
    confidence: ?[]const u8 = null,
};

/// The shared detail shape for the hosting, relay, tor and cdn datasets.
pub const ClassDetail = struct {
    provider: ?[]const u8 = null,
    provider_name: ?[]const u8 = null,
    confidence: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
};

/// Whose bot uses the address: its operator, the bots the address serves (for
/// one that is not verified, the bots it claimed to be), what they do, and how
/// that is known. `agents` and `categories` keep the order the API sends.
pub const BotDetail = struct {
    /// The bot operator's ID; for an address that is not verified, the
    /// operator its claim named. Empty where no operator is known.
    provider: ?[]const u8 = null,
    /// That operator's name, empty where no operator is known.
    provider_name: ?[]const u8 = null,
    /// The bots, as their user agents name them, e.g. `Googlebot`; empty when
    /// none is named.
    agents: ?[]const []const u8 = null,
    /// What those bots do, e.g. `search_engine`, `ai_training` or `monitoring`;
    /// empty where unknown.
    categories: ?[]const []const u8 = null,
    /// Whether the operator vouches for the address, so the bots in `agents`
    /// really are its.
    verified: ?bool = null,
    /// `verified`, `declared`, `spoofed` or `undeclared`.
    identity: ?[]const u8 = null,
    /// How a verified address verified: `list`, `rdns` or `owner`; empty when
    /// it is not verified.
    verified_by: ?[]const u8 = null,
    /// `high`, or `medium` where we are less sure.
    confidence: ?[]const u8 = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
};

/// What the API made of the user agent a lookup sent: the agent it names, what
/// kind of client that is, and whether the address bears it out. Every member
/// is present whenever the object is.
pub const UserAgentVerdict = struct {
    /// The agent the user agent names, e.g. `Googlebot` or `Chrome`; `Unknown`
    /// where it names none.
    agent: []const u8,
    /// `browser`, `inapp`, `automation`, `bot`, `ai-bot`, `http-client` or
    /// `unknown`: what kind of client the user agent says it is.
    kind: []const u8,
    /// `verified` (a bot whose operator vouches for this address), `spoofed` (it
    /// uses the name of a bot whose operator vouches for other addresses, and not
    /// for this one), `unverifiable` (a bot with nothing published to check it
    /// against, or an address that may still be its operator's) or `not_bot`
    /// (it does not say it is a bot, and a script may not, so read `kind` too).
    /// A string rather than an enum, so a verdict added later does not fail the
    /// whole answer.
    verdict: []const u8,
};

/// The shared detail shape for the residential, datacenter and mobile proxy
/// families, measured over a rolling 90 day window, or over 7 days when `match`
/// is `block`.
pub const ProxyDetail = struct {
    provider: ?[]const u8 = null,
    provider_name: ?[]const u8 = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
    hits: ?i64 = null,
    hits_days_pct: ?i64 = null,
    providers_num: ?i64 = null,
    /// How the address matched, on `resproxy` and `mobproxy` alone: `address`,
    /// this address itself, or `block` (IPv6 only), another address in the same
    /// home's or phone's /64 in the last 7 days, whose days the other members
    /// then describe. `dcproxy` never carries it, so there it is null. Handed
    /// back as served, so a value added later does not fail the answer.
    match: ?[]const u8 = null,
};

/// The address in ISP Proxy IP: a proxy server in a datacenter, on address
/// space an internet service provider registers or announces, listed at least
/// once in the last 90 days. Its flag turns false 90 days after the last day it
/// was listed. Every member is present when the object is populated, and the
/// object is empty when `is_ispproxy` is false. It has no hit counts: it is its
/// own shape, not `ProxyDetail`.
pub const IspproxyDetail = struct {
    /// The proxy network's ID, or an empty string where unattributed, and the
    /// likely one below `high` confidence.
    provider: ?[]const u8 = null,
    /// The name the provider catalog gives `provider`, empty where it names
    /// none or the address is unattributed.
    provider_name: ?[]const u8 = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
    /// How sure we are that the address is an ISP proxy: `high` where we're
    /// sure, `medium` where it likely is, and `low` where it may be, on
    /// evidence too weak to block it on alone. Handed back as served, so a value
    /// added later does not fail the answer.
    confidence: ?[]const u8 = null,
};

/// The address in Public Proxy IP, open proxies anyone can connect through,
/// over a rolling 90 day window: whether a public proxy listens on it
/// (`entry`), whether one's traffic leaves from it (`exit`), and their
/// protocols, empty where only the address is known. `num_ports` counts the
/// ports a proxy listens on there (0 when it is only an exit) and `num_proxies`
/// the proxies whose traffic left from it (0 when it is only an entry).
/// `last_usable` is the empty string when no request through a proxy on the
/// address was answered.
pub const PubproxyDetail = struct {
    entry: ?bool = null,
    exit: ?bool = null,
    protocols: ?[]const []const u8 = null,
    num_ports: ?i64 = null,
    num_proxies: ?i64 = null,
    last_seen: ?[]const u8 = null,
    last_usable: ?[]const u8 = null,
};

/// The mobile network whose address space holds the address.
pub const CarrierDetail = struct {
    name: ?[]const u8 = null,
    mcc: ?[]const u8 = null,
    mnc: ?[]const u8 = null,
    country: ?[]const u8 = null,
    confidence: ?[]const u8 = null,
};

/// The satellite operator whose address space holds the address.
pub const SatelliteDetail = struct {
    provider: ?[]const u8 = null,
    provider_name: ?[]const u8 = null,
    orbit: ?[]const u8 = null,
    segment: ?[]const u8 = null,
    country: ?[]const u8 = null,
    asn: ?i64 = null,
    confidence: ?[]const u8 = null,
};

/// The SSH server that answered at the address.
pub const SshDetail = struct {
    port: ?i64 = null,
    banner: ?[]const u8 = null,
    host_key_fp: ?[]const u8 = null,
    session_ok: ?bool = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
};

/// The mail server that answered at the address.
pub const SmtpDetail = struct {
    port: ?i64 = null,
    banner: ?[]const u8 = null,
    session_ok: ?bool = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
};

/// One port a web server answered on. A row is only ever served whole.
pub const WebDetail = struct {
    port: i64,
    tls_ok: bool,
    session_ok: bool,
    status_code: i64,
    server: []const u8,
    /// Where the answer redirected, if it did.
    location: []const u8,
    title: []const u8,
    cert_subject_cn: []const u8,
    cert_subject_o: []const u8,
    cert_issuer_dn: []const u8,
    cert_browser_trusted: bool,
    tls_version: []const u8,
    first_seen: []const u8,
    last_seen: []const u8,
};

/// The DNS server that answered at the address. `answer_correct` marks one that
/// resolves names for anybody.
pub const DnsResolverDetail = struct {
    port: ?i64 = null,
    recursion_available: ?bool = null,
    rcode: ?i64 = null,
    answer_correct: ?bool = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
};

/// The BitTorrent client seen at the address in the last 90 days.
pub const BitTorrentDetail = struct {
    verified: ?bool = null,
    id_matches_ip: ?bool = null,
    first_seen: ?[]const u8 = null,
    last_seen: ?[]const u8 = null,
    last_reachable: ?[]const u8 = null,
    days_seen: ?i64 = null,
    num_ports: ?i64 = null,
    peak_num_ports: ?i64 = null,
    indexer: ?bool = null,
    /// The two-letter codes its clients name themselves by.
    clients: ?[]const []const u8 = null,
};

/// Where the address is. The country members are on every plan, an empty string
/// where they are not known, so none has a default and an answer missing one
/// fails to parse; the rest are null when your plan does not include them.
pub const Location = struct {
    /// The continent code, e.g. `EU`.
    continent: []const u8,
    continent_name: []const u8,
    /// The ISO 3166-1 alpha-2 country code, e.g. `AT`.
    country: []const u8,
    country_name: []const u8,
    /// The IANA time zone, e.g. `Europe/Vienna`.
    timezone: []const u8,
    /// The ISO 4217 code of the country's currency, e.g. `EUR`.
    currency_code: []const u8,
    currency_name: []const u8,
    currency_symbol: []const u8,
    flag_emoji: []const u8,
    /// The flag's code points, e.g. `U+1F1E6 U+1F1F9`.
    flag_unicode: []const u8,
    region: ?[]const u8 = null,
    /// The ISO 3166-2 region code.
    region_code: ?[]const u8 = null,
    city: ?[]const u8 = null,
    postal_code: ?[]const u8 = null,
    latitude: ?f64 = null,
    longitude: ?f64 = null,
    /// The radius in km holding the true location with 67% confidence.
    accuracy_radius: ?i64 = null,
    geoname_id: ?[]const u8 = null,
    /// The US TV market (DMA) code.
    dma_code: ?[]const u8 = null,
    last_changed: ?[]const u8 = null,

    /// Every member present and empty, as the API answers a bogon.
    pub const empty: Location = .{
        .continent = "",
        .continent_name = "",
        .country = "",
        .country_name = "",
        .timezone = "",
        .currency_code = "",
        .currency_name = "",
        .currency_symbol = "",
        .flag_emoji = "",
        .flag_unicode = "",
        .region = "",
        .region_code = "",
        .city = "",
        .postal_code = "",
        .latitude = 0,
        .longitude = 0,
        .accuracy_radius = 0,
        .geoname_id = "",
        .dma_code = "",
        .last_changed = "",
    };
};

/// The autonomous system announcing the address. `asn` is 0 and the rest empty
/// where no announcement covers it. Every member but `type` is present whenever
/// the object is.
pub const Asn = struct {
    /// The AS number, or 0.
    asn: i64,
    /// The organization that operates the AS.
    name: []const u8,
    /// The AS operator's own registrable domain.
    domain: []const u8,
    /// `isp`, `hosting`, `education`, `government` or `business`. Null when the
    /// answer leaves it out, as a capped answer does, and a bogon's is empty.
    type: ?[]const u8 = null,
    /// The announced prefix covering the address, the most specific when
    /// several do.
    prefix: []const u8,
    /// The country its registry assigned it to.
    country: ?[]const u8 = null,
    /// The announcement's RPKI status: `valid`, `invalid:origin` (another network
    /// is authorized), `invalid:length` (only a larger block is) or `not_found`.
    rpki_status: ?[]const u8 = null,

    /// AS 0 and every other member present and empty, as the API answers a
    /// bogon.
    pub const empty: Asn = .{
        .asn = 0,
        .name = "",
        .domain = "",
        .type = "",
        .prefix = "",
        .country = "",
        .rpki_status = "",
    };
};

/// Who uses the address.
pub const Company = struct {
    name: []const u8,
    domain: []const u8,
    /// `hosting`, `isp`, `business`, `education` or `government`.
    type: ?[]const u8 = null,
    /// The ISO 3166 country code.
    country: ?[]const u8 = null,

    pub const empty: Company = .{ .name = "", .domain = "", .type = "", .country = "" };
};

/// Where to report abuse from the address.
pub const AbuseContact = struct {
    email: []const u8,
    name: ?[]const u8 = null,
    phone: ?[]const u8 = null,
    address: ?[]const u8 = null,
    country: ?[]const u8 = null,
    /// The block of addresses the contact answers for, as its first and its last.
    network: ?[]const u8 = null,
    /// Whether ARIN reports the contact answered its yearly validation.
    validated: ?bool = null,
    unvalidated_since: ?[]const u8 = null,

    pub const empty: AbuseContact = .{
        .email = "",
        .name = "",
        .phone = "",
        .address = "",
        .country = "",
        .network = "",
        .validated = false,
        .unvalidated_since = "",
    };
};

/// One answer, and the memory behind it.
///
/// Every slice reachable from `value` and `raw` lives in this arena, so
/// `deinit` is the whole cleanup. The caller owns what `lookup` returns.
pub const Lookup = struct {
    /// The answer, with the wire's own optionality intact.
    value: Answer,
    /// The untouched response body, for a field this library does not model
    /// yet. Empty for a bogon, which was computed rather than served.
    raw: []const u8,
    /// True for reserved space (private, loopback, documentation and the
    /// like), which this library answers locally without a request. A served
    /// answer carries the API's own `is_bogon`, and this reads it.
    is_bogon: bool,
    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: Lookup) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
    }
};

pub const ParseError = error{ OutOfMemory, Malformed };

/// A served answer, with `body` copied into the returned arena.
pub fn parseServed(gpa: Allocator, body: []const u8) ParseError!Lookup {
    var lookup = try empty(gpa);
    errdefer lookup.deinit();

    const arena = lookup.arena.allocator();
    lookup.raw = try arena.dupe(u8, body);
    lookup.value = strict.parseLeaky(Answer, arena, lookup.raw, .{
        // A field this version does not model must not fail the answer, or
        // every consumer breaks the day the API grows one.
        .ignore_unknown_fields = true,
    }) catch return error.Malformed;
    lookup.is_bogon = lookup.value.is_bogon orelse false;
    return lookup;
}

/// The answer a bogon gets, in the full shape the API serves at its widest plan:
/// every flag present and false, every detail object present and empty (`web`
/// an empty list), `hostname` empty, and a location, AS, company and abuse
/// contact with every member empty or zero.
///
/// This is deliberately the WIDEST shape regardless of your plan, so a caller
/// must not infer which fields their plan includes from a bogon answer.
pub fn bogonLookup(gpa: Allocator, ip: []const u8) Allocator.Error!Lookup {
    var lookup = try empty(gpa);
    errdefer lookup.deinit();

    lookup.is_bogon = true;
    lookup.value = .{
        .ip = try lookup.arena.allocator().dupe(u8, ip),
        .is_bogon = true,
        .is_vpn = false,
        .is_hosting = false,
        .is_relay = false,
        .is_tor = false,
        .is_cdn = false,
        .is_bot = false,
        .is_resproxy = false,
        .is_dcproxy = false,
        .is_mobproxy = false,
        .is_ispproxy = false,
        .is_pubproxy = false,
        .is_anycast = false,
        .is_carrier = false,
        .is_satellite = false,
        .is_ssh = false,
        .is_smtp = false,
        .is_web = false,
        .is_dns_resolver = false,
        .is_bittorrent = false,
        .vpn = .{},
        .hosting = .{},
        .relay = .{},
        .tor = .{},
        .cdn = .{},
        .bot = .{},
        .resproxy = .{},
        .dcproxy = .{},
        .mobproxy = .{},
        .ispproxy = .{},
        .pubproxy = .{},
        .carrier = .{},
        .satellite = .{},
        .ssh = .{},
        .smtp = .{},
        .web = &.{},
        .dns_resolver = .{},
        .bittorrent = .{},
        .location = .empty,
        .asn = .empty,
        .company = .empty,
        .hostname = "",
        .abuse = .empty,
    };
    return lookup;
}

fn empty(gpa: Allocator) Allocator.Error!Lookup {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena);
    arena.* = .init(gpa);
    return .{
        .value = .{ .ip = "" },
        .raw = "",
        .is_bogon = false,
        .arena = arena,
    };
}

test "a served is_bogon reaches the lookup" {
    const flagged = try parseServed(std.testing.allocator, "{\"ip\":\"8.8.8.8\",\"is_bogon\":true,\"is_vpn\":false}");
    defer flagged.deinit();
    try std.testing.expect(flagged.is_bogon);
    const served = try parseServed(std.testing.allocator, "{\"ip\":\"8.8.4.4\",\"is_bogon\":false,\"is_vpn\":false}");
    defer served.deinit();
    try std.testing.expect(!served.is_bogon);
    const named = try parseServed(
        std.testing.allocator,
        "{\"ip\":\"8.8.8.8\",\"is_vpn\":true,\"vpn\":{\"provider\":\"nordvpn\",\"provider_name\":\"NordVPN\"}}",
    );
    defer named.deinit();
    try std.testing.expectEqualStrings("NordVPN", named.value.vpn.?.provider_name.?);
}

test "an absent flag is null and a served false flag is false" {
    const free_tier = try parseServed(std.testing.allocator, "{\"ip\":\"1.1.1.1\",\"is_vpn\":false}");
    defer free_tier.deinit();
    try std.testing.expectEqualStrings("1.1.1.1", free_tier.value.ip);
    try std.testing.expectEqual(@as(?bool, false), free_tier.value.is_vpn);
    try std.testing.expectEqual(@as(?bool, null), free_tier.value.is_hosting);
    try std.testing.expectEqual(false, free_tier.value.is_hosting orelse false);

    const served = try parseServed(
        std.testing.allocator,
        "{\"ip\":\"8.8.4.4\",\"is_vpn\":false,\"is_hosting\":false}",
    );
    defer served.deinit();
    try std.testing.expectEqual(@as(?bool, false), served.value.is_hosting);
}

test "an empty detail object is present, not absent" {
    const lookup = try parseServed(
        std.testing.allocator,
        "{\"ip\":\"8.8.4.4\",\"is_vpn\":false,\"vpn\":{}}",
    );
    defer lookup.deinit();
    try std.testing.expect(lookup.value.vpn != null);
    try std.testing.expectEqual(@as(?[]const u8, null), lookup.value.vpn.?.provider);
    try std.testing.expect(lookup.value.hosting == null);
}

test "an unknown field does not fail the answer" {
    const lookup = try parseServed(
        std.testing.allocator,
        "{\"ip\":\"1.1.1.1\",\"is_vpn\":true,\"is_quantum\":true}",
    );
    defer lookup.deinit();
    try std.testing.expectEqual(@as(?bool, true), lookup.value.is_vpn);
}

test "a body missing a required member is malformed" {
    try std.testing.expectError(
        error.Malformed,
        parseServed(std.testing.allocator, "{\"is_vpn\":false}"),
    );
}

test "an answer without is_vpn reads it null, and an is_vpn of the wrong JSON type is still refused" {
    const gpa = std.testing.allocator;
    const without = try parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"cap_reached\":true}");
    defer without.deinit();
    try std.testing.expectEqual(@as(?bool, null), without.value.is_vpn);
    try std.testing.expectEqual(@as(?bool, true), without.value.cap_reached);
    try std.testing.expect(std.mem.indexOf(u8, without.raw, "is_vpn") == null);

    const served = try parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"is_vpn\":true}");
    defer served.deinit();
    try std.testing.expectEqual(@as(?bool, true), served.value.is_vpn);

    const no = try parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"is_vpn\":false}");
    defer no.deinit();
    try std.testing.expectEqual(@as(?bool, false), no.value.is_vpn);

    inline for (.{ "null", "\"false\"", "0", "[]" }) |bad| {
        try std.testing.expectError(
            error.Malformed,
            parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"is_vpn\":" ++ bad ++ "}"),
        );
    }
}

test "an answer without asn.type reads it null, and a type of the wrong JSON type is still refused" {
    const gpa = std.testing.allocator;
    const base = "{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"asn\":{\"asn\":5,\"name\":\"n\",\"domain\":\"d\",\"prefix\":\"p\",\"country\":\"US\",\"rpki_status\":\"valid\"}}";
    const without = try parseServed(gpa, base);
    defer without.deinit();
    try std.testing.expectEqual(@as(?[]const u8, null), without.value.asn.?.type);
    try std.testing.expectEqualStrings("n", without.value.asn.?.name);

    const served = try std.mem.replaceOwned(u8, gpa, base, "\"prefix\"", "\"type\":\"isp\",\"prefix\"");
    defer gpa.free(served);
    const with = try parseServed(gpa, served);
    defer with.deinit();
    try std.testing.expectEqualStrings("isp", with.value.asn.?.type.?);

    inline for (.{ "null", "7", "true", "{}" }) |bad| {
        const body = try std.mem.replaceOwned(u8, gpa, base, "\"prefix\"", "\"type\":" ++ bad ++ ",\"prefix\"");
        defer gpa.free(body);
        try std.testing.expectError(error.Malformed, parseServed(gpa, body));
    }
}

test "a null on any member of an answer is refused, at any depth" {
    inline for (.{
        "\"is_hosting\":null",
        "\"hostname\":null",
        "\"location\":null",
        "\"cap_reached\":null",
        "\"vpn\":{\"provider\":null}",
        "\"pubproxy\":{\"protocols\":null}",
        "\"bot\":{\"verified\":null}",
        "\"company\":{\"name\":\"n\",\"domain\":\"d\",\"type\":null}",
    }) |member| {
        try std.testing.expectError(
            error.Malformed,
            parseServed(std.testing.allocator, "{\"ip\":\"1.1.1.1\"," ++ member ++ "}"),
        );
    }
}

test "the answer has no trial_expired and a vpn detail has no method" {
    try std.testing.expect(!@hasField(Answer, "trial_expired"));
    try std.testing.expect(!@hasField(VpnDetail, "method"));
}

test "an answer without ISP proxy members reads them null, an empty one is present, and a populated one carries every key" {
    const gpa = std.testing.allocator;
    const free = try parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"is_vpn\":false}");
    defer free.deinit();
    try std.testing.expectEqual(@as(?bool, null), free.value.is_ispproxy);
    try std.testing.expect(free.value.ispproxy == null);

    const no = try parseServed(gpa, "{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"is_ispproxy\":false,\"ispproxy\":{}}");
    defer no.deinit();
    try std.testing.expectEqual(@as(?bool, false), no.value.is_ispproxy);
    const empty_detail = no.value.ispproxy orelse return error.TestUnexpectedResult;
    try std.testing.expect(empty_detail.provider == null and empty_detail.last_seen == null and empty_detail.confidence == null);

    const body = "{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"is_ispproxy\":true,\"ispproxy\":{\"provider\":\"\",\"provider_name\":\"\"," ++
        "\"first_seen\":\"2026-11-02\",\"last_seen\":\"2026-12-03\",\"confidence\":\"low\"}}";
    const yes = try parseServed(gpa, body);
    defer yes.deinit();
    try std.testing.expectEqual(@as(?bool, true), yes.value.is_ispproxy);
    const detail = yes.value.ispproxy orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("", detail.provider.?);
    try std.testing.expectEqualStrings("", detail.provider_name.?);
    try std.testing.expectEqualStrings("2026-11-02", detail.first_seen.?);
    try std.testing.expectEqualStrings("2026-12-03", detail.last_seen.?);
    try std.testing.expectEqualStrings("low", detail.confidence.?);
    // Its own shape: no hit counts.
    try std.testing.expect(!@hasField(IspproxyDetail, "hits"));
    try std.testing.expect(!@hasField(IspproxyDetail, "hits_days_pct"));
    try std.testing.expect(!@hasField(IspproxyDetail, "providers_num"));
}

test "a confidence outside high, medium and low is handed back as served, and a date it cannot read is refused" {
    const gpa = std.testing.allocator;
    const base = "{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"ispproxy\":{\"provider\":\"p\",\"first_seen\":\"2026-11-02\",\"last_seen\":\"2026-12-03\",\"confidence\":\"CONF\"}}";
    inline for (.{ "certain", "", "High" }) |value| {
        const body = try std.mem.replaceOwned(u8, gpa, base, "CONF", value);
        defer gpa.free(body);
        const served = try parseServed(gpa, body);
        defer served.deinit();
        try std.testing.expectEqualStrings(value, served.value.ispproxy.?.confidence.?);
    }
    inline for (.{ "\"first_seen\":\"2026-11-02\"", "\"last_seen\":\"2026-12-03\"" }) |member| {
        inline for (.{ "\"x\"", "\"2026-02-30\"", "\"2026-12-03T10:00:00Z\"", "7" }) |bad| {
            const colon = comptime std.mem.indexOfScalar(u8, member, ':').?;
            const body = try std.mem.replaceOwned(u8, gpa, base, member, member[0 .. colon + 1] ++ bad);
            defer gpa.free(body);
            try std.testing.expectError(error.Malformed, parseServed(gpa, body));
        }
    }
}

test "a bogon's answer has the ISP proxy members false and empty" {
    const bogon = try bogonLookup(std.testing.allocator, "10.0.0.1");
    defer bogon.deinit();
    try std.testing.expectEqual(@as(?bool, false), bogon.value.is_ispproxy);
    const detail = bogon.value.ispproxy orelse return error.TestUnexpectedResult;
    try std.testing.expect(detail.provider == null and detail.provider_name == null and detail.first_seen == null and
        detail.last_seen == null and detail.confidence == null);
}
