//! The official Zig client library for the [VPNDetection](https://vpndetection.io)
//! API: anonymity detection covering VPNs, residential proxies, Tor nodes,
//! hosting servers, CDNs and relays.
//!
//! Start with `Client.init` and `Client.lookup`. Lookups need no API key to try:
//! the free plan answers each address's first lookups of the day without one,
//! with `ip`, `is_vpn`, the Tor and relay members, `location` and `asn`. A free
//! API key answers your organization's first lookups each day with every field,
//! and the basics with no cap. A batch needs a paid plan.
//!
//! ```
//! var threaded: std.Io.Threaded = .init(gpa, .{});
//! defer threaded.deinit();
//!
//! var client = try vpndetection.Client.init(gpa, threaded.io(), .{});
//! defer client.deinit();
//!
//! const result = try client.lookup("45.83.91.1");
//! defer result.deinit();
//! std.debug.print("{}\n", .{result.value.is_vpn});
//! ```
//!
//! # Absent is not false
//!
//! Every field beyond `ip` and `is_vpn` is optional, because your key decides
//! which of them the API sends. `null` means "not in your plan", which is a
//! different answer from `false`. Read the optional itself wherever that
//! matters, or `orelse false` when all you want to know is whether an address
//! is flagged. `is_vpn` stays a plain `bool`: a free key's answer past its
//! organization's full answers for the day leaves it out, and it reads `false`
//! then, meaning "not in this answer", never "not a VPN". `Lookup.raw` tells
//! the two apart, and `trial_expired` is true on such an answer.
//!
//! # Memory
//!
//! Everything the client returns is allocated with the allocator you gave
//! `Client.init` and is owned by you: a `Lookup` and a `Batch` carry a `deinit`,
//! a `std.json.Parsed` from the database catalog carries its arena, and
//! `downloadUrl` and `downloadBytes` return slices to free. The library
//! allocates nothing you cannot free, and its test suite runs under
//! `std.testing.allocator`.

const std = @import("std");

pub const Entitlement = @import("entitlement.zig").Entitlement;
pub const EntitlementApikey = @import("entitlement.zig").EntitlementApikey;
pub const EntitlementPlan = @import("entitlement.zig").EntitlementPlan;
pub const EntitlementUsage = @import("entitlement.zig").EntitlementUsage;
pub const Client = @import("client.zig").Client;
pub const Batch = @import("client.zig").Batch;
pub const BatchOptions = @import("client.zig").BatchOptions;
pub const CacheOptions = @import("client.zig").CacheOptions;
pub const CallOptions = @import("client.zig").CallOptions;
pub const Options = @import("client.zig").Options;
pub const default_base_url = @import("client.zig").default_base_url;

pub const AbuseContact = @import("lookup.zig").AbuseContact;
pub const Answer = @import("lookup.zig").Answer;
pub const Asn = @import("lookup.zig").Asn;
pub const BitTorrentDetail = @import("lookup.zig").BitTorrentDetail;
pub const BotDetail = @import("lookup.zig").BotDetail;
pub const CarrierDetail = @import("lookup.zig").CarrierDetail;
pub const ClassDetail = @import("lookup.zig").ClassDetail;
pub const Company = @import("lookup.zig").Company;
pub const DnsResolverDetail = @import("lookup.zig").DnsResolverDetail;
pub const Location = @import("lookup.zig").Location;
pub const Lookup = @import("lookup.zig").Lookup;
pub const ProxyDetail = @import("lookup.zig").ProxyDetail;
pub const PubproxyDetail = @import("lookup.zig").PubproxyDetail;
pub const SatelliteDetail = @import("lookup.zig").SatelliteDetail;
pub const SmtpDetail = @import("lookup.zig").SmtpDetail;
pub const SshDetail = @import("lookup.zig").SshDetail;
pub const UserAgentVerdict = @import("lookup.zig").UserAgentVerdict;
pub const VpnDetail = @import("lookup.zig").VpnDetail;
pub const WebDetail = @import("lookup.zig").WebDetail;

pub const DatabaseApi = @import("database.zig").DatabaseApi;
pub const DbChecksums = @import("database.zig").DbChecksums;
pub const DatabaseFormatSize = @import("database.zig").DatabaseFormatSize;
pub const DatabaseMetadata = @import("database.zig").DatabaseMetadata;
pub const DatabaseMetadataColumn = @import("database.zig").DatabaseMetadataColumn;
pub const Download = @import("database.zig").Download;
pub const DownloadError = @import("database.zig").DownloadError;
pub const Format = @import("database.zig").Format;
pub const Database = @import("database.zig").Database;

pub const DatabaseVersion = @import("database.zig").DatabaseVersion;

pub const AuthorizationUrlOptions = @import("oauth.zig").AuthorizationUrlOptions;
pub const ClientRegistration = @import("oauth.zig").ClientRegistration;
pub const DeviceAuthorization = @import("oauth.zig").DeviceAuthorization;
pub const DeviceAuthorizationOptions = @import("oauth.zig").DeviceAuthorizationOptions;
pub const OauthApi = @import("oauth.zig").OauthApi;
pub const OauthMetadata = @import("oauth.zig").OauthMetadata;
pub const OauthOptions = @import("oauth.zig").OauthOptions;
pub const Pkce = @import("oauth.zig").Pkce;
pub const TokenResponse = @import("oauth.zig").TokenResponse;
pub const RegisterOptions = @import("oauth.zig").RegisterOptions;

pub const CallError = @import("errors.zig").CallError;
pub const Diagnostics = @import("errors.zig").Diagnostics;
pub const Error = @import("errors.zig").Error;
pub const isRetryable = @import("errors.zig").isRetryable;
pub const OauthCallError = @import("errors.zig").OauthCallError;
pub const OauthError = @import("errors.zig").OauthError;
pub const kindName = @import("errors.zig").kindName;

pub const isBogon = @import("bogon.zig").isBogon;

test {
    _ = @import("bogon.zig");
    _ = @import("cache.zig");
    _ = @import("client.zig");
    _ = @import("database.zig");
    _ = @import("errors.zig");
    _ = @import("http.zig");
    _ = @import("lookup.zig");
    _ = @import("oauth.zig");
    _ = @import("strict.zig");
}
