# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) VPNDetection Zig Client Library

[![CI](https://github.com/vpndetection-io/sdk-zig/actions/workflows/ci.yml/badge.svg)](https://github.com/vpndetection-io/sdk-zig/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-zig.svg)](LICENSE)

The official Zig client library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) API.

It tells you whether an IP address is a VPN, residential proxy, Tor node, relay or hosting server.

## Getting Started

```bash
zig fetch --save git+https://github.com/vpndetection-io/sdk-zig#v5.1.4
```

Then add the module to whatever you are building, in `build.zig`:

```zig
const vpndetection = b.dependency("vpndetection", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("vpndetection", vpndetection.module("vpndetection"));
```

Requires Zig **0.16.0**, **0.17.0** or **0.17.1**. Zig is pre-1.0 and its standard library still changes shape between releases, so no other version is supported; CI builds and tests on each, and 0.16.0 is pinned in `scripts/Dockerfile`.

## Usage

**Start with a free API key**, no card needed: create one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) and pass it in. A free key returns the core fields on its organization's quota: `ip`, `is_bogon`, `is_vpn`, Tor and relay detection with their detail, `is_anycast`, `hostname` (the reverse DNS name), country-level `location` and `asn` with the AS's country and RPKI status, without its `type`. Past the quota, each lookup fails with `error.QuotaExceeded` until the quota resets ([below](#errors)). A paid plan answers more fields ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig)).

```zig
const std = @import("std");
const vpndetection = @import("vpndetection");

pub fn main(init: std.process.Init) !void {
    const key = init.environ_map.get("VPNDETECTION_API_KEY");
    var client = try vpndetection.Client.init(init.gpa, init.io, .{ .api_key = key });
    defer client.deinit();

    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();
    const result = client.lookupWith("45.83.91.1", .{ .diagnostics = &diag }) catch |err| switch (err) {
        error.QuotaExceeded => {
            // Your organization's quota is spent, and stays so until the quota
            // resets: the API answers 429 and the call is never retried.
            std.debug.print("{s}\n", .{diag.message()});
            return;
        },
        else => return err,
    };
    defer result.deinit();

    std.debug.print("{?}\n", .{result.value.is_vpn});              // true
    std.debug.print("{s}\n", .{result.value.location.?.country}); // the ISO 3166 country code
    std.debug.print("{s}\n", .{result.value.asn.?.name});         // who runs the announcing network
}
```

A lookup whose answer ever has `cap_reached` true fails with `error.QuotaExceeded` rather than handing you a reduced answer as if it were the whole one, and nothing turns this off. It is not retried, its status is 200, and the answer is `diag.result`, so catching the error is the way to carry on. See [A capped answer raises](#a-capped-answer-raises).

The whole program is in [example/lookup.zig](example/lookup.zig); `zig build example` builds it.

`init.io` is the `std.Io` implementation your program already runs on. Outside `main`, build your own, with the same `key`:

```zig
var threaded: std.Io.Threaded = .init(gpa, .{});
defer threaded.deinit();

var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
defer client.deinit();
```

### Memory

Everything the client hands back is allocated with the allocator you gave `init`, and is yours to free. A `Lookup` and a `Batch` each carry a `deinit`, the catalog calls return a `std.json.Parsed` that owns its arena, and `downloadUrl` and `downloadBytes` return slices. The test suite runs under `std.testing.allocator`, so a leak fails the build.

### On a paid plan

A paid plan answers more fields, each plan its own set ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig)): `is_bot`, `is_hosting`, `is_cdn` and the five proxy flags as well (`is_resproxy`, `is_dcproxy`, `is_mobproxy`, `is_ispproxy` and `is_pubproxy`), the AS's `type`, and the provider (its ID and its name), confidence and last-seen detail behind each flag; `is_ispproxy` marks an ISP proxy, a proxy server in a datacenter on address space an internet service provider registers or announces, and `ispproxy` holds its `provider`, `provider_name`, `first_seen`, `last_seen` and `confidence` (`high`, `medium` or `low`), empty when the flag is false; `is_carrier`, `is_satellite`, `is_ssh`, `is_smtp`, `is_web`, `is_dns_resolver` and `is_bittorrent`, with the detail behind each (`web` is a list, one row per web service seen); `bot`, whose bot uses the address when `is_bot` is true: its operator, the bots it serves and what they do (`agents` and `categories`, lists kept in the order served), and whether the operator vouches for it (`verified`, `identity`, `verified_by`); `user_agent`, when a lookup sends the user agent of the request you are deciding on (below); the `company` using the address and its `abuse` contact; and `location` down to the city, postal code and coordinates. A field your plan does not answer is absent from the answer. A plan's quotas differ only in how many lookups they include. A lookup fails with `error.QuotaExceeded` once a key's organization has spent its quota, or a paid key has reached its overage cap ([Errors](#errors)):

```zig
const result = try client.lookup("45.83.91.1");
defer result.deinit();

std.debug.print("{?}\n", .{result.value.is_vpn});                 // true
std.debug.print("{}\n", .{result.value.is_hosting orelse false}); // true, on a plan that answers it
std.debug.print("{s}\n", .{result.value.vpn.?.provider.?});       // nordvpn, on a plan that answers it
```

The blanks around a key, a file's trailing newline among them, are dropped, and a key of blanks alone is no key at all. A key holding any other control character is refused: every call that would send it fails with `BadRequest` before anything leaves the client.

### The visitor's user agent

Pass the `User-Agent` header of the request you are deciding on, and on a plan that answers it, the answer carries `user_agent`: the agent it names, what kind of client that is, and whether the address bears it out (`verified`, `spoofed`, `unverifiable` or `not_bot`):

```zig
const result = try client.lookupWith("66.249.66.1", .{ .user_agent = request_user_agent });
defer result.deinit();

if (result.value.user_agent) |ua| {
    std.debug.print("{s}: {s}\n", .{ ua.agent, ua.verdict }); // Googlebot: verified
}
```

`myIpWith` takes one too. A batch takes a map from each address, exactly as you list it, to its agent:

```zig
var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
defer agents.deinit(gpa);
try agents.put(gpa, "66.249.66.1", request_user_agent);

var batch = try client.lookupBatch(&.{ "66.249.66.1", "8.8.8.8" }, .{ .user_agents = agents });
defer batch.deinit();
```

An empty agent is none. Answers are cached on the address and the agent together, so an answer with an agent is never handed to the same address's lookup without one, or with another agent. A private or reserved address is answered locally and carries no `user_agent`. The agent is never kept, and nothing sent with a lookup feeds our data.

### Your own address

```zig
const result = try client.myIp();
defer result.deinit();

std.debug.print("{s}\n", .{result.value.ip});   // the address we saw this call come from
```

Same answer `lookup` would give for that address, and the same cost against your organization's quota. It is deliberately not cached: which address you are is the whole question, and a machine that moves between networks would otherwise be told where it used to be.

### Your plan and usage

```zig
const acct = try client.myEntitlement();
defer acct.deinit();

std.debug.print("{s}\n", .{acct.value.plan.name});       // the plan's name, what to show
std.debug.print("{s}\n", .{acct.value.plan.key});        // the plan's key, what to compare against
std.debug.print("{d}\n", .{acct.value.usage.requests});  // 580
std.debug.print("{s}\n", .{acct.value.usage.window_end}); // when the quota resets
```

Usage counts against your organization's quota, from `window_start` to `window_end`: the same number a lookup is gated on. `hard_limit` is where answers stop (on the free plan, the quota); `null` means never, the normal state of a paid plan with no overage cap, which is not the same as zero.

Both are yours to free, like everything else the client hands back. `myIpWith` and `myEntitlementWith` take this call's own retry budget and a `Diagnostics`.

### Batch lookup

Look up many addresses at once. Bogons and cached answers are handled locally, and everything else goes to the batch endpoint in chunks of up to 1000 addresses, in parallel. The batch endpoint needs a paid plan:

```zig
var batch = try client.lookupBatch(&.{ "45.83.91.1", "8.8.8.8", "1.1.1.1" }, .{});
defer batch.deinit();

for (batch.keys(), batch.values()) |ip, entry| {
    switch (entry) {
        .ok => |answer| std.debug.print("{s}: {?}\n", .{ ip, answer.value.is_vpn }),
        .failed => |failure| std.debug.print("{s}: {s}\n", .{ ip, failure.diagnostics.message() }),
    }
}
```

Results are keyed by address, in the order you first listed each one, so duplicates in your list collapse into a single entry and one address failing never loses the rest: it carries its error as its value, with the status the API would have given that address on its own. An entry the API refuses with a `429` because the quota is spent carries its own `QuotaExceeded`, and the rest of the batch is answered. An entry whose answer ever has `cap_reached` true is that entry's error, `QuotaExceeded`, and `failure.diagnostics.result` is its answer; the batch frees it with itself.

How many chunks are in flight at once, and how many times a failed chunk is retried, are configurable per call:

```zig
var batch = try client.lookupBatch(many_ips, .{ .concurrency = 4, .retries = 4 });
defer batch.deinit();
```

A batch is only as concurrent as the `std.Io` you gave the client: `std.Io.Threaded` runs the requests on its thread pool, and an implementation that cannot start a second task answers them one at a time.

### Caching

Answers are cached by default, so repeat lookups of the same address are free:

```zig
const first = try client.lookup("45.83.91.1");  // API request
defer first.deinit();

const second = try client.lookup("45.83.91.1"); // no API request, served from the cache
defer second.deinit();
```

You can change the default cache variables (max size, TTL) on initialization, or even disable it:

```zig
var client = try vpndetection.Client.init(gpa, io, .{
    .api_key = key,
    .cache = .{ .max_entries = 50_000, .ttl = .fromSeconds(6 * 60 * 60) },
});

var uncached = try vpndetection.Client.init(gpa, io, .{ .api_key = key, .cache = null });
```

### Private and reserved addresses

Private, loopback, link-local, documentation and multicast addresses (and their IPv6 equivalents, including the 6to4 and Teredo ranges) can never be VPN or proxy infrastructure. The library answers them locally, so they cost no request and no quota:

```zig
const result = try client.lookup("192.168.1.1");
defer result.deinit();

result.is_bogon;      // true, this answer was computed rather than served
result.value.is_vpn;  // false
```

An IPv6 address with a zone, such as `fe80::1%eth0`, is judged without it, and the answer's `ip` is the text you passed.

The check is available on the client, which is handy when your inputs are addresses anyway:

```zig
client.isBogon("10.0.0.1"); // true
client.isBogon("8.8.8.8");  // false
```

It is also callable on its own, if you want it without a client:

```zig
vpndetection.isBogon("10.0.0.1"); // true
```

### Errors

Failures are values in `vpndetection.Error`, and the detail behind one arrives in a `Diagnostics` you pass in:

```zig
var diagnostics: vpndetection.Diagnostics = .{};

const result = client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }) catch |err| {
    std.debug.print("{s} retryable={} status={?} {s}\n", .{
        vpndetection.kindName(err),
        vpndetection.isRetryable(err),
        diagnostics.status,
        diagnostics.message(),
    });
    return err;
};
defer result.deinit();
```

The error set is `BadRequest`, `Unauthorized`, `Forbidden`, `RateLimited`, `QuotaExceeded`, `ServerError` and `Network`, plus `OutOfMemory` from the allocator.

Note that `RateLimited` and `QuotaExceeded` both arrive as HTTP 429 and are not the same thing. A rate limit is when the API faces extreme traffic bursts and so retrying later works; but a spent quota lasts until the quota resets. The library retries rate limits for you, but not if your quota is exceeded.

### A capped answer raises

A key past its organization's quota (or a paid key past its overage cap) is refused with a `429` without `Retry-After`, which the library raises as `error.QuotaExceeded` and never retries. If an answer ever has `cap_reached` true instead, the library does not hand it back as if it were the whole answer: the lookup fails with `error.QuotaExceeded` too, not retried, with status 200. The answer itself, typed as a lookup's, is `diagnostics.result`, which the diagnostics own: `deinit` them to free it, as the first sample does, or let the next call that takes them do it. A call given no diagnostics frees it itself.

```zig
var diag: vpndetection.Diagnostics = .{};
defer diag.deinit();
if (client.lookupWith("45.83.91.1", .{ .diagnostics = &diag })) |answer| {
    answer.deinit();
} else |err| switch (err) {
    error.QuotaExceeded => if (diag.result) |held| {
        std.debug.print("{?}\n", .{held.value.cap_reached}); // true: the answer that carried it
    },
    else => return err,
}
```

It raises on `myIpWith` and on a cached answer (held at most a minute, and every hit raises again) and, in a batch, only for that entry. A private or reserved address never raises. No option turns it off. `diag.result` null after `QuotaExceeded` is the other kind: a spent quota, answered 429 until it resets.

### Timeouts

Each attempt of a call gets 30 seconds by default, from connecting to the last byte of the answer. Set your own with `timeout`, on the client or on a single call:

```zig
var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key, .timeout = .fromSeconds(10) });
defer client.deinit();

const result = try client.lookupWith("1.1.1.1", .{ .timeout = .fromMilliseconds(500) });
defer result.deinit();
```

A call's own value replaces the client's, longer or shorter, and `BatchOptions`, `OauthOptions` and `DeviceAuthorizationOptions` take one too. A call that runs out of time fails with `error.Network`, which is retried like any other network failure, and each retry gets the whole timeout again. A download is only held to it until object storage starts answering, so a large dataset is never cut off part way, and `pollDeviceToken` holds each request to it rather than the whole wait.

The timeout needs a `std.Io` that can run a second task, such as `std.Io.Threaded`. On one that can't, a call runs without it.

### Database downloads

If your key carries the `db.download` scope, the licensed databases are available through `client.database()`. A license covers a database *family*, and you download one of its versions:

```zig
const databases = try client.database().list(.{});
defer databases.deinit();
const id = databases.value[0].versions[0].id; // e.g. vpn_ip_extended_v1

// A time-limited link, so something else can do the transfer.
const url = try client.database().downloadUrl(id, .mmdb, .{});
defer gpa.free(url);

// The bytes, in memory.
const bytes = try client.database().downloadBytes(id, .mmdb, .{});
defer gpa.free(bytes);

// Straight to a file, which is the one to reach for by default.
const written = try client.database().download(id, .mmdb, "vpn_ip.mmdb", .{});
```

`download` holds nothing but a single chunk in memory whatever the dataset weighs. It writes to a neighbouring `.part` file and renames it on completion, and a transfer that stops short of the length the origin declared is an error rather than a short file, so a path that exists is a whole dataset and nothing partial survives a failure.

`downloadBytes` holds the **entire file** in memory. The catalog spans five orders of magnitude, from `cdn_ip_v1` at ~10 KB to `resproxy_ip_90d_v1` at 1.79 GB, and a 1.79 GB dataset is 1.79 GB of resident memory here, so reach for it at the small end. `client.database().metadata(id, .{})` publishes the size per format without transferring anything, which is how you find out which end you are at.

`downloadUrl` hands back the link rather than the bytes, so you choose how to move the file; the link authorizes the START of a transfer, so one already running is not interrupted when it lapses. The client never follows that redirect for you. `download` and `downloadBytes` do follow it, and that second request carries no API key: the link authorizes itself, and object storage has no business holding your credential.

From 4.11.0, each of the three reads `build` from its options: the build a `database.updated` webhook names, so the file is the one whose `sha256` the webhook carries rather than whatever is live by the time you ask. Without it you get the live build. A build is kept 7 days, and one pruned since fails with `error.BadRequest` and status 410 in its `diagnostics`:

```zig
// dataset and build from a database.updated webhook's data
_ = try client.database().download(dataset, .mmdb, "vpn_ip.mmdb", .{ .build = build });
```

### Sign in with OAuth (device flow)

A program running on the person's own machine can let them sign in with a browser and pick one of their API keys, instead of asking them to paste it:

```zig
var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
defer client.deinit();
const device = try client.oauth().deviceAuthorization("your-client-id", .{ .scope = "account.read apikeys.read apikeys.reveal" });
defer device.deinit();
std.debug.print("Open {s} and enter {s}\n", .{ device.value.verification_uri, device.value.user_code });

const token = try client.oauth().pollDeviceToken("your-client-id", device.value, .{});
defer token.deinit();
const apikey = token.value.apikey orelse return error.NoApiKey; // none was picked, or it cannot be shown again
var keyed = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = apikey });
defer keyed.deinit();
```

A denied sign-in fails with `error.OauthAccessDenied` and a code that ran out with `error.OauthExpiredToken`. `client.oauth().revoke("your-client-id", refresh_token, .{})` signs the machine out again. Only a client we registered, such as our CLI, can use the device flow: an app of your own signs people in with the authorization code flow below.

### Sign in with OAuth (authorization code)

An app that can take a browser redirect signs the person in there instead, with a PKCE pair made for that one sign-in:

```zig
var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
defer client.deinit();
const redirect_uri = "http://127.0.0.1:8765/callback";
const pkce = client.oauth().createPkce();

const url = try client.oauth().authorizationUrl("your-client-id", redirect_uri, &pkce.challenge, .{ .scope = "apikeys.use", .state = "your-state" });
defer gpa.free(url);
// Open url in the browser. Its redirect to redirect_uri carries code and state.
const token = try client.oauth().exchangeAuthorizationCode("your-client-id", code, &pkce.verifier, redirect_uri, .{});
defer token.deinit();
```

Check that `state` came back as you sent it before you exchange `code`, which works once. The client ID can also be the https URL of a client metadata document your app serves, and such an app is never handed a key, so `token.value.apikey` stays `null`.

### Register a client

An app with no client ID, and no client metadata document to use as one, registers itself, then signs in with the `client_id` it gets back as the client ID for `authorizationUrl` and `exchangeAuthorizationCode`:

```zig
var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
defer client.deinit();
const registration = try client.oauth().register(&.{"http://127.0.0.1:8765/callback"}, .{ .client_name = "Your App" });
defer registration.deinit();
```

Each redirect URI must be https on a public host name, or http on a loopback address, which then matches any port. Nothing is kept until a person approves the client, so an app with no client ID saved can simply register again.

### Absent is not false

The free plan leaves out `is_hosting`, `is_cdn`, the five proxy flags and the carrier, satellite, SSH, SMTP, web, DNS resolver and BitTorrent flags, of the detail behind each flag it answers only Tor's and relay's, and it leaves out `is_bot`, `bot`, the AS's `type`, `company`, `abuse` and the finer `location` members, such as `city`; every answer to a key carries `cap_reached`, false (a true one raises, above); `user_agent` is there only when the lookup sent one, with every field. Every field beyond `ip` is optional, because your key decides which of them the API sends, `is_vpn` and the AS's `type` included: an answer that leaves one out reads `null` there, never `false` or an empty string. `null` means "not in your plan", not "checked, and no".

```zig
const hosting = result.value.is_hosting orelse false; // when you only want the flag
if (result.value.is_hosting == null) { ... }          // on the free plan: not in your plan
if (result.value.is_vpn) |flagged| { ... }            // null when the answer leaves it out
```

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig)

## License

This project is licensed under the [MIT License](LICENSE).
