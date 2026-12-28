# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) VPNDetection Zig Client Library

[![CI](https://github.com/vpndetection-io/sdk-zig/actions/workflows/ci.yml/badge.svg)](https://github.com/vpndetection-io/sdk-zig/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-zig.svg)](LICENSE)

VPN, proxy and Tor checks for a small static Zig program: you bring the allocator and the I/O, and each answer is yours to free. It asks the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) API, and needs nothing but the standard library.

## Getting Started

```bash
zig fetch --save git+https://github.com/vpndetection-io/sdk-zig#v5.4.1
```

Then give your program the module, below its `addExecutable` in `build.zig`:

```zig
const vpndetection = b.dependency("vpndetection", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("vpndetection", vpndetection.module("vpndetection"));
```

It builds with Zig 0.16.0, 0.17.0 and 0.17.1. Those are the versions it's tested on, and 0.15 can't compile it. Your key goes in `VPNDETECTION_API_KEY`, and [a free one](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) does everything in this first part (you won't be asked for a card).

Say a tournament starts in ten minutes, and somebody is filling the slots of your game server with players who will never move. They come over Tor and a VPN, so banning an address does nothing. This gate stands in front of the server and looks at each address before a slot is given away:

```zig
const std = @import("std");
const vpndetection = @import("vpndetection");

const Outcome = enum { allow, ask, refuse, record };

/// What a player has to do before they get a slot.
fn admit(client: *vpndetection.Client, ip: []const u8) Outcome {
    var why: vpndetection.Diagnostics = .{};
    defer why.deinit();

    const result = client.lookupWith(ip, .{ .diagnostics = &why }) catch |err| {
        std.log.warn("{s} got a slot unchecked: {t}: {s}", .{ ip, err, why.message() });
        return .record;
    };
    defer result.deinit();

    const player = result.value;
    if (player.is_relay orelse false) return .allow; // Private Relay, or an office network
    if (player.is_tor orelse false) return .refuse;
    if (player.is_vpn orelse false) return .ask; // to sign in before they play
    return .allow;
}

pub fn main(init: std.process.Init) !void {
    var client: vpndetection.Client = try .init(init.gpa, init.io, .{
        .api_key = init.environ_map.get("VPNDETECTION_API_KEY"),
        .timeout = .fromSeconds(2),
        .retries = 0,
    });
    defer client.deinit();

    const ip = "89.187.165.195";
    std.debug.print("{s}: {t}\n", .{ ip, admit(&client, ip) });
}
```

It prints `89.187.165.195: ask`, since that address is one of Windscribe's servers in Zurich. Players on a VPN for their own reasons sign in and play, and the empty ones have nobody to sign in for them. With no answer the slot is given anyway, and the log keeps the address. A player who is loading the map won't wait for the usual three tries of 30 seconds, so the gate asks once, for two seconds.

## Send the address without its port

`{f}` prints a connection's address as `89.187.165.195:51234`. `lookup` refuses that as `not a valid IP address`, as it does any text that is no address, and sends nothing. This takes the port off:

```zig
/// The peer's address as text. `buffer` needs 39 bytes for the longest one.
fn addressText(peer: std.Io.net.IpAddress, buffer: []u8) ![]const u8 {
    return switch (peer) {
        .ip4 => |v4| std.fmt.bufPrint(buffer, "{d}.{d}.{d}.{d}", .{ v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3] }),
        .ip6 => |v6| std.fmt.bufPrint(buffer, "{f}", .{
            std.Io.net.Ip6Address.Unresolved{ .bytes = v6.bytes, .interface_name = null },
        }),
    };
}
```

After `const stream = try server.accept(io);`, the peer is `stream.socket.address`. With a proxy in front of the gate, that's the proxy's own address, and [the player's](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) is in what the proxy passes on.

## Copy what you keep, then free the answer

An answer has an arena of its own, and every string in it goes when you call `deinit`. Forget the call and a debug build lists the leak as it exits. Return a string from the function that frees the answer, and you hand out memory that is gone. So copy it first:

```zig
/// The name of the player's VPN, which the caller frees.
fn serviceOf(gpa: std.mem.Allocator, client: *vpndetection.Client, ip: []const u8) !?[]const u8 {
    const result = try client.lookup(ip);
    defer result.deinit();
    const vpn = result.value.vpn orelse return null;
    return try gpa.dupe(u8, vpn.provider_name orelse return null);
}
```

Both `orelse` are needed. On a free key `vpn` is `null` even for a VPN, and `result.value.vpn.?` panics. (The name comes with a [plan that answers it](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig).)

| You called | You free it with |
| --- | --- |
| `lookup`, `myIp`, `lookupBatch` | `deinit()` |
| `myEntitlement`, the database lists, the sign-in calls | `deinit()`, and read it through `.value` |
| `downloadUrl`, `downloadBytes`, `authorizationUrl` | `gpa.free`, with the allocator you gave `init` |

Two lookups of one address give you two copies, so freeing one never touches the other. Don't copy the `Client` itself once it's made. Pass a pointer, as `admit` does, and any number of tasks may share it.

## Give it an `Io` that can do two things at once

`init.io` in `main` can. Elsewhere, make a `std.Io.Threaded` with `.init(gpa, .{})` and pass its `io()`. With `init_single_threaded` the program runs, but the timeout doesn't, since nothing can watch the clock while the request waits. A server that never answers then holds the gate for good.

A long list is looked up by several tasks at once, so the allocator has to be safe to share between threads. `init.gpa` is.

## Put certificates beside a static binary

```bash
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSmall
```

That makes the gate one file of under 1 MB, which runs in an empty container and gets no answers there. `std.http` reads the system's root certificates, and an empty container has none. So the gate opens for everyone, and the log repeats `Network: TlsInitializationFailed`. Copy them in:

```dockerfile
FROM alpine:3.22 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY zig-out/bin/gate /gate
ENTRYPOINT ["/gate"]
```

## Find out why there was no answer

A Zig error is a name and nothing more. The rest goes into the `Diagnostics` you pass: `message()`, `status` and `retry_after_s`. Give each call one of its own, because the next call wipes it.

| Error | It means | So |
| --- | --- | --- |
| `QuotaExceeded` | your quota is used, and the gate is open until it resets | [read about overage](https://docs.vpndetection.io/api/rate-limits?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig#past-your-quota), before a tournament rather than after |
| `RateLimited` | too many players in one moment | look the address up again in `retry_after_s` seconds |
| `Unauthorized` | the key is wrong, or somebody revoked it | change the key |
| `Forbidden` | the key may not do this, or not from this machine | [see what it says](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig#errors) |
| `BadRequest` | that wasn't an address, a call's timeout wasn't positive, or a free key sent a list | fix the call |
| `ServerError`, `Network` | the API failed, or never answered | go on without |
| `OutOfMemory` | your allocator had none left | free your answers sooner, or give it more |

`vpndetection.isRetryable(err)` is true for the three that may pass by themselves, which the client tries again unless you set `retries` to 0. Whether to open the gate without an answer depends on what is behind it, and [the go-live checklist](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) goes through the cases. The `why.deinit()` frees a reduced answer, should the API ever send one, which it doesn't today.

## Check the whole player list

On a [paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig), one call takes as many addresses as you have:

```zig
var batch = try client.lookupBatch(&.{ "89.187.165.195", "185.220.100.240", "10.0.0.5" }, .{});
defer batch.deinit();

for (batch.keys(), batch.values()) |ip, entry| switch (entry) {
    .ok => |answer| if (answer.value.is_tor orelse false) std.debug.print("{s} plays over Tor\n", .{ip}),
    .failed => |failure| std.log.warn("{s}: {t}: {s}", .{ ip, failure.err, failure.diagnostics.message() }),
};
```

`try` only guards the memory here, because an address that fails is an entry of its own, beside the ones that didn't, and a very long line of junk from a log never costs the others their answers. They come in the order you listed them, each once. On a free key the public ones all fail, as `BadRequest`. The answers belong to the batch, so don't free them one by one.

## Ask whether Googlebot is Googlebot

If the gate also guards your server list on the web, a crawler's `User-Agent` can go along with its address. A plan that answers `user_agent` then tells you whether the crawler's owner vouches for it:

```zig
/// For a visitor whose `User-Agent` says it's a crawler.
fn admitCrawler(client: *vpndetection.Client, ip: []const u8, user_agent: []const u8) Outcome {
    const result = client.lookupWith(ip, .{ .user_agent = user_agent }) catch return admit(client, ip);
    defer result.deinit();

    if (result.value.is_relay orelse false) return .allow;
    const claim = result.value.user_agent orelse return admit(client, ip);
    if (std.mem.eql(u8, claim.verdict, "verified")) return .allow;
    if (std.mem.eql(u8, claim.verdict, "spoofed")) return .refuse;
    return admit(client, ip);
}
```

Leave ordinary browsers to `admit`. The cache holds one answer for each pair of address and agent, so somebody who sends a new agent every time costs you a lookup every time. `lookupBatch` takes agents as `.user_agents`, a map by address.

The two verdicts left are `unverifiable` and `not_bot`, and [the guide to crawlers](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) has a line on each. They are strings and not an enum, so a verdict we add later can't break your build.

## What `init` sets for you

| In `Options` | Default | What it's for |
| --- | --- | --- |
| `cache` | `.{ .max_entries = 10_000, .ttl = .fromSeconds(3600) }` | the same player twice costs one lookup; `null` turns it off |
| `timeout` | `.fromSeconds(30)` | one try, from connecting to the last byte |
| `retries` | `2` | more tries, when another could help |
| `concurrency` | `8` | how many parts of a long list, of up to 1,000 addresses and 3 MB each, are out at once |

`timeout` and `retries` can also go on a single call. Tasks that ask about one address at the same moment share one request. A private address costs nothing: the package answers it, with `is_bogon` true and every field filled in, and `vpndetection.isBogon(ip)` is that test by itself.

## See what the key has left

```zig
const account = try client.myEntitlement();
defer account.deinit();

const usage = account.value.usage;
std.debug.print("{s}: {d} of {d} until {s}\n", .{ account.value.plan.name, usage.requests, usage.quota, usage.window_end });
```

`usage.hard_limit` says where lookups stop, and `null` that they don't. Code that depends on the plan should compare `plan.key`, which stays the same when a plan is renamed. `client.myIp()` looks up the address your program calls from, for the key's list of allowed addresses. It counts as a lookup and isn't cached.

## Refuse Tor with a file

A gate that only refuses Tor can do it without the network. Any key with the **Download databases** permission may fetch the list, and this does so when there's a new one:

```zig
/// Replaces the file when a newer one is out, and says whether it did.
fn refresh(gpa: std.mem.Allocator, io: std.Io, client: *vpndetection.Client, path: []const u8) !bool {
    const published = try client.database().checksums("tor_ip_v1", .mmdb, .{});
    defer published.deinit();

    if (std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited)) |held| {
        defer gpa.free(held);
        var sum: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(held, &sum, .{});
        const hex = std.fmt.bytesToHex(sum, .lower);
        if (std.mem.eql(u8, &hex, published.value.sha256 orelse "")) return false;
    } else |err| if (err != error.FileNotFound) return err;

    _ = try client.database().download("tor_ip_v1", .mmdb, path, .{});
    return true;
}
```

`download` writes `<path>.part` and renames it once it's whole, so the gate never opens half a file. A slow one isn't cut off, since `timeout` ends with the first byte. Any MMDB reader can search it, `libmaxminddb` included, since Zig links C. `downloadBytes` keeps the file in memory, and `downloadUrl` gives you a link that expires. Each of the three takes a `.build` in its options, the name a webhook gave you, and a build can be had for seven days.

`list` shows every database and your license to it. Download by the `id` of one of its `versions`, such as `tor_ip_v1`, and ask `metadata` how big the file is. One you have no license for is `Forbidden`, and you can [ask for an evaluation](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig). [Download a database by API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig) has the rest.

## For apps that sign people in

When the people who use your program have VPNDetection accounts, it can sign them in. These calls don't send your API key. [Keys and sign-in](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig#oauth-tokens) says what each scope allows.

### Sign in with OAuth (device flow)

We have to know a program before it may use this one, as we know our own command line tool. It suits a program without a browser:

```zig
const device = try client.oauth().deviceAuthorization(client_id, .{ .scope = "account.read apikeys.read apikeys.reveal" });
defer device.deinit();
std.debug.print("Open {s} and enter {s}\n", .{ device.value.verification_uri, device.value.user_code });

const token = try client.oauth().pollDeviceToken(client_id, device.value, .{});
defer token.deinit();
```

`pollDeviceToken` blocks until the person has decided. `error.OauthAccessDenied` is their no, and `error.OauthExpiredToken` a code that ran out. `token.value.apikey` is the key they picked, or `null` if it can't be shown. Signing out means calling `revoke` with the refresh token.

### Sign in with OAuth (authorization code)

Any app of yours may use this one, with a PKCE pair made for the occasion. There's nothing in the pair to free:

```zig
const pkce = client.oauth().createPkce();
const page = try client.oauth().authorizationUrl(client_id, redirect_uri, &pkce.challenge, .{ .scope = "apikeys.use", .state = state });
defer gpa.free(page);

// Open page in the browser, which comes back to redirect_uri with a code and your state.
const token = try client.oauth().exchangeAuthorizationCode(client_id, code, &pkce.verifier, redirect_uri, .{});
defer token.deinit();
```

Compare the state before you exchange the code, which works a single time. There's no key in this token. It opens our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig), which uses the key that person picked without showing it to you.

### Register a client

An app that publishes its metadata at an https address uses that address as its client ID. Any other registers:

```zig
const app = try client.oauth().register(&.{"http://127.0.0.1:8765/callback"}, .{ .client_name = "Your app" });
defer app.deinit();
```

`app.value.client_id` is the ID. Redirects go to https, or to this machine over http on any port. Until somebody approves the app, nothing about it is kept, so registering twice does no harm.

## `null` is not `false`

```zig
const server = result.value.is_hosting orelse false; // null and false read the same here
const unanswered = result.value.is_hosting == null; // true when your plan leaves it out
```

A rule on a field your plan leaves out never fires, and nothing says so. [Plans and fields](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig#a-missing-field-is-not-false) shows what each rule needs.

Where your plan answers `resproxy` and `mobproxy`, each says how it matched, in `match`. `block` means it wasn't this address but a neighbor in the same IPv6 /64, one home or one phone, in the last 7 days, so ask that player for more before you refuse them.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-zig)

## License

This project is licensed under the [MIT License](LICENSE).
