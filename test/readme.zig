//! Compiles the README's examples without running them, so a rename that
//! invalidates the README fails the build rather than a reader's first attempt.
//! Mirror any README edit here.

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

fn gettingStarted(init: std.process.Init) !void {
    var client: vpndetection.Client = try .init(init.gpa, init.io, .{
        .api_key = init.environ_map.get("VPNDETECTION_API_KEY"),
        .timeout = .fromSeconds(2),
        .retries = 0,
    });
    defer client.deinit();

    const ip = "89.187.165.195";
    std.debug.print("{s}: {t}\n", .{ ip, admit(&client, ip) });
}

test "the README's examples still compile" {
    // Runtime-false rather than `if (false)`, whose body Zig would not analyze.
    var never = false;
    _ = &never;
    if (never) {
        try gettingStarted(undefined);
        try examples(std.testing.allocator, std.testing.io, undefined);
    }
}

/// The peer's address as text. `buffer` needs 39 bytes for the longest one.
fn addressText(peer: std.Io.net.IpAddress, buffer: []u8) ![]const u8 {
    return switch (peer) {
        .ip4 => |v4| std.fmt.bufPrint(buffer, "{d}.{d}.{d}.{d}", .{ v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3] }),
        .ip6 => |v6| std.fmt.bufPrint(buffer, "{f}", .{
            std.Io.net.Ip6Address.Unresolved{ .bytes = v6.bytes, .interface_name = null },
        }),
    };
}

/// The name of the player's VPN, which the caller frees.
fn serviceOf(gpa: std.mem.Allocator, client: *vpndetection.Client, ip: []const u8) !?[]const u8 {
    const result = try client.lookup(ip);
    defer result.deinit();
    const vpn = result.value.vpn orelse return null;
    return try gpa.dupe(u8, vpn.provider_name orelse return null);
}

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

fn aList(client: *vpndetection.Client) !void {
    var batch = try client.lookupBatch(&.{ "89.187.165.195", "185.220.100.240", "10.0.0.5" }, .{});
    defer batch.deinit();

    for (batch.keys(), batch.values()) |ip, entry| switch (entry) {
        .ok => |answer| if (answer.value.is_tor orelse false) std.debug.print("{s} plays over Tor\n", .{ip}),
        .failed => |failure| std.log.warn("{s}: {t}: {s}", .{ ip, failure.err, failure.diagnostics.message() }),
    };
}

fn planAndUsage(client: *vpndetection.Client) !void {
    const account = try client.myEntitlement();
    defer account.deinit();

    const usage = account.value.usage;
    std.debug.print("{s}: {d} of {d} until {s}\n", .{ account.value.plan.name, usage.requests, usage.quota, usage.window_end });
}

fn deviceFlow(client: *vpndetection.Client, client_id: []const u8) !void {
    const device = try client.oauth().deviceAuthorization(client_id, .{ .scope = "account.read apikeys.read apikeys.reveal" });
    defer device.deinit();
    std.debug.print("Open {s} and enter {s}\n", .{ device.value.verification_uri, device.value.user_code });

    const token = try client.oauth().pollDeviceToken(client_id, device.value, .{});
    defer token.deinit();
}

fn codeFlow(gpa: std.mem.Allocator, client: *vpndetection.Client, client_id: []const u8, redirect_uri: []const u8, state: []const u8, code: []const u8) !void {
    const pkce = client.oauth().createPkce();
    const page = try client.oauth().authorizationUrl(client_id, redirect_uri, &pkce.challenge, .{ .scope = "apikeys.use", .state = state });
    defer gpa.free(page);

    // Open page in the browser, which comes back to redirect_uri with a code and your state.
    const token = try client.oauth().exchangeAuthorizationCode(client_id, code, &pkce.verifier, redirect_uri, .{});
    defer token.deinit();
}

fn register(client: *vpndetection.Client) !void {
    const app = try client.oauth().register(&.{"http://127.0.0.1:8765/callback"}, .{ .client_name = "Your app" });
    defer app.deinit();
}

fn aNull(result: vpndetection.Lookup) void {
    const server = result.value.is_hosting orelse false; // null and false read the same here
    const unanswered = result.value.is_hosting == null; // true when your plan leaves it out
    std.debug.print("{} {}\n", .{ server, unanswered });
}

fn examples(gpa: std.mem.Allocator, io: std.Io, client: *vpndetection.Client) !void {
    var buffer: [39]u8 = undefined;
    _ = try addressText(try std.Io.net.IpAddress.parse("89.187.165.195", 51234), &buffer);
    if (try serviceOf(gpa, client, "89.187.165.195")) |name| gpa.free(name);
    _ = try refresh(gpa, io, client, "tor_ip_v1.mmdb");
    try aList(client);
    _ = admitCrawler(client, "66.249.66.1", "");
    try planAndUsage(client);
    try deviceFlow(client, "your-client-id");
    try codeFlow(gpa, client, "your-client-id", "http://127.0.0.1:8765/callback", "state", "code");
    try register(client);
    const result = try client.lookup("89.187.165.195");
    defer result.deinit();
    aNull(result);
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    var other: vpndetection.Client = try .init(gpa, threaded.io(), .{
        .cache = .{ .max_entries = 10_000, .ttl = .fromSeconds(3600) },
        .concurrency = 8,
    });
    defer other.deinit();
    _ = .{ vpndetection.isRetryable(error.Network), vpndetection.isBogon("10.0.0.5") };
}
