//! Compiles the README's examples without running them, so a rename that
//! invalidates the README fails the build rather than a reader's first attempt.
//! Mirror any README edit here.

const std = @import("std");
const vpndetection = @import("vpndetection");

const Io = std.Io;

test "the README's examples still compile" {
    // Runtime-false rather than `if (false)`, whose body Zig would not analyze.
    var never = false;
    _ = &never;
    if (never) {
        try examples(std.testing.allocator, std.testing.environ.getPosix("VPNDETECTION_API_KEY"));
    }
}

fn examples(gpa: std.mem.Allocator, key: ?[]const u8) !void {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();

    var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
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
    std.debug.print("{?}\n", .{result.value.is_vpn});

    if (result.value.is_hosting) |flagged| {
        std.debug.print("{}\n", .{flagged});
    }
    const hosting = result.value.is_hosting orelse false;
    _ = hosting;

    std.debug.print("{s}\n", .{result.value.location.?.country});
    std.debug.print("{s}\n", .{result.value.asn.?.name});
    std.debug.print("{s}\n", .{result.value.vpn.?.provider.?});

    var batch = try client.lookupBatch(&.{ "45.83.91.1", "8.8.8.8", "1.1.1.1" }, .{});
    defer batch.deinit();
    for (batch.keys(), batch.values()) |ip, entry| {
        switch (entry) {
            .ok => |answer| std.debug.print("{s}: {?}\n", .{ ip, answer.value.is_vpn }),
            .failed => |failure| std.debug.print("{s}: {s}\n", .{ ip, failure.diagnostics.message() }),
        }
    }

    var wider = try client.lookupBatch(&.{"1.1.1.1"}, .{ .concurrency = 4, .retries = 4 });
    defer wider.deinit();

    const request_user_agent = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    const verdict = try client.lookupWith("66.249.66.1", .{ .user_agent = request_user_agent });
    defer verdict.deinit();
    if (verdict.value.user_agent) |ua| {
        std.debug.print("{s}: {s}\n", .{ ua.agent, ua.verdict });
    }
    const mine = try client.myIpWith(.{ .user_agent = request_user_agent });
    defer mine.deinit();
    var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer agents.deinit(gpa);
    try agents.put(gpa, "66.249.66.1", request_user_agent);
    var agent_batch = try client.lookupBatch(&.{ "66.249.66.1", "8.8.8.8" }, .{ .user_agents = agents });
    defer agent_batch.deinit();

    var sized = try vpndetection.Client.init(gpa, threaded.io(), .{
        .api_key = key,
        .cache = .{ .max_entries = 50_000, .ttl = .fromSeconds(6 * 60 * 60) },
    });
    defer sized.deinit();
    var uncached = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key, .cache = null });
    defer uncached.deinit();

    const bogon = try client.lookup("192.168.1.1");
    defer bogon.deinit();
    std.debug.print("{} {?}\n", .{ bogon.is_bogon, bogon.value.is_vpn });
    std.debug.print("{} {}\n", .{ client.isBogon("10.0.0.1"), vpndetection.isBogon("8.8.8.8") });

    var diagnostics: vpndetection.Diagnostics = .{};
    const answer = client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }) catch |err| {
        std.debug.print("{s} retryable={} status={?} {s}\n", .{
            vpndetection.kindName(err),
            vpndetection.isRetryable(err),
            diagnostics.status,
            diagnostics.message(),
        });
        return err;
    };
    defer answer.deinit();

    var capped: vpndetection.Diagnostics = .{};
    defer capped.deinit();
    if (client.lookupWith("45.83.91.1", .{ .diagnostics = &capped })) |full| {
        full.deinit();
    } else |err| switch (err) {
        error.QuotaExceeded => if (capped.result) |held| {
            std.debug.print("{?}\n", .{held.value.cap_reached}); // true: the answer that carried it
        },
        else => return err,
    }
    if (result.value.is_vpn) |flagged| {
        std.debug.print("{}\n", .{flagged});
    }

    var bounded = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key, .timeout = .fromSeconds(10) });
    defer bounded.deinit();
    const quick = try bounded.lookupWith("1.1.1.1", .{ .timeout = .fromMilliseconds(500) });
    defer quick.deinit();

    const acct = try client.myEntitlement();
    defer acct.deinit();
    std.debug.print("{s} {s}\n", .{ acct.value.plan.name, acct.value.plan.key });
    std.debug.print("{d} {s}\n", .{ acct.value.usage.requests, acct.value.usage.window_end });

    const databases = try client.database().list(.{});
    defer databases.deinit();
    const id = databases.value[0].versions[0].id;

    const url = try client.database().downloadUrl(id, .mmdb, .{});
    defer gpa.free(url);

    const bytes = try client.database().downloadBytes(id, .mmdb, .{});
    defer gpa.free(bytes);

    const written = try client.database().download(id, .mmdb, "vpn_ip.mmdb", .{});
    _ = written;

    const dataset: []const u8 = id;
    const build: []const u8 = "20261105.0t53s5";
    _ = try client.database().download(dataset, .mmdb, "vpn_ip.mmdb", .{ .build = build });

    const size = try client.database().metadata(id, .{});
    defer size.deinit();

    try signIn(gpa, &threaded, key);
    try signInByCode(gpa, &threaded, key, "code");
    try registerClient(gpa, &threaded, key);
}

fn signIn(gpa: std.mem.Allocator, threaded: *std.Io.Threaded, key: ?[]const u8) !void {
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

    const refresh_token = token.value.refresh_token orelse "";
    client.oauth().revoke("your-client-id", refresh_token, .{}) catch |err| switch (err) {
        error.OauthAccessDenied, error.OauthExpiredToken => {},
        else => return err,
    };
}

fn registerClient(gpa: std.mem.Allocator, threaded: *std.Io.Threaded, key: ?[]const u8) !void {
    var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
    defer client.deinit();
    const registration = try client.oauth().register(&.{"http://127.0.0.1:8765/callback"}, .{ .client_name = "Your App" });
    defer registration.deinit();
}

fn signInByCode(gpa: std.mem.Allocator, threaded: *std.Io.Threaded, key: ?[]const u8, code: []const u8) !void {
    var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .api_key = key });
    defer client.deinit();
    const redirect_uri = "http://127.0.0.1:8765/callback";
    const pkce = client.oauth().createPkce();

    const url = try client.oauth().authorizationUrl("your-client-id", redirect_uri, &pkce.challenge, .{ .scope = "apikeys.use", .state = "your-state" });
    defer gpa.free(url);
    // Open url in the browser. Its redirect to redirect_uri carries code and state.
    const token = try client.oauth().exchangeAuthorizationCode("your-client-id", code, &pkce.verifier, redirect_uri, .{});
    defer token.deinit();
}
