//! The Zig-specific API surface, as distinct from the shared conformance corpus
//! in conformance.zig.

const std = @import("std");
const vpndetection = @import("vpndetection");

const support = @import("support.zig");

const Harness = support.Harness;
const Io = std.Io;
const Route = support.Route;

// Enough addresses for seven chunks of the batch endpoint's 1000, so a
// concurrency bound has something to bound: one request per chunk, and only
// the chunks overlap.
const many = 6001;
const chunks_of_many = 7;

fn routeMany(harness: *Harness) !std.ArrayList([]const u8) {
    var ips: std.ArrayList([]const u8) = .empty;
    for (0..many) |i| {
        const ip = try harness.stub.printed("9.{d}.{d}.{d}", .{ 1 + i / 65536, (i / 256) % 256, i % 256 });
        try harness.stub.routeLookup(ip);
        try ips.append(harness.stub.arena.allocator(), ip);
    }
    return ips;
}

// Peak in-flight is the only measurement that tells a real limit from an option
// that was accepted and ignored.
test "batch concurrency is configurable per call" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    harness.stub.delay = .fromMilliseconds(20);
    const ips = try routeMany(harness);

    var client = try harness.client(.{ .cache = null });
    defer client.deinit();
    var batch = try client.lookupBatch(ips.items, .{ .concurrency = 3 });
    defer batch.deinit();

    try std.testing.expectEqual(chunks_of_many, harness.stub.callCount());
    try std.testing.expect(harness.stub.peak() <= 3);
    try std.testing.expect(harness.stub.peak() > 1);
}

test "a per call concurrency overrides the client default" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    harness.stub.delay = .fromMilliseconds(20);
    const ips = try routeMany(harness);

    var client = try harness.client(.{ .cache = null, .concurrency = 2 });
    defer client.deinit();
    var batch = try client.lookupBatch(ips.items, .{ .concurrency = 6 });
    defer batch.deinit();

    const peak = harness.stub.peak();
    try std.testing.expect(peak > 2);
    try std.testing.expect(peak <= 6);
}

test "without an override the client concurrency still applies" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    harness.stub.delay = .fromMilliseconds(20);
    const ips = try routeMany(harness);

    var client = try harness.client(.{ .cache = null, .concurrency = 2 });
    defer client.deinit();
    var batch = try client.lookupBatch(ips.items, .{});
    defer batch.deinit();

    try std.testing.expect(harness.stub.peak() <= 2);
}

// Chunking is the library's job, so a batch has no size limit of its own: 2,500
// addresses are three requests of at most 1000, never a refusal and never a
// request per address.
test "a batch of any size is chunked rather than refused" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const ips = try routeMany(harness);
    const addresses = ips.items[0..2500];

    var client = try harness.client(.{ .cache = null });
    defer client.deinit();
    var batch = try client.lookupBatch(addresses, .{});
    defer batch.deinit();

    try std.testing.expectEqual(3, harness.stub.callCount());
    for (harness.stub.seen()) |call| {
        try std.testing.expectEqualStrings("/batch", call.path);
    }
    try std.testing.expectEqual(2500, batch.count());
    for (addresses) |ip| {
        try std.testing.expectEqualStrings(ip, batch.get(ip).?.ok.value.ip);
    }
}

// Zero would leave nothing to run the chunks, so the whole batch is refused,
// every address answered with that refusal, before any request.
test "a per call concurrency below one is refused before any request" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("9.9.9.9");

    var client = try harness.client(.{ .cache = null });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "10.0.0.1", "9.9.9.9" }, .{ .concurrency = 0 });
    defer batch.deinit();

    try std.testing.expectEqual(0, harness.stub.callCount());
    try std.testing.expectEqual(3, batch.count());
    for (batch.values()) |entry| {
        try std.testing.expectEqual(vpndetection.CallError.BadRequest, entry.failed.err);
        try std.testing.expect(!vpndetection.isRetryable(entry.failed.err));
    }
}

// `init` asserts a concurrency of at least 1 only in a build with runtime safety,
// so a release build's client can hold 0. A safe build sets it on the client.
test "a client concurrency of zero is refused before any request" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("9.9.9.9");

    var client = try harness.client(.{ .cache = null, .concurrency = if (std.debug.runtime_safety) 1 else 0 });
    defer client.deinit();
    client.concurrency = 0;
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "10.0.0.1", "9.9.9.9" }, .{});
    defer batch.deinit();

    try std.testing.expectEqual(0, harness.stub.callCount());
    try std.testing.expectEqual(3, batch.count());
    for (batch.values()) |entry| {
        try std.testing.expectEqual(vpndetection.CallError.BadRequest, entry.failed.err);
        try std.testing.expectEqualStrings("concurrency must be at least 1", entry.failed.diagnostics.message());
    }

    // A batch's own concurrency takes the client's place, so it still runs.
    var own = try client.lookupBatch(&.{"1.1.1.1"}, .{ .concurrency = 1 });
    defer own.deinit();
    try std.testing.expectEqualStrings("1.1.1.1", own.get("1.1.1.1").?.ok.value.ip);
    try std.testing.expectEqual(1, harness.stub.callCount());
}

test "a download history row carries every member the API sends" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/downloads", .ok(
        \\{"downloads":[
        \\{"dataset_id":"vpn_ip_v1","format":"mmdb","outcome":"ok","sample":true,"open":false,"bytes":760,
        \\"http_status":302,"apikey_id":"0ab424cc","client_ip":"203.0.113.7","user_agent":"curl/8.14.1",
        \\"created":"2026-10-20T10:00:00Z"},
        \\{"dataset_id":"tor_ip_v1","format":"csvgz","outcome":"ok","sample":false,"open":true,"bytes":null,
        \\"http_status":null,"apikey_id":null,"client_ip":null,"user_agent":null,"created":"2026-10-20T09:00:00Z"}]}
    ));
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();

    const history = try client.database().downloads(null, .{});
    defer history.deinit();
    const asked = history.value[0];
    try std.testing.expect(asked.sample);
    try std.testing.expectEqual(@as(?i64, 302), asked.http_status);
    try std.testing.expectEqualStrings("0ab424cc", asked.apikey_id.?);
    try std.testing.expectEqualStrings("203.0.113.7", asked.client_ip.?);
    try std.testing.expectEqualStrings("curl/8.14.1", asked.user_agent.?);
    const delivered = history.value[1];
    try std.testing.expect(!delivered.sample);
    try std.testing.expectEqual(@as(?i64, null), delivered.http_status);
    try std.testing.expectEqual(@as(?[]const u8, null), delivered.apikey_id);
    try std.testing.expectEqual(@as(?[]const u8, null), delivered.client_ip);
    try std.testing.expectEqual(@as(?[]const u8, null), delivered.user_agent);

    // Each new member has a default, so a row written out by hand still builds.
    const built: vpndetection.Download = .{ .dataset_id = "vpn_ip_v1", .format = "mmdb", .outcome = "ok", .created = "" };
    try std.testing.expect(!built.sample and built.http_status == null and built.user_agent == null);
}

test "retries are configurable per call" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/9.9.9.9", .{ .status = 500, .body = "{\"error\":\"lookup failed\"}" });

    var client = try harness.client(.{ .cache = null, .retries = 0 });
    defer client.deinit();
    try std.testing.expectError(
        error.ServerError,
        client.lookupWith("9.9.9.9", .{ .retries = 2 }),
    );

    // One initial attempt plus two retries, rather than the client's zero.
    try std.testing.expectEqual(3, harness.stub.callCount());
}

// A 429 with no Retry-After is a spent quota, and retrying it is hammering a
// quota that will not answer again until it resets.
test "a spent quota is never retried" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/9.9.9.9", .{
        .status = 429,
        .body = "{\"error\":\"the quota is used until it resets\"}",
    });

    var client = try harness.client(.{ .cache = null, .retries = 5 });
    defer client.deinit();
    try std.testing.expectError(error.QuotaExceeded, client.lookup("9.9.9.9"));
    try std.testing.expectEqual(1, harness.stub.callCount());
}

// A lookup with no key past its address's quota is a 429 without `Retry-After`,
// on the address lookup and on a batch of that one address alike: sent once
// whatever the retries, `quota_exceeded`, and the API's own words kept whole for
// the caller, the link to the free key that answers on included.
const keyless_spent_message = "this address's quota without an API key is used until it resets; " ++
    "a free key answers on: https://app.vpndetection.io/auth/signup" ++
    "?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit";
const keyless_spent_body = "{\"error\":\"" ++ keyless_spent_message ++ "\"}";

test "a keyless lookup past its quota is sent once and keeps the API's message" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/9.9.9.9", .{ .status = 429, .body = keyless_spent_body });

    var client = try harness.client(.{ .cache = null, .retries = 5 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    const err = client.lookupWith("9.9.9.9", .{ .diagnostics = &diagnostics });
    try std.testing.expectError(error.QuotaExceeded, err);
    try std.testing.expectEqual(1, harness.stub.callCount());
    try std.testing.expectEqualStrings(keyless_spent_message, diagnostics.message());
    try std.testing.expectEqual(@as(?u16, 429), diagnostics.status);
    try std.testing.expectEqual(@as(?u64, null), diagnostics.retry_after_s);
    try std.testing.expect(!vpndetection.isRetryable(error.QuotaExceeded));
    try std.testing.expectEqualStrings("quota_exceeded", vpndetection.kindName(error.QuotaExceeded));
}

test "a keyless batch past its quota is sent once and keeps the API's message" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{ .status = 429, .body = keyless_spent_body, .verbatim = true });

    var client = try harness.client(.{ .cache = null, .retries = 5 });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{"9.9.9.9"}, .{});
    defer batch.deinit();
    try std.testing.expectEqual(1, harness.stub.callCount());
    const failure = switch (batch.get("9.9.9.9").?) {
        .ok => return error.TestUnexpectedResult,
        .failed => |failed| failed,
    };
    try std.testing.expectEqual(error.QuotaExceeded, failure.err);
    try std.testing.expectEqualStrings(keyless_spent_message, failure.diagnostics.message());
    try std.testing.expectEqual(@as(?u16, 429), failure.diagnostics.status);
    try std.testing.expectEqual(@as(?u64, null), failure.diagnostics.retry_after_s);
}

// The API refuses a spent quota on a batch entry by entry, inside a 200.
test "a keyless batch entry past its quota keeps the API's message whole" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const body = "{\"results\":{},\"errors\":{\"9.9.9.9\":{\"status\":429,\"error\":\"" ++
        keyless_spent_message ++ "\"}}}";
    try harness.stub.route("/batch", .{ .body = body, .verbatim = true });

    var client = try harness.client(.{ .cache = null, .retries = 5 });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{"9.9.9.9"}, .{});
    defer batch.deinit();
    try std.testing.expectEqual(1, harness.stub.callCount());
    const failure = switch (batch.get("9.9.9.9").?) {
        .ok => return error.TestUnexpectedResult,
        .failed => |failed| failed,
    };
    try std.testing.expectEqual(error.QuotaExceeded, failure.err);
    try std.testing.expectEqualStrings(keyless_spent_message, failure.diagnostics.message());
}

test "a rate limit is retried after the server supplied wait" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/9.9.9.9", .{
        .status = 429,
        .body = "{\"error\":\"rate limit exceeded\"}",
        .headers = &.{.{ .name = "Retry-After", .value = "1" }},
    });

    var client = try harness.client(.{ .cache = null, .retries = 1 });
    defer client.deinit();
    const started = Io.Clock.awake.now(harness.io());
    try std.testing.expectError(error.RateLimited, client.lookup("9.9.9.9"));

    try std.testing.expectEqual(2, harness.stub.callCount());
    // The header, not the backoff schedule, decides the wait.
    const waited = started.untilNow(harness.io(), .awake);
    try std.testing.expect(waited.toMilliseconds() >= 1000);
}

// Past what `Io.Duration` counts in seconds, the header still marks a throttle,
// but the client's own backoff decides the wait rather than a panic.
test "a Retry-After too long to count is waited out on the client's own backoff" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/9.9.9.9", .{
        .status = 429,
        .body = "{\"error\":\"rate limit exceeded\"}",
        .headers = &.{.{ .name = "Retry-After", .value = "9223372036854775808" }},
    });

    var client = try harness.client(.{ .cache = null, .retries = 1 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    const started = Io.Clock.awake.now(harness.io());
    try std.testing.expectError(error.RateLimited, client.lookupWith("9.9.9.9", .{ .diagnostics = &diagnostics }));

    try std.testing.expectEqual(2, harness.stub.callCount());
    try std.testing.expectEqual(@as(?u64, null), diagnostics.retry_after_s);
    try std.testing.expect(started.untilNow(harness.io(), .awake).toMilliseconds() < 5000);
}

// Past 2^31 - 1 ms a `Retry-After` is read like one that will not parse: still
// a throttle, waited out on the client's own backoff. `Io.sleep` takes any
// wait, so 4.3.2 held the call 24.8 days for 2147484 and for good for
// 9223372036854775807 (measured 2026-09-26). 2147483 is still waited as given,
// which is why it is not asserted here.
test "a Retry-After past 2^31 - 1 ms is waited out on the client's own backoff" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ "2147484", "9223372036854775807" }) |value| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.route("/9.9.9.9", .{
            .status = 429,
            .body = "{\"error\":\"rate limit exceeded\"}",
            .headers = &.{.{ .name = "Retry-After", .value = value }},
        });

        var client = try harness.client(.{ .cache = null, .retries = 1 });
        defer client.deinit();
        var diagnostics: vpndetection.Diagnostics = .{};
        const started = Io.Clock.awake.now(harness.io());
        try std.testing.expectError(error.RateLimited, client.lookupWith("9.9.9.9", .{ .diagnostics = &diagnostics }));

        try std.testing.expectEqual(2, harness.stub.callCount());
        try std.testing.expect(started.untilNow(harness.io(), .awake).toMilliseconds() < 5000);
    }
}

test "the API key reaches the wire as a bearer token" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var keyed = try harness.client(.{ .api_key = "sk-test-1234" });
    defer keyed.deinit();
    (try keyed.lookup("1.1.1.1")).deinit();
    try std.testing.expectEqualStrings("Bearer sk-test-1234", harness.stub.authorizationFor("/1.1.1.1").?);

    var keyless = try harness.client(.{});
    defer keyless.deinit();
    (try keyless.lookup("1.1.1.1")).deinit();
    try std.testing.expectEqualStrings("", harness.stub.seen()[1].authorization);

    // std.http.Client sends its own user agent unless the header is overridden,
    // and the version in ours comes from the manifest through build options.
    try std.testing.expect(std.mem.startsWith(u8, harness.stub.lastUserAgent(), "vpndetection-zig/"));
}

// A key of blanks alone is no key, and the blanks around one, a file's newline
// among them, are no part of it: through 4.5.2 a blank went out as `Bearer `
// and the blank, which reads as a wrong key rather than none.
test "a blank key is no key, and the blanks around a key are dropped" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    for ([_]?[]const u8{ null, "", "   ", "\t", " \r\n " }) |api_key| {
        var client = try harness.client(.{ .api_key = api_key, .cache = null });
        defer client.deinit();
        (try client.lookup("1.1.1.1")).deinit();
    }
    for (harness.stub.seen()) |call| {
        try std.testing.expectEqualStrings("", call.authorization);
    }
    try std.testing.expectEqual(5, harness.stub.callCount());

    var client = try harness.client(.{ .api_key = " sk-test-1234\r\n", .cache = null });
    defer client.deinit();
    (try client.lookup("1.1.1.1")).deinit();
    try std.testing.expectEqualStrings("Bearer sk-test-1234", harness.stub.seen()[5].authorization);
}

// `std.http.Client` writes a header value out as given: through 4.5.2 a CR LF
// inside the key put a second header on the wire, and any other control
// character went out whole.
test "a key holding a control character is refused before anything is sent" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.route("/myip", .ok("{\"ip\":\"45.83.91.1\",\"is_vpn\":true}"));
    try harness.stub.route("/api/v1/database/list", .ok("{\"databases\":[]}"));

    for ([_][]const u8{ "sk-test\r\nX-Injected: 1", "sk\x01test", "sk-test\x7f", "sk\ttest" }) |api_key| {
        var client = try harness.client(.{ .api_key = api_key, .retries = 2 });
        defer client.deinit();
        var diagnostics: vpndetection.Diagnostics = .{};
        try std.testing.expectError(error.BadRequest, client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
        try std.testing.expectEqualStrings("the API key holds a control character", diagnostics.message());
        try std.testing.expectError(error.BadRequest, client.myIp());
        try std.testing.expectError(error.BadRequest, client.myEntitlement());
        try std.testing.expectError(error.BadRequest, client.database().list(.{}));
        try std.testing.expectError(error.BadRequest, client.database().downloadUrl("vpn_ip_v1", .mmdb, .{}));
        var batch = try client.lookupBatch(&.{"1.1.1.1"}, .{});
        defer batch.deinit();
        switch (batch.get("1.1.1.1").?) {
            .ok => return error.TestUnexpectedResult,
            .failed => |failure| try std.testing.expectEqual(error.BadRequest, failure.err),
        }
    }
    try std.testing.expectEqual(0, harness.stub.callCount());
}

// A proxy's page or a cut-off body is the server's fault like any 5xx. Through
// 4.5.2 every call read its answer after the retries were spent, so each of
// these failed after exactly one request, a batch's `[]` and `{}` as an
// unretried error for every address in the chunk.
test "a 2xx no call can read is retried, carrying its status" {
    const gpa = std.testing.allocator;
    const bodies = [_][]const u8{ "<html>Bad gateway</html>", "{\"ip\":\"1.1.1.1\",\"is_v", "", "null", "[]", "{}" };
    const paths = [_][]const u8{
        "/1.1.1.1",              "/myip",                     "/api/v1/entitlement",       "/batch",
        "/api/v1/database/list", "/api/v1/database/metadata", "/api/v1/database/checksum", "/api/v1/database/downloads",
    };
    for (bodies) |body| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        for (paths) |path| {
            try harness.stub.route(path, .{ .body = body, .verbatim = true });
        }
        var client = try harness.client(.{ .retries = 1 });
        defer client.deinit();
        var statuses: [paths.len]?u16 = undefined;
        var failed: [paths.len]?anyerror = @splat(null);
        var diagnostics: [paths.len]vpndetection.Diagnostics = @splat(.{});

        if (client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics[0] })) |answer| answer.deinit() else |err| failed[0] = err;
        if (client.myIpWith(.{ .diagnostics = &diagnostics[1] })) |answer| answer.deinit() else |err| failed[1] = err;
        if (client.myEntitlementWith(.{ .diagnostics = &diagnostics[2] })) |answer| answer.deinit() else |err| failed[2] = err;
        {
            var batch = try client.lookupBatch(&.{"1.1.1.1"}, .{});
            defer batch.deinit();
            switch (batch.get("1.1.1.1").?) {
                .ok => {},
                .failed => |failure| {
                    failed[3] = failure.err;
                    diagnostics[3] = failure.diagnostics;
                },
            }
        }
        const database = client.database();
        if (database.list(.{ .diagnostics = &diagnostics[4] })) |answer| answer.deinit() else |err| failed[4] = err;
        if (database.metadata("vpn_ip", .{ .diagnostics = &diagnostics[5] })) |answer| answer.deinit() else |err| failed[5] = err;
        if (database.checksums("vpn_ip_v1", .mmdb, .{ .diagnostics = &diagnostics[6] })) |answer| answer.deinit() else |err| failed[6] = err;
        if (database.downloads(null, .{ .diagnostics = &diagnostics[7] })) |answer| answer.deinit() else |err| failed[7] = err;

        for (paths, 0..) |path, i| {
            statuses[i] = diagnostics[i].status;
            var sent: usize = 0;
            for (harness.stub.seen()) |call| {
                if (std.mem.eql(u8, call.path, path)) sent += 1;
            }
            std.testing.expectEqual(@as(?anyerror, error.ServerError), failed[i]) catch |err| {
                std.debug.print("{s} answering \"{s}\"\n", .{ path, body });
                return err;
            };
            try std.testing.expectEqual(2, sent);
            try std.testing.expectEqual(@as(?u16, 200), statuses[i]);
        }
    }
}

// The php and ruby rule: a chunk is retried whole only when it cannot be read
// as a whole. One entry that is not a lookup is that address's error alone.
test "a batch entry no call can read fails that address alone, once" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{
        .body = "{\"results\":{\"8.8.8.8\":\"not an object\",\"1.1.1.1\":{\"is_vpn\":true},\"9.9.9.9\":{\"ip\":\"9.9.9.9\",\"is_vpn\":false}}}",
        .verbatim = true,
    });
    var client = try harness.client(.{ .retries = 2 });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "8.8.8.8", "1.1.1.1", "9.9.9.9" }, .{});
    defer batch.deinit();

    try std.testing.expectEqual(1, harness.stub.callCount());
    for ([_][]const u8{ "8.8.8.8", "1.1.1.1" }) |ip| switch (batch.get(ip).?) {
        .ok => return error.TestUnexpectedResult,
        .failed => |failure| {
            try std.testing.expectEqual(error.ServerError, failure.err);
            try std.testing.expectEqual(@as(?u16, 200), failure.diagnostics.status);
        },
    };
    try std.testing.expect(batch.get("9.9.9.9").? == .ok);
}

test "isBogon is on the client and agrees with the standalone function" {
    const gpa = std.testing.allocator;
    const data = try support.corpus.load(gpa);
    defer data.deinit();
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    for (data.value.isBogon) |case| {
        try std.testing.expectEqual(case.expect, client.isBogon(case.ip));
        try std.testing.expectEqual(vpndetection.isBogon(case.ip), client.isBogon(case.ip));
    }
}

// The single most important semantic in the library, asserted natively rather
// than through the corpus's JSON view: a plan that omits a field leaves it
// null, and a plan that includes it answers false.
// A link-local peer arrives as `fe80::1%eth0`, and the API refuses a zone with a 400.
test "a zoned bogon is answered locally, under the text it was passed as" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    const zoned = [_][]const u8{ "fe80::1%eth0", "::1%lo", "fe80::1%12", "::ffff:10.0.0.1%eth0" };
    for (zoned) |ip| {
        const result = try client.lookup(ip);
        defer result.deinit();
        try std.testing.expect(result.is_bogon);
        try std.testing.expectEqualStrings(ip, result.value.ip);
    }
    var batch = try client.lookupBatch(&zoned, .{});
    defer batch.deinit();
    for (zoned) |ip| {
        const entry = batch.get(ip) orelse return error.TestUnexpectedResult;
        try std.testing.expect(entry.ok.is_bogon);
        try std.testing.expectEqualStrings(ip, entry.ok.value.ip);
    }
    try std.testing.expectEqual(0, harness.stub.callCount());
}

test "a zone does not change what is sent for an address that is no bogon" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    const sent = [_][2][]const u8{
        .{ "2606:4700:4700::1111%eth0", "/2606%3A4700%3A4700%3A%3A1111%25eth0" },
        .{ "::ffff:8.8.8.8%eth0", "/%3A%3Affff%3A8.8.8.8%25eth0" },
    };
    // The stub has no route for any of them, so each is its 404.
    for (sent) |case| {
        try std.testing.expectError(error.BadRequest, client.lookup(case[0]));
    }
    try std.testing.expectEqual(sent.len, harness.stub.callCount());
    for (sent, harness.stub.seen()) |case, call| {
        try std.testing.expectEqualStrings(case[1], call.target);
    }

    // A zone on IPv4, or an empty one, leaves no address to send.
    try std.testing.expectError(error.BadRequest, client.lookup("10.0.0.1%eth0"));
    try std.testing.expectError(error.BadRequest, client.lookup("fe80::1%"));
    try std.testing.expectEqual(sent.len, harness.stub.callCount());
}

// A `::` standing for no group, or an IPv4 literal before it, makes no address.
// Read as one, its canonical text was another address, and that one was looked up.
test "a malformed IPv6 address is refused rather than read as another address" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    for ([_][]const u8{ "2606:4700:1:2::3:4:5:6", "2606:2:3:4:5:6:7:8::", "2606:1.2.3.4::1" }) |ip| {
        try std.testing.expectError(error.BadRequest, client.lookup(ip));
    }
    try std.testing.expectEqual(0, harness.stub.callCount());
}

test "absent and false are different values" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .ok("{\"ip\":\"1.1.1.1\",\"is_vpn\":false}"));
    try harness.stub.route("/8.8.4.4", .ok("{\"ip\":\"8.8.4.4\",\"is_vpn\":false,\"is_hosting\":false}"));

    var client = try harness.client(.{});
    defer client.deinit();

    const free_tier = try client.lookup("1.1.1.1");
    defer free_tier.deinit();
    try std.testing.expectEqual(@as(?bool, null), free_tier.value.is_hosting);
    try std.testing.expectEqual(false, free_tier.value.is_hosting orelse false);

    const served = try client.lookup("8.8.4.4");
    defer served.deinit();
    try std.testing.expectEqual(@as(?bool, false), served.value.is_hosting);
}

test "an ipv6 address survives the path template" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route(
        "/2606:4700:4700::1111",
        .ok("{\"ip\":\"2606:4700:4700::1111\",\"is_vpn\":false}"),
    );

    var client = try harness.client(.{});
    defer client.deinit();
    const result = try client.lookup("2606:4700:4700::1111");
    defer result.deinit();
    try std.testing.expectEqualStrings("2606:4700:4700::1111", result.value.ip);
}

test "an unusable base url is refused before any request" {
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();

    for ([_][]const u8{ "not a url", "/relative", "" }) |base_url| {
        try std.testing.expectError(
            error.InvalidBaseUrl,
            vpndetection.Client.init(gpa, threaded.io(), .{ .base_url = base_url }),
        );
    }
}

// The download endpoint answers 302 to object storage, and the dataset behind
// it runs to gigabytes. The origin here PROMISES 8 GiB, so a client that
// follows the redirect is caught by the request count rather than by the wait.
// One to three trailing slashes on the base URL are dropped, never doubled into
// a path: an unrouted `//8.8.8.8` would answer 404 here and fail the call
// (measured 2026-09-26, every one reaching the paths below).
test "every trailing slash on the base url is dropped" {
    const gpa = std.testing.allocator;
    const answer = "{\"ip\":\"8.8.8.8\",\"is_vpn\":false}";
    for ([_][]const u8{ "/", "//", "///" }) |slashes| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.route("/8.8.8.8", .ok(answer));
        try harness.stub.route("/myip", .ok(answer));
        try harness.stub.route("/batch", .ok("{\"results\":{\"8.8.4.4\":{\"ip\":\"8.8.4.4\",\"is_vpn\":false}}}"));
        try harness.stub.route("/api/v1/database/list", .ok("{\"databases\":[]}"));
        try harness.stub.route("/.well-known/oauth-authorization-server", .ok(
            \\{"issuer":"https://api.example.test","authorization_endpoint":"https://api.example.test/oauth/authorize",
            \\"token_endpoint":"https://api.example.test/oauth/token"}
        ));
        var url_buffer: [64]u8 = undefined;
        const base_url = try std.mem.concat(gpa, u8, &.{ harness.stub.baseUrl(&url_buffer), slashes });
        defer gpa.free(base_url);
        var client = try vpndetection.Client.init(gpa, harness.io(), .{ .base_url = base_url, .cache = null });
        defer client.deinit();

        (try client.lookup("8.8.8.8")).deinit();
        (try client.myIp()).deinit();
        var batch = try client.lookupBatch(&.{"8.8.4.4"}, .{});
        batch.deinit();
        (try client.database().list(.{})).deinit();
        (try client.oauth().metadata(.{})).deinit();

        const want = [_][]const u8{ "/8.8.8.8", "/myip", "/batch", "/api/v1/database/list", "/.well-known/oauth-authorization-server" };
        const calls = harness.stub.seen();
        try std.testing.expectEqual(want.len, calls.len);
        for (want, calls) |path, call| {
            try std.testing.expectEqualStrings(path, call.path);
        }
    }
}

test "downloadUrl returns the redirect rather than following it" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();

    var url_buffer: [64]u8 = undefined;
    const location = try harness.stub.printed(
        "{s}/huge.mmdb",
        .{harness.stub.baseUrl(&url_buffer)},
    );
    try harness.stub.route("/api/v1/database/download", .{
        .status = 302,
        .headers = &.{.{ .name = "Location", .value = location }},
    });
    try harness.stub.route("/huge.mmdb", .{ .promised_length = 8 * 1024 * 1024 * 1024 });

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const url = try client.database().downloadUrl("vpn_ip_extended_v1", .mmdb, .{});
    defer gpa.free(url);

    try std.testing.expectEqualStrings(location, url);
    try std.testing.expect(harness.stub.calledOnly("/api/v1/database/download"));
}

test "a redirect with no Location, or an empty one, is a retried server error" {
    const gpa = std.testing.allocator;
    const answers = [_][]const Route.Header{
        &.{},
        &.{.{ .name = "Location", .value = "" }},
        &.{.{ .name = "Location", .value = "  " }},
    };
    for (answers) |headers| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = headers });
        var client = try harness.client(.{ .api_key = "key", .retries = 1 });
        defer client.deinit();
        var diag: vpndetection.Diagnostics = .{};
        defer diag.deinit();

        if (client.database().downloadUrl("vpn_ip_v1", .mmdb, .{ .diagnostics = &diag })) |url| {
            std.debug.print("a redirect answered the link \"{s}\", want a server_error\n", .{url});
            gpa.free(url);
            return error.TestExpectedError;
        } else |err| {
            try std.testing.expectEqual(error.ServerError, err);
        }
        try std.testing.expectEqual(@as(?u16, 302), diag.status);
        try std.testing.expectEqual(2, harness.stub.callCount());
    }
}

// Which digests a dataset publishes is the API's choice, so the whole set comes
// back. They nest under `checksums`, and reading a top-level `sha256` is how
// the Node SDK shipped this broken in 1.0.x.
test "checksums returns the whole digest set from under its key" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/checksum", .ok(
        \\{"id":"vpn_ip_extended_v1","format":"mmdb",
        \\ "checksums":{"md5":"m","sha1":"s1","sha256":"s256","sha512":"s512"}}
    ));

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const digests = try client.database().checksums("vpn_ip_extended_v1", .mmdb, .{});
    defer digests.deinit();

    try std.testing.expectEqualStrings("m", digests.value.md5.?);
    try std.testing.expectEqualStrings("s1", digests.value.sha1.?);
    try std.testing.expectEqualStrings("s256", digests.value.sha256.?);
    try std.testing.expectEqualStrings("s512", digests.value.sha512.?);
}

// A license is held against a FAMILY, and the downloadable IDs hang off its
// versions. The spec used to claim `{id, formats}` here while the service
// answered a family, so `list` handed back structs whose every field was empty
// and `list` into `download` was broken in every SDK.
test "the database list unwraps a family and its versions" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/list", .ok(
        \\{"databases":[{"base":"vpn_ip_extended","name":"VPN IP Extended","summary":"vpn_ip rows","starts":"2026-01-01T00:00:00.000Z","expires":null,"renews_at":null,"notice_due_at":null,
        \\ "license_type":"standard","in_term":true,"standing":"licensed","open":false,
        \\ "versions":[{"id":"vpn_ip_extended_v1","version":1,
        \\   "formats":[{"format":"mmdb","bytes":1234}],"sample_formats":["csvgz"]}]}]}
    ));

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const databases = try client.database().list(.{});
    defer databases.deinit();

    try std.testing.expectEqual(1, databases.value.len);
    const family = databases.value[0];
    try std.testing.expectEqualStrings("vpn_ip_extended", family.base);
    try std.testing.expectEqualStrings("licensed", family.standing);
    try std.testing.expect(!family.open);
    try std.testing.expectEqual(1, family.versions.len);
    try std.testing.expectEqualStrings("vpn_ip_extended_v1", family.versions[0].id);
    try std.testing.expectEqual(1, family.versions[0].version);
    try std.testing.expectEqualStrings("mmdb", family.versions[0].formats[0].format);
    try std.testing.expectEqual(1234, family.versions[0].formats[0].bytes.?);
    try std.testing.expectEqualStrings("csvgz", family.versions[0].sample_formats.?[0]);
}

// A 404 from a bad dataset ID is a CLIENT error. Letting it fall through to the
// retryable server_error default is the mistake both the Node and Go SDKs
// shipped with.
test "an unknown dataset is not retried" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/metadata", .{
        .status = 404,
        .body = "{\"rc\":\"NOT_FOUND\"}",
    });

    var client = try harness.client(.{ .api_key = "key", .retries = 3 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(
        error.BadRequest,
        client.database().metadata("no_such_dataset", .{ .diagnostics = &diagnostics }),
    );

    try std.testing.expectEqualStrings("NOT_FOUND", diagnostics.message());
    try std.testing.expectEqual(1, harness.stub.callCount());
}

// The corpus's dedup case runs with the cache on, where a repeated address
// costs nothing either way. With the cache off, deduping is the only thing
// keeping a repeated address out of the chunk: five inputs are two entries
// in one request.
test "a batch dedupes even with the cache disabled" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("8.8.8.8");

    var client = try harness.client(.{ .cache = null });
    defer client.deinit();
    const input = [_][]const u8{ "1.1.1.1", "8.8.8.8", "1.1.1.1", "8.8.8.8", "1.1.1.1" };
    var batch = try client.lookupBatch(&input, .{});
    defer batch.deinit();

    try std.testing.expectEqual(2, batch.count());
    try std.testing.expectEqual(1, harness.stub.callCount());
}

test "a batch keeps its own copy of the addresses it was given" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var client = try harness.client(.{});
    defer client.deinit();

    const ip = try gpa.dupe(u8, "1.1.1.1");
    const input = [_][]const u8{ip};
    var batch = try client.lookupBatch(&input, .{});
    defer batch.deinit();
    gpa.free(ip);

    try std.testing.expectEqualStrings("1.1.1.1", batch.keys()[0]);
    try std.testing.expect(batch.get("1.1.1.1") != null);
}

// Every entry owns its answer, so an address asked under two spellings is two
// answers from one request: sharing one would free it twice.
test "a batch sends an address asked under several spellings once and answers each" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("8.8.8.8");

    const input = [_][]const u8{ "::ffff:8.8.8.8", "::ffff:808:808", "8.8.8.8", "::ffff:10.0.0.1", "::FFFF:10.0.0.1", "10.0.0.1" };
    for ([_]?vpndetection.CacheOptions{ .{}, null }) |cache| {
        var client = try harness.client(.{ .cache = cache });
        defer client.deinit();
        const before = harness.stub.callCount();
        var batch = try client.lookupBatch(&input, .{});
        defer batch.deinit();

        try std.testing.expectEqual(input.len, batch.count());
        for (input, batch.keys()) |want, got| {
            try std.testing.expectEqualStrings(want, got);
        }
        for (input[0..3]) |ip| {
            const answer = batch.get(ip).?.ok;
            try std.testing.expectEqualStrings("8.8.8.8", answer.value.ip);
            try std.testing.expect(!answer.is_bogon);
        }
        for (input[3..]) |ip| {
            const answer = batch.get(ip).?.ok;
            try std.testing.expectEqualStrings("10.0.0.1", answer.value.ip);
            try std.testing.expect(answer.is_bogon);
        }
        try std.testing.expectEqual(before + 1, harness.stub.callCount());
        const sent = try std.json.parseFromSlice(struct { ips: []const []const u8 }, gpa, harness.stub.seen()[before].body, .{});
        defer sent.deinit();
        try std.testing.expectEqual(1, sent.value.ips.len);
        try std.testing.expectEqualStrings("8.8.8.8", sent.value.ips[0]);
    }
}

/// A stub dataset: gzip's magic so a test can tell real bytes from a truncated
/// or re-encoded copy, and enough of them that a single-chunk transfer is not
/// what makes the test pass.
fn payload(harness: *Harness) ![]const u8 {
    const bytes = try harness.stub.arena.allocator().alloc(u8, 40_000);
    bytes[0] = 0x1f;
    bytes[1] = 0x8b;
    for (bytes[2..], 2..) |*byte, i| {
        byte.* = @truncate(i *% 31);
    }
    return bytes;
}

const storage_path = "/storage/cdn_ip_v1.csv.gz";

// The link is presigned, so whoever reads it can fetch the file until it expires:
// no failure's text may hold it.
test "a transfer that fails leaves the download link out of the diagnostics" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    // Nothing listens on port 1, so the transfer fails after the link is read.
    const link = "http://127.0.0.1:1/vpn_ip_v1.mmdb?X-Amz-Signature=5f1b9c2d7a";
    try harness.stub.route("/api/v1/database/download", .{
        .status = 302,
        .headers = &.{.{ .name = "Location", .value = link }},
    });
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();
    var scratch: support.Scratch = .start();
    defer scratch.deinit();

    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();
    for (0..2) |call| {
        if (call == 0) {
            const to_file = client.database().download("vpn_ip_v1", .mmdb, scratch.path("x.mmdb"), .{ .diagnostics = &diag });
            try std.testing.expectError(error.Network, to_file);
        } else {
            const to_memory = client.database().downloadBytes("vpn_ip_v1", .mmdb, .{ .diagnostics = &diag });
            try std.testing.expectError(error.Network, to_memory);
        }
        try std.testing.expect(diag.message().len > 0);
        for ([_][]const u8{ diag.message(), diag.errorCode() orelse "", diag.errorDescription() orelse "" }) |text| {
            try std.testing.expectEqual(null, std.mem.indexOf(u8, text, "5f1b9c2d7a"));
        }
        try std.testing.expect(diag.result == null);
    }
}

/// Points the download endpoint at the stub's own storage route, so the whole
/// two-request dance happens against one origin that records both.
///
/// The header slice comes from the stub's arena rather than from a literal: a
/// `&.{...}` here would die with this function while the stub still holds it.
fn routeDownload(harness: *Harness, file: support.Route) !void {
    const arena = harness.stub.arena.allocator();
    var url_buffer: [64]u8 = undefined;
    const location = try harness.stub.printed("{s}" ++ storage_path, .{harness.stub.baseUrl(&url_buffer)});
    const headers = try arena.dupe(Route.Header, &.{.{ .name = "Location", .value = location }});
    try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = headers });
    try harness.stub.route(storage_path, file);
}

test "download streams a dataset to disk and sends no key to object storage" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const body = try payload(harness);
    try routeDownload(harness, .ok(body));

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "sk-test-1234" });
    defer client.deinit();
    const written = try client.database().download("cdn_ip_v1", .csvgz, scratch.path("data.csv.gz"), .{});

    try std.testing.expectEqual(body.len, written);
    var read_buffer: [64_000]u8 = undefined;
    try std.testing.expectEqualSlices(u8, body, try scratch.read("data.csv.gz", &read_buffer));
    try std.testing.expect(!scratch.exists("data.csv.gz.part"));

    // The presigned link authorizes itself. Handing object storage the API key
    // as well would give a third party a credential it can spend.
    try std.testing.expectEqualStrings(
        "Bearer sk-test-1234",
        harness.stub.authorizationFor("/api/v1/database/download").?,
    );
    try std.testing.expectEqualStrings("", harness.stub.authorizationFor(storage_path).?);
}

test "each download asks for the build it is given, and none without one" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try routeDownload(harness, .ok(try payload(harness)));

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const database = client.database();
    const build = "20261105.0t53s5";
    gpa.free(try database.downloadUrl("cdn_ip_v1", .csvgz, .{}));
    gpa.free(try database.downloadUrl("cdn_ip_v1", .csvgz, .{ .build = build }));
    _ = try database.download("cdn_ip_v1", .csvgz, scratch.path("data.csv.gz"), .{ .build = build });
    gpa.free(try database.downloadBytes("cdn_ip_v1", .csvgz, .{ .build = build }));

    const live = "/api/v1/database/download?id=cdn_ip_v1&format=csvgz";
    const pinned = live ++ "&build=" ++ build;
    const want = [_][]const u8{ live, pinned, pinned, pinned };
    var seen: usize = 0;
    for (harness.stub.calls.items) |call| {
        if (!std.mem.eql(u8, call.path, "/api/v1/database/download")) continue;
        try std.testing.expect(seen < want.len);
        try std.testing.expectEqualStrings(want[seen], call.target);
        seen += 1;
    }
    try std.testing.expectEqual(want.len, seen);
}

// A pruned build is gone for good, so asking again cannot help.
test "a build no longer kept is a BadRequest with its 410, sent once" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/download", .{ .status = 410, .body = "{\"rc\":\"BUILD_GONE\"}" });

    var client = try harness.client(.{ .api_key = "key", .retries = 3 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};

    try std.testing.expectError(error.BadRequest, client.database().downloadBytes("cdn_ip_v1", .csvgz, .{
        .build = "20261029.abc123",
        .diagnostics = &diagnostics,
    }));
    try std.testing.expectEqual(@as(?u16, 410), diagnostics.status);
    try std.testing.expect(harness.stub.calledOnly("/api/v1/database/download"));
}

test "downloadBytes agrees with the streamed copy byte for byte" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const body = try payload(harness);
    try routeDownload(harness, .ok(body));

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const written = try client.database().download("cdn_ip_v1", .csvgz, scratch.path("data.csv.gz"), .{});

    const bytes = try client.database().downloadBytes("cdn_ip_v1", .csvgz, .{});
    defer gpa.free(bytes);

    try std.testing.expectEqual(written, bytes.len);
    var read_buffer: [64_000]u8 = undefined;
    try std.testing.expectEqualSlices(u8, try scratch.read("data.csv.gz", &read_buffer), bytes);
}

// Silence here is how a truncated dataset gets renamed into place and read for
// weeks as a complete one.
test "a transfer that stops short fails and leaves nothing behind" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    // Announces 40,000 bytes, writes 16, then closes.
    try routeDownload(harness, .{ .body = "0123456789abcdef", .promised_length = 40_000 });

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "key", .retries = 0 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(error.Network, client.database().download(
        "cdn_ip_v1",
        .csvgz,
        scratch.path("data.csv.gz"),
        .{ .diagnostics = &diagnostics },
    ));

    try std.testing.expect(!scratch.exists("data.csv.gz"));
    try std.testing.expect(!scratch.exists("data.csv.gz.part"));
    try std.testing.expect(diagnostics.message().len > 0);

    // The in-memory variant reads the same body through the same check.
    try std.testing.expectError(
        error.Network,
        client.database().downloadBytes("cdn_ip_v1", .csvgz, .{}),
    );
}

// Only the header phase of a transfer retries: object storage failing with a 5xx
// before any byte has moved is asked again.
test "an object storage 5xx before the first byte is retried" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const body = try payload(harness);
    try routeDownload(harness, .ok(body));
    const arena = harness.stub.arena.allocator();
    try harness.stub.sequence(storage_path, try arena.dupe(Route, &.{ .{ .status = 503 }, .ok(body) }));

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const written = try client.database().download("cdn_ip_v1", .csvgz, scratch.path("data.csv.gz"), .{});

    try std.testing.expectEqual(2, storageRequests(harness));
    try std.testing.expectEqual(body.len, written);
    var read_buffer: [64_000]u8 = undefined;
    try std.testing.expectEqualSlices(u8, body, try scratch.read("data.csv.gz", &read_buffer));
}

// Object storage's `Retry-After` is bounded like the API's: past 2^31 - 1 ms it
// is waited out on the backoff, where 4.3.2 held the transfer 24.8 days for
// 2147484 and for good for 9223372036854775807 (measured 2026-09-26).
test "an object storage Retry-After past its bound waits the backoff" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ "2147484", "9223372036854775807" }) |value| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const body = try payload(harness);
        try routeDownload(harness, .ok(body));
        const arena = harness.stub.arena.allocator();
        const headers = try arena.dupe(Route.Header, &.{.{ .name = "Retry-After", .value = value }});
        try harness.stub.sequence(storage_path, try arena.dupe(Route, &.{ .{ .status = 429, .headers = headers }, .ok(body) }));

        var client = try harness.client(.{ .api_key = "key" });
        defer client.deinit();
        const started = Io.Clock.awake.now(harness.io());
        const bytes = try client.database().downloadBytes("cdn_ip_v1", .csvgz, .{});
        defer gpa.free(bytes);

        try std.testing.expectEqual(2, storageRequests(harness));
        try std.testing.expectEqualSlices(u8, body, bytes);
        try std.testing.expect(started.untilNow(harness.io(), .awake).toMilliseconds() < 5000);
    }
}

// A body that dies part way is NEVER fetched again: a second copy would land
// behind the bytes already moved. Paired with the 503 test above, so neither
// count can pass by accident.
test "a transfer that dies part way is never fetched again" {
    const gpa = std.testing.allocator;
    for ([_]bool{ true, false }) |to_disk| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try routeDownload(harness, .{ .body = "0123456789abcdef", .promised_length = 40_000 });

        var scratch = support.Scratch.start();
        defer scratch.deinit();

        var client = try harness.client(.{ .api_key = "key", .retries = 3 });
        defer client.deinit();
        if (to_disk) {
            try std.testing.expectError(
                error.Network,
                client.database().download("cdn_ip_v1", .csvgz, scratch.path("data.csv.gz"), .{}),
            );
        } else {
            try std.testing.expectError(error.Network, client.database().downloadBytes("cdn_ip_v1", .csvgz, .{}));
        }
        std.testing.expectEqual(1, storageRequests(harness)) catch |err| {
            std.debug.print("the dead transfer was fetched again (to disk: {})\n", .{to_disk});
            return err;
        };
    }
}

fn storageRequests(harness: *Harness) usize {
    var count: usize = 0;
    for (harness.stub.seen()) |call| {
        if (std.mem.eql(u8, call.path, storage_path)) {
            count += 1;
        }
    }
    return count;
}

// A license refusal is the API saying no, not a wobble: retrying it spends
// quota to be told the same thing again.
test "a dataset the organization does not license is refused once" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/database/download", .{
        .status = 403,
        .body = "{\"rc\":\"NOT_LICENSED\"}",
    });

    var scratch = support.Scratch.start();
    defer scratch.deinit();

    var client = try harness.client(.{ .api_key = "key", .retries = 3 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(error.Forbidden, client.database().download(
        "hosting_ip_v1",
        .csvgz,
        scratch.path("data.csv.gz"),
        .{ .diagnostics = &diagnostics },
    ));

    try std.testing.expect(!vpndetection.isRetryable(error.Forbidden));
    try std.testing.expectEqual(1, harness.stub.callCount());
    try std.testing.expectEqual(@as(?u16, 403), diagnostics.status);
    // The API says WHICH refusal this is. Falling back to the status would mean
    // the envelope went unread.
    try std.testing.expectEqualStrings("NOT_LICENSED", diagnostics.message());
    // Nothing may be created for a download that never started.
    try std.testing.expect(!scratch.exists("data.csv.gz.part"));
}

const entitlement_body =
    \\{
    \\  "org_id": "85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61",
    \\  "apikey": {
    \\    "id": "0ab424cc-7619-4dad-b027-afacdc2cedb0",
    \\    "expires": null,
    \\    "allowed_cidrs": []
    \\  },
    \\  "plan": {"key": "max", "name": "Max", "tier": "max"},
    \\  "usage": {
    \\    "requests": 580,
    \\    "quota": 5000000,
    \\    "hard_limit": null,
    \\    "window_start": "2026-09-04T07:00:00Z",
    \\    "window_end": "2026-10-04T07:00:00Z"
    \\  }
    \\}
;

test "myIp classifies the calling address" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/myip", .ok("{\"ip\":\"45.83.91.1\",\"is_vpn\":true}"));

    var client = try harness.client(.{});
    defer client.deinit();

    var answer = try client.myIp();
    defer answer.deinit();

    try std.testing.expectEqualStrings("45.83.91.1", answer.value.ip);
    try std.testing.expectEqual(@as(?bool, true), answer.value.is_vpn);
}

// The cache is keyed by address, and which address this is IS the question: a
// machine that moves between networks would otherwise be told where it used to be.
test "myIp is not cached" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/myip", .ok("{\"ip\":\"45.83.91.1\",\"is_vpn\":true}"));

    var client = try harness.client(.{});
    defer client.deinit();

    var first = try client.myIp();
    first.deinit();
    var second = try client.myIp();
    second.deinit();

    try std.testing.expectEqual(@as(usize, 2), harness.stub.callCount());
}

test "myEntitlement reports the plan and the usage" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/entitlement", .ok(entitlement_body));

    var client = try harness.client(.{});
    defer client.deinit();

    const entitlement = try client.myEntitlement();
    defer entitlement.deinit();

    try std.testing.expectEqualStrings("max", entitlement.value.plan.key);
    try std.testing.expectEqualStrings("Max", entitlement.value.plan.name);
    try std.testing.expectEqualStrings("max", entitlement.value.plan.tier);
    try std.testing.expectEqual(@as(i64, 580), entitlement.value.usage.requests);
    try std.testing.expectEqual(@as(i64, 5_000_000), entitlement.value.usage.quota);
    // Null means NEVER stop, which is not the same as a limit of zero.
    try std.testing.expectEqual(@as(?i64, null), entitlement.value.usage.hard_limit);
    try std.testing.expectEqual(@as(usize, 0), entitlement.value.apikey.allowed_cidrs.len);
}

// The whole point is what has been spent.
test "myEntitlement is not cached" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/entitlement", .ok(entitlement_body));

    var client = try harness.client(.{});
    defer client.deinit();

    const first = try client.myEntitlement();
    first.deinit();
    const second = try client.myEntitlement();
    second.deinit();

    try std.testing.expectEqual(@as(usize, 2), harness.stub.callCount());
}

// Unlike a lookup there is no useful unauthenticated answer.
test "myEntitlement surfaces an unauthorized key" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/entitlement", .{
        .status = 401,
        .body = "{\"error\":\"invalid API key\"}",
    });

    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();

    try std.testing.expectError(error.Unauthorized, client.myEntitlement());
}

// A member of the wrong type at any depth, a numeric string where a number is
// due among them, a date the spec's format does not name, and a member the spec
// requires that is missing, or null where the spec allows none: each is an
// answer the call cannot read, so it is retried like a 5xx and carries its
// status, as a body that is not JSON is.
const lookup_ok =
    \\{"ip":"1.1.1.1","is_vpn":true,"is_dcproxy":true,"is_ispproxy":true,"is_pubproxy":true,
    \\"vpn":{"provider":"p","last_seen":"2026-10-20","confidence":"high"},
    \\"dcproxy":{"provider":"d","first_seen":"2026-10-01","last_seen":"2026-10-20","hits":3,"hits_days_pct":10,"providers_num":1},
    \\"ispproxy":{"provider":"i","provider_name":"I","first_seen":"2026-11-02","last_seen":"2026-12-03","confidence":"medium"},
    \\"pubproxy":{"entry":true,"exit":false,"protocols":["http"],"num_ports":2,"num_proxies":0,"last_seen":"2026-10-20","last_usable":""},
    \\"asn":{"asn":5,"name":"n","domain":"d","type":"t","prefix":"p","country":"US","rpki_status":"valid"}}
;
test "the entitlement call refuses a user agent and sends nothing" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/api/v1/entitlement", .ok(entitlement_ok));

    var client = try harness.client(.{ .api_key = "key", .retries = 0 });
    defer client.deinit();
    const agent = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(error.BadRequest, client.myEntitlementWith(.{ .user_agent = agent, .diagnostics = &diagnostics }));
    try std.testing.expectEqualStrings("myEntitlement takes no user agent", diagnostics.message());
    try std.testing.expectEqual(0, harness.stub.callCount());

    (try client.myEntitlementWith(.{ .user_agent = "" })).deinit();
    try std.testing.expectEqual(1, harness.stub.callCount());
}

const entitlement_ok =
    \\{"org_id":"o","apikey":{"id":"k","expires":null,"allowed_cidrs":[]},"plan":{"key":"max","name":"Max","tier":"max"},
    \\"usage":{"requests":1,"quota":10,"hard_limit":null,"window_start":"2026-10-01T00:00:00Z","window_end":"2026-11-01T00:00:00.5+02:00"}}
;
const list_ok =
    \\{"databases":[{"base":"vpn_ip","name":"VPN IP","summary":"s","license_type":"standard","starts":"2026-01-01T00:00:00Z",
    \\"expires":null,"renews_at":null,"notice_due_at":null,"in_term":true,"standing":"licensed","open":false,
    \\"versions":[{"id":"vpn_ip_v1","version":1,"formats":[{"format":"mmdb","bytes":760}]}]}]}
;
const metadata_ok =
    \\{"id":"vpn_ip_v1","update_freq":"daily","updated":"2026-10-20","entries":5,"schema":{"mmdb":[{"name":"ip","type":"string"}]},
    \\"sample":{"csv":[{"ip":"1.1.1.1"}]},"size":{"mmdb":760},"sample_entries":1,"sample_size":{"csv":10}}
;
const checksum_ok =
    \\{"id":"vpn_ip_v1","format":"mmdb","checksums":{"md5":"a","sha1":"b","sha256":"c","sha512":"d"}}
;
const downloads_ok =
    \\{"downloads":[{"dataset_id":"vpn_ip_v1","format":"mmdb","outcome":"ok","sample":false,"open":false,"bytes":760,
    \\"http_status":200,"apikey_id":null,"client_ip":null,"user_agent":null,"created":"2026-10-20T10:00:00Z"}]}
;

const Case = struct { path: []const u8, body: []const u8, from: []const u8 = "", to: []const u8 = "" };

// Each case is a well-formed answer with one member replaced, so the answer
// itself is what the call must refuse.
const wrong_answers = [_]Case{
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"hits\":3", .to = "\"hits\":\"3\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"num_ports\":2", .to = "\"num_ports\":\"2\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"asn\":5", .to = "\"asn\":\"5\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"is_vpn\":true", .to = "\"is_vpn\":\"false\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"is_vpn\":true", .to = "\"is_vpn\":null" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"is_vpn\":true", .to = "\"is_vpn\":1" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "[\"http\"]", .to = "[null]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"ip\":\"1.1.1.1\"", .to = "\"ip\":[49,46,49,46,49,46,49]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"provider\":\"p\"", .to = "\"provider\":[112]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"country\":\"US\"", .to = "\"country\":[]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"first_seen\":\"2026-10-01\"", .to = "\"first_seen\":[]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"confidence\":\"high\"", .to = "\"confidence\":[104]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "[\"http\"]", .to = "[[104]]" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"org_id\":\"o\"", .to = "\"org_id\":[111]" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"2026-10-01T00:00:00Z\"", .to = "[]" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"base\":\"vpn_ip\"", .to = "\"base\":[118]" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"updated\":\"2026-10-20\"", .to = "\"updated\":[]" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = "\"md5\":\"a\"", .to = "\"md5\":[97]" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"created\":\"2026-10-20T10:00:00Z\"", .to = "\"created\":[]" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-10-20\",\"confidence\"", .to = "\"last_seen\":\"x\",\"confidence\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-10-20\",\"confidence\"", .to = "\"last_seen\":\"tomorrow\",\"confidence\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-10-20\",\"confidence\"", .to = "\"last_seen\":\"monday\",\"confidence\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"first_seen\":\"2026-10-01\"", .to = "\"first_seen\":\"2026-02-30\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"first_seen\":\"2026-10-01\"", .to = "\"first_seen\":\"2026-10-1\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-10-20\",\"last_usable\"", .to = "\"last_seen\":\"2026-10-20T10:00:00Z\",\"last_usable\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"first_seen\":\"2026-11-02\"", .to = "\"first_seen\":\"2026-11-31\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"first_seen\":\"2026-11-02\"", .to = "\"first_seen\":\"x\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-12-03\"", .to = "\"last_seen\":\"tomorrow\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"last_seen\":\"2026-12-03\"", .to = "\"last_seen\":\"2026-12-03T10:00:00Z\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"confidence\":\"medium\"", .to = "\"confidence\":7" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"is_ispproxy\":true", .to = "\"is_ispproxy\":\"true\"" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"last_seen\":\"2026-12-03\"", .to = "\"last_seen\":\"x\"" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = ",\"country\":\"US\"", .to = "" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = ",\"rpki_status\":\"valid\"", .to = "" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"country\":\"US\"", .to = "\"country\":null" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"rpki_status\":\"valid\"", .to = "\"rpki_status\":null" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"type\":\"t\"", .to = "\"type\":null" },
    .{ .path = "/1.1.1.1", .body = lookup_ok, .from = "\"type\":\"t\"", .to = "\"type\":7" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"type\":\"t\"", .to = "\"type\":null" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"is_vpn\":true", .to = "\"is_vpn\":null" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"is_vpn\":true", .to = "\"is_vpn\":\"true\"" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"hits\":3", .to = "\"hits\":\"3\"" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"rpki_status\":\"valid\"", .to = "\"rpki_status\":null" },
    .{ .path = "/myip", .body = lookup_ok, .from = "\"last_seen\":\"2026-10-20\",\"confidence\"", .to = "\"last_seen\":\"x\",\"confidence\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"requests\":1", .to = "\"requests\":\"1\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"window_start\":\"2026-10-01T00:00:00Z\"", .to = "\"window_start\":\"x\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"window_start\":\"2026-10-01T00:00:00Z\"", .to = "\"window_start\":\"2026-10-01T24:00:00Z\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"window_start\":\"2026-10-01T00:00:00Z\"", .to = "\"window_start\":\"2026-10-01T10:00:00\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"window_start\":\"2026-10-01T00:00:00Z\"", .to = "\"window_start\":\"2026-02-30T00:00:00Z\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"window_start\":\"2026-10-01T00:00:00Z\"", .to = "\"window_start\":\"2026-10-01\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"expires\":null", .to = "\"expires\":\"monday\"" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"name\":\"Max\",", .to = "" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"name\":\"Max\"", .to = "\"name\":null" },
    .{ .path = "/api/v1/entitlement", .body = entitlement_ok, .from = "\"name\":\"Max\"", .to = "\"name\":7" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"version\":1", .to = "\"version\":\"1\"" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"version\":1", .to = "\"version\":\"x\"" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"bytes\":760", .to = "\"bytes\":\"760\"" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"starts\":\"2026-01-01T00:00:00Z\"", .to = "\"starts\":\"tomorrow\"" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"starts\":\"2026-01-01T00:00:00Z\"", .to = "\"starts\":\"2026-01-01 00:00:00Z\"" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"open\":false,", .to = "" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"summary\":\"s\",", .to = "" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"summary\":\"s\"", .to = "\"summary\":null" },
    .{ .path = "/api/v1/database/list", .body = list_ok, .from = "\"renews_at\":null,", .to = "" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"entries\":5", .to = "\"entries\":\"5\"" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"mmdb\":760", .to = "\"mmdb\":\"760\"" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"updated\":\"2026-10-20\"", .to = "\"updated\":\"x\"" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"updated\":\"2026-10-20\"", .to = "\"updated\":\"2026-02-30\"" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"updated\":\"2026-10-20\"", .to = "\"updated\":\"2026-10-20T10:00:00Z\"" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "[{\"ip\":\"1.1.1.1\"}]", .to = "[null]" },
    .{ .path = "/api/v1/database/metadata", .body = metadata_ok, .from = "\"schema\":{\"mmdb\":[{\"name\":\"ip\",\"type\":\"string\"}]},", .to = "" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = "\"id\":\"vpn_ip_v1\",", .to = "" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = "\"md5\":\"a\"", .to = "\"md5\":7" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = "\"md5\":\"a\",", .to = "" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = ",\"sha512\":\"d\"", .to = "" },
    .{ .path = "/api/v1/database/checksum", .body = checksum_ok, .from = "\"sha256\":\"c\"", .to = "\"sha256\":null" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"bytes\":760", .to = "\"bytes\":\"760\"" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"created\":\"2026-10-20T10:00:00Z\"", .to = "\"created\":\"x\"" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"created\":\"2026-10-20T10:00:00Z\"", .to = "\"created\":\"2026-10-20T10:00:00+0500\"" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"bytes\":760,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"sample\":false,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"sample\":false", .to = "\"sample\":null" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"http_status\":200,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"http_status\":200", .to = "\"http_status\":\"200\"" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"apikey_id\":null,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"apikey_id\":null", .to = "\"apikey_id\":[107]" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"client_ip\":null,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"client_ip\":null", .to = "\"client_ip\":7" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"user_agent\":null,", .to = "" },
    .{ .path = "/api/v1/database/downloads", .body = downloads_ok, .from = "\"user_agent\":null", .to = "\"user_agent\":[99]" },
};

fn callFor(client: *vpndetection.Client, path: []const u8, diag: *vpndetection.Diagnostics) ?anyerror {
    const database = client.database();
    if (std.mem.eql(u8, path, "/1.1.1.1")) {
        const answer = client.lookupWith("1.1.1.1", .{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/myip")) {
        const answer = client.myIpWith(.{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/api/v1/entitlement")) {
        const answer = client.myEntitlementWith(.{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/api/v1/database/list")) {
        const answer = database.list(.{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/api/v1/database/metadata")) {
        const answer = database.metadata("vpn_ip", .{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/api/v1/database/checksum")) {
        const answer = database.checksums("vpn_ip_v1", .mmdb, .{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else if (std.mem.eql(u8, path, "/api/v1/database/downloads")) {
        const answer = database.downloads(null, .{ .diagnostics = diag }) catch |err| return err;
        answer.deinit();
    } else unreachable;
    return null;
}

test "an answer with a member of the wrong type, a malformed date or a required member missing or null is retried" {
    const gpa = std.testing.allocator;
    // Every well-formed answer above reads, so each case below fails on its
    // one change alone.
    {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        for ([_]Case{
            .{ .path = "/1.1.1.1", .body = lookup_ok },                      .{ .path = "/myip", .body = lookup_ok },
            .{ .path = "/api/v1/entitlement", .body = entitlement_ok },      .{ .path = "/api/v1/database/list", .body = list_ok },
            .{ .path = "/api/v1/database/metadata", .body = metadata_ok },   .{ .path = "/api/v1/database/checksum", .body = checksum_ok },
            .{ .path = "/api/v1/database/downloads", .body = downloads_ok },
        }) |case| try harness.stub.route(case.path, .{ .body = case.body });
        var client = try harness.client(.{ .retries = 0, .cache = null });
        defer client.deinit();
        for ([_][]const u8{ "/1.1.1.1", "/myip", "/api/v1/entitlement", "/api/v1/database/list", "/api/v1/database/metadata", "/api/v1/database/checksum", "/api/v1/database/downloads" }) |path| {
            var diag: vpndetection.Diagnostics = .{};
            if (callFor(&client, path, &diag)) |err| {
                std.debug.print("{s} refused its well-formed answer: {s} {s}\n", .{ path, @errorName(err), diag.message() });
                return err;
            }
        }
    }
    var failures: usize = 0;
    for (wrong_answers) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const body = try std.mem.replaceOwned(u8, harness.stub.arena.allocator(), case.body, case.from, case.to);
        std.debug.assert(!std.mem.eql(u8, body, case.body));
        try harness.stub.route(case.path, .{ .body = body });
        var client = try harness.client(.{ .retries = 1, .cache = null });
        defer client.deinit();
        var diag: vpndetection.Diagnostics = .{};
        const failed = callFor(&client, case.path, &diag);
        var sent: usize = 0;
        for (harness.stub.seen()) |call| {
            if (std.mem.eql(u8, call.path, case.path)) sent += 1;
        }
        const refused = if (failed) |err| err == error.ServerError else false;
        if (!refused or sent != 2 or diag.status != 200) {
            std.debug.print("{s} with {s}: {s}, sent {d}, status {?d}\n", .{ case.path, if (case.to.len > 0) case.to else case.from, if (failed) |err| @errorName(err) else "answered", sent, diag.status });
            failures += 1;
        }
    }
    try std.testing.expectEqual(0, failures);
}

test "a batch entry with a member of the wrong type, a malformed date or a required member null fails that address alone" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{
        .body = "{\"results\":{\"1.1.1.1\":{\"ip\":\"1.1.1.1\",\"is_vpn\":true,\"dcproxy\":{\"hits\":\"3\"}}," ++
            "\"8.8.8.8\":{\"ip\":\"8.8.8.8\",\"is_vpn\":true,\"vpn\":{\"last_seen\":\"tomorrow\"}}," ++
            "\"4.4.4.4\":{\"ip\":\"4.4.4.4\",\"is_vpn\":false,\"asn\":{\"asn\":5,\"name\":\"n\",\"domain\":\"d\",\"type\":\"t\",\"prefix\":\"p\",\"country\":null,\"rpki_status\":\"valid\"}}," ++
            "\"9.9.9.9\":{\"ip\":\"9.9.9.9\",\"is_vpn\":true,\"vpn\":{\"last_seen\":\"2026-10-20\"}}}}",
        .verbatim = true,
    });
    var client = try harness.client(.{ .retries = 2 });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "8.8.8.8", "4.4.4.4", "9.9.9.9" }, .{});
    defer batch.deinit();

    try std.testing.expectEqual(1, harness.stub.callCount());
    for ([_][]const u8{ "1.1.1.1", "8.8.8.8", "4.4.4.4" }) |ip| switch (batch.get(ip).?) {
        .ok => {
            std.debug.print("{s} answered\n", .{ip});
            return error.TestUnexpectedResult;
        },
        .failed => |failure| {
            try std.testing.expectEqual(error.ServerError, failure.err);
            try std.testing.expectEqual(@as(?u16, 200), failure.diagnostics.status);
        },
    };
    try std.testing.expect(batch.get("9.9.9.9").? == .ok);
}

// `is_bot` and the AS's `type` are a paid plan's, so a keyless answer carries
// neither. Both read null, and the body they came from shows the wire left them
// out.
const free_answer =
    \\{"ip":"1.1.1.1","is_bogon":false,"is_vpn":false,"is_relay":false,"is_tor":false,"is_anycast":true,
    \\"relay":{},"tor":{},"location":{"continent":"OC","continent_name":"Oceania","country":"AU","country_name":"Australia",
    \\"timezone":"Australia/Sydney","currency_code":"AUD","currency_name":"Australian Dollar","currency_symbol":"$",
    \\"flag_emoji":"x","flag_unicode":"U+1F1E6"},
    \\"asn":{"asn":13335,"name":"Cloudflare, Inc.","domain":"cloudflare.com","prefix":"1.1.1.0/24","country":"US","rpki_status":"valid"},
    \\"hostname":"one.one.one.one"}
;

fn expectNoPaidMembers(answer: vpndetection.Lookup) !void {
    try std.testing.expectEqual(@as(?bool, null), answer.value.is_bot);
    try std.testing.expectEqualStrings("Cloudflare, Inc.", answer.value.asn.?.name);
    try std.testing.expectEqual(@as(?[]const u8, null), answer.value.asn.?.type);
    try std.testing.expect(std.mem.indexOf(u8, answer.raw, "\"type\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, answer.raw, "is_bot") == null);
}

test "a keyless answer without is_bot and the AS's type is read, from the wire and from the cache" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .{ .body = free_answer });
    try harness.stub.route("/myip", .{ .body = free_answer });

    var client = try harness.client(.{});
    defer client.deinit();
    const served = try client.lookup("1.1.1.1");
    defer served.deinit();
    try expectNoPaidMembers(served);

    const cached = try client.lookup("1.1.1.1");
    defer cached.deinit();
    try std.testing.expectEqual(1, harness.stub.callCount());
    try expectNoPaidMembers(cached);

    const mine = try client.myIp();
    defer mine.deinit();
    try expectNoPaidMembers(mine);
}

test "an answer that carries the AS's type and is_bot reads them as served" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const body = try std.mem.replaceOwned(
        u8,
        harness.stub.arena.allocator(),
        free_answer,
        "\"domain\":\"cloudflare.com\",",
        "\"domain\":\"cloudflare.com\",\"type\":\"hosting\",",
    );
    try harness.stub.route("/1.1.1.1", .{ .body = try std.mem.replaceOwned(u8, harness.stub.arena.allocator(), body, "\"is_anycast\":true,", "\"is_bot\":true,\"is_anycast\":true,") });

    var client = try harness.client(.{});
    defer client.deinit();
    const served = try client.lookup("1.1.1.1");
    defer served.deinit();
    try std.testing.expectEqual(@as(?bool, true), served.value.is_bot);
    try std.testing.expectEqualStrings("hosting", served.value.asn.?.type.?);
}

test "a batch entry without the AS's type is read, and one with a null type fails that address alone" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{
        .body = "{\"results\":{\"1.1.1.1\":{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"asn\":{\"asn\":5,\"name\":\"n\",\"domain\":\"d\",\"prefix\":\"p\",\"country\":\"US\",\"rpki_status\":\"valid\"}}," ++
            "\"8.8.8.8\":{\"ip\":\"8.8.8.8\",\"is_vpn\":false,\"asn\":{\"asn\":5,\"name\":\"n\",\"domain\":\"d\",\"type\":null,\"prefix\":\"p\",\"country\":\"US\",\"rpki_status\":\"valid\"}}}}",
        .verbatim = true,
    });
    var client = try harness.client(.{ .retries = 2, .api_key = "key" });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "8.8.8.8" }, .{});
    defer batch.deinit();

    try std.testing.expectEqual(@as(?[]const u8, null), batch.get("1.1.1.1").?.ok.value.asn.?.type);
    switch (batch.get("8.8.8.8").?) {
        .ok => return error.TestUnexpectedResult,
        .failed => |failure| try std.testing.expectEqual(error.ServerError, failure.err),
    }
}

// A key past its organization's quota gets the basics: no `is_vpn`, no AS
// `type`, and `cap_reached` true. The call raises `QuotaExceeded` with the
// answer in the diagnostics, and `is_vpn` and `type` read null in it, which
// `Lookup.raw` bears out.
const basics_answer =
    \\{"ip":"1.1.1.1","is_bogon":false,"is_relay":false,"is_tor":false,"is_anycast":true,
    \\"relay":{},"tor":{},"location":{"continent":"OC","continent_name":"Oceania","country":"AU","country_name":"Australia",
    \\"timezone":"Australia/Sydney","currency_code":"AUD","currency_name":"Australian Dollar","currency_symbol":"$",
    \\"flag_emoji":"x","flag_unicode":"U+1F1E6"},
    \\"asn":{"asn":13335,"name":"Cloudflare, Inc.","domain":"cloudflare.com","prefix":"1.1.1.0/24","country":"US","rpki_status":"valid"},
    \\"hostname":"one.one.one.one","cap_reached":true}
;

const capped_message = "the organization's quota is used up; this answer has the basics";

/// A call that raised `QuotaExceeded` for a capped answer: the error as the
/// corpus names it, status 200, no retry, and the basics in the diagnostics.
fn expectCapped(failed: vpndetection.CallError!vpndetection.Lookup, diag: *const vpndetection.Diagnostics) !void {
    if (failed) |answer| {
        answer.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.QuotaExceeded, err);
        try std.testing.expect(!vpndetection.isRetryable(err));
        try std.testing.expectEqualStrings("quota_exceeded", vpndetection.kindName(err));
    }
    try std.testing.expectEqual(@as(?u16, 200), diag.status);
    try std.testing.expectEqualStrings(capped_message, diag.message());
    const answer = (diag.result orelse return error.TestUnexpectedResult).*;
    try std.testing.expectEqual(@as(?bool, null), answer.value.is_vpn);
    try std.testing.expectEqual(@as(?bool, true), answer.value.cap_reached);
    try std.testing.expectEqual(@as(?bool, false), answer.value.is_relay);
    try std.testing.expectEqualStrings("Cloudflare, Inc.", answer.value.asn.?.name);
    try std.testing.expectEqual(@as(?[]const u8, null), answer.value.asn.?.type);
    try std.testing.expect(std.mem.indexOf(u8, answer.raw, "is_vpn") == null);
}

test "a capped answer raises from the wire, from the cache and from myIp, never retried" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .{ .body = basics_answer });
    try harness.stub.route("/myip", .{ .body = basics_answer });

    var client = try harness.client(.{ .api_key = "key", .retries = 2 });
    defer client.deinit();
    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();

    try expectCapped(client.lookupWith("1.1.1.1", .{ .diagnostics = &diag }), &diag);
    try std.testing.expectEqual(1, harness.stub.callCount());

    // The answer is cached for its minute, and each hit raises again.
    try expectCapped(client.lookupWith("1.1.1.1", .{ .diagnostics = &diag }), &diag);
    try expectCapped(client.lookupWith("1.1.1.1", .{ .diagnostics = &diag }), &diag);
    try std.testing.expectEqual(1, harness.stub.callCount());

    // Not cached, and raised all the same.
    try expectCapped(client.myIpWith(.{ .diagnostics = &diag }), &diag);
    try std.testing.expectEqual(2, harness.stub.callCount());
}

test "a capped answer raises with no diagnostics given, and leaks nothing" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .{ .body = basics_answer });
    try harness.stub.route("/myip", .{ .body = basics_answer });

    var client = try harness.client(.{ .retries = 2 });
    defer client.deinit();
    try std.testing.expectError(error.QuotaExceeded, client.lookup("1.1.1.1"));
    try std.testing.expectError(error.QuotaExceeded, client.lookup("1.1.1.1"));
    try std.testing.expectError(error.QuotaExceeded, client.myIp());
    var uncached = try harness.client(.{ .cache = null });
    defer uncached.deinit();
    try std.testing.expectError(error.QuotaExceeded, uncached.lookup("1.1.1.1"));
}

test "a diagnostics reused after a capped answer frees it and reads the next call's detail" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .{ .body = basics_answer });
    try harness.stub.route("/8.8.8.8", .{ .status = 401, .body = "{\"error\":\"bad key\"}" });
    try harness.stub.routeLookup("9.9.9.9");

    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();
    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();
    try expectCapped(client.lookupWith("1.1.1.1", .{ .diagnostics = &diag }), &diag);

    try std.testing.expectError(error.Unauthorized, client.lookupWith("8.8.8.8", .{ .diagnostics = &diag }));
    try std.testing.expect(diag.result == null);
    try std.testing.expectEqual(@as(?u16, 401), diag.status);

    try expectCapped(client.lookupWith("1.1.1.1", .{ .diagnostics = &diag }), &diag);
    (try client.lookupWith("9.9.9.9", .{ .diagnostics = &diag })).deinit();
    try std.testing.expect(diag.result == null);
}

test "a bogon and an answer without cap_reached never raise, and a false one is answered" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    const arena = harness.stub.arena.allocator();
    try harness.stub.route("/8.8.8.8", .{ .body = try std.mem.replaceOwned(u8, arena, basics_answer, "\"cap_reached\":true", "\"cap_reached\":false") });

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const bogon = try client.lookup("10.0.0.1");
    defer bogon.deinit();
    try std.testing.expect(bogon.is_bogon);
    const keyless = try client.lookup("1.1.1.1");
    defer keyless.deinit();
    try std.testing.expectEqual(@as(?bool, null), keyless.value.cap_reached);
    const full = try client.lookup("8.8.8.8");
    defer full.deinit();
    try std.testing.expectEqual(@as(?bool, false), full.value.cap_reached);
    try std.testing.expectEqual(@as(?bool, null), full.value.is_vpn);
}

test "an answer that carries is_vpn reads it as served, and one with a null or non-boolean is_vpn is refused" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const arena = harness.stub.arena.allocator();
    const uncapped = try std.mem.replaceOwned(u8, arena, basics_answer, ",\"cap_reached\":true", "");
    try harness.stub.route("/1.1.1.1", .{ .body = try std.mem.replaceOwned(u8, arena, uncapped, "\"is_relay\":false,", "\"is_vpn\":true,\"is_relay\":false,") });

    var client = try harness.client(.{ .api_key = "key" });
    defer client.deinit();
    const served = try client.lookup("1.1.1.1");
    defer served.deinit();
    try std.testing.expectEqual(@as(?bool, true), served.value.is_vpn);
    try std.testing.expect(std.mem.indexOf(u8, served.raw, "\"is_vpn\":true") != null);

    for ([_][]const u8{ "null", "\"true\"", "0", "{}" }) |bad| {
        const text = try std.fmt.allocPrint(arena, "\"is_vpn\":{s},\"is_relay\":false,", .{bad});
        try harness.stub.route("/8.8.8.8", .{ .body = try std.mem.replaceOwned(u8, arena, uncapped, "\"is_relay\":false,", text) });
        try std.testing.expectError(error.ServerError, client.lookup("8.8.8.8"));
    }
}

/// The entry's failure, or a failed test when the address was answered.
fn failureOf(entry: vpndetection.Batch.Entry) !vpndetection.Batch.Failure {
    return switch (entry) {
        .failed => |failure| failure,
        .ok => error.TestUnexpectedResult,
    };
}

test "a capped batch entry is that address's error, and an entry without is_vpn is read" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{
        .body = "{\"results\":{\"1.1.1.1\":{\"ip\":\"1.1.1.1\",\"cap_reached\":true}," ++
            "\"4.4.4.4\":{\"ip\":\"4.4.4.4\",\"is_vpn\":true}," ++
            "\"9.9.9.9\":{\"ip\":\"9.9.9.9\"}," ++
            "\"8.8.8.8\":{\"ip\":\"8.8.8.8\",\"is_vpn\":null}}}",
        .verbatim = true,
    });
    var client = try harness.client(.{ .retries = 2, .api_key = "key" });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "4.4.4.4", "9.9.9.9", "8.8.8.8" }, .{});
    defer batch.deinit();

    const capped = try failureOf(batch.get("1.1.1.1").?);
    try std.testing.expectEqual(error.QuotaExceeded, capped.err);
    try std.testing.expectEqual(@as(?u16, 200), capped.diagnostics.status);
    const basics = capped.diagnostics.result.?;
    try std.testing.expectEqual(@as(?bool, null), basics.value.is_vpn);
    try std.testing.expectEqual(@as(?bool, true), basics.value.cap_reached);
    try std.testing.expectEqual(@as(?bool, true), batch.get("4.4.4.4").?.ok.value.is_vpn);
    try std.testing.expectEqual(@as(?bool, null), batch.get("9.9.9.9").?.ok.value.is_vpn);
    switch (batch.get("8.8.8.8").?) {
        .ok => return error.TestUnexpectedResult,
        .failed => |failure| try std.testing.expectEqual(error.ServerError, failure.err),
    }
    try std.testing.expectEqual(1, harness.stub.callCount());
}

// Entries keyed by two spellings of one carried address share one request, and
// each owns its answer: a capped one is copied, never freed twice, which the
// testing allocator reports.
test "two spellings of one capped address each carry their own answer" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/1.1.1.1", .{ .body = basics_answer });

    var client = try harness.client(.{ .retries = 0, .api_key = "key" });
    defer client.deinit();
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "::ffff:1.1.1.1" }, .{});
    defer batch.deinit();

    try std.testing.expectEqual(2, batch.count());
    var held: [2]*const vpndetection.Lookup = undefined;
    for (&held, batch.keys()) |*slot, ip| {
        const failure = try failureOf(batch.get(ip).?);
        try std.testing.expectEqual(error.QuotaExceeded, failure.err);
        slot.* = failure.diagnostics.result.?;
        try std.testing.expectEqualStrings("1.1.1.1", slot.*.value.ip);
    }
    try std.testing.expect(held[0] != held[1]);
    try std.testing.expectEqual(1, harness.stub.callCount());
}

test "a date-time in any of RFC 3339's spellings is read" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const arena = harness.stub.arena.allocator();
    try harness.stub.route("/api/v1/entitlement", .{ .body = try std.mem.replaceOwned(u8, arena, entitlement_ok, "2026-10-01T00:00:00Z", "2026-10-01t00:00:00z") });
    try harness.stub.route("/api/v1/database/list", .{ .body = try std.mem.replaceOwned(u8, arena, list_ok, "2026-01-01T00:00:00Z", "2026-01-01t00:00:00Z") });
    try harness.stub.route("/api/v1/database/downloads", .{ .body = try std.mem.replaceOwned(u8, arena, downloads_ok, "2026-10-20T10:00:00Z", "2026-10-20T10:00:00z") });
    var client = try harness.client(.{ .retries = 2, .cache = null });
    defer client.deinit();

    const entitlement = try client.myEntitlement();
    defer entitlement.deinit();
    try std.testing.expectEqualStrings("2026-10-01t00:00:00z", entitlement.value.usage.window_start);
    const catalog = try client.database().list(.{});
    defer catalog.deinit();
    try std.testing.expectEqualStrings("2026-01-01t00:00:00Z", catalog.value[0].starts.?);
    const downloads = try client.database().downloads(null, .{});
    defer downloads.deinit();
    try std.testing.expectEqualStrings("2026-10-20T10:00:00z", downloads.value[0].created);
    try std.testing.expectEqual(3, harness.stub.callCount());
}

// A proxy's or a gateway's own refusal is classified by its status alone, and
// sent once, whatever its body is and whatever it is labeled as.
test "a 4xx whose body is not the API's is classified by its status and sent once" {
    const gpa = std.testing.allocator;
    const Refusal = struct { status: u16, body: []const u8, want: anyerror };
    const refusals = [_]Refusal{
        .{ .status = 401, .body = "<html><body>401 Authorization Required</body></html>", .want = error.Unauthorized },
        .{ .status = 403, .body = "", .want = error.Forbidden },
        .{ .status = 429, .body = "<html><body>Too Many Requests</body></html>", .want = error.QuotaExceeded },
        .{ .status = 400, .body = "<html><body>Bad Request</body></html>", .want = error.BadRequest },
    };
    const labels = [_][]const u8{ "text/html", "application/json" };
    for (refusals) |refusal| for (labels) |label| for (paths_of_every_call) |path| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const headers = try harness.stub.arena.allocator().dupe(Route.Header, &.{.{ .name = "Content-Type", .value = label }});
        try harness.stub.route(path, .{ .status = refusal.status, .body = refusal.body, .headers = headers, .verbatim = true });
        var client = try harness.client(.{ .retries = 2, .cache = null });
        defer client.deinit();
        var diag: vpndetection.Diagnostics = .{};
        const failed: ?anyerror = if (std.mem.eql(u8, path, "/batch")) blk: {
            var batch = try client.lookupBatch(&.{"1.1.1.1"}, .{});
            defer batch.deinit();
            break :blk switch (batch.get("1.1.1.1").?) {
                .ok => null,
                .failed => |failure| failed: {
                    diag = failure.diagnostics;
                    break :failed failure.err;
                },
            };
        } else callFor(&client, path, &diag);
        std.testing.expectEqual(@as(?anyerror, refusal.want), failed) catch |err| {
            std.debug.print("{s} answering {d} as {s}\n", .{ path, refusal.status, label });
            return err;
        };
        try std.testing.expectEqual(1, harness.stub.callCount());
        try std.testing.expectEqual(@as(?u16, refusal.status), diag.status);
    };
}

const paths_of_every_call = [_][]const u8{
    "/1.1.1.1",              "/myip",                     "/api/v1/entitlement",       "/batch",
    "/api/v1/database/list", "/api/v1/database/metadata", "/api/v1/database/checksum", "/api/v1/database/downloads",
};

// std returns a connection whose write failed to its pool, where the next call
// finds it: after an origin reset an idle one, every later call failed on it.
test "a connection the origin reset while idle fails one call, not every later one" {
    // Each way the SDK writes a request.
    const Write = enum { get, batch, oauth_get, oauth_post };
    for (std.enums.values(Write)) |write| {
        const gpa = std.testing.allocator;
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.route("/9.9.9.9", .{ .body = "{\"ip\":\"9.9.9.9\"}", .reset = true });
        try harness.stub.routeLookup("1.1.1.1");

        var client = try harness.client(.{ .cache = null, .retries = 0 });
        defer client.deinit();
        (try client.lookup("9.9.9.9")).deinit();
        try harness.stub.resetIdle();

        switch (write) {
            .get => try std.testing.expectError(error.Network, client.lookup("1.1.1.1")),
            .batch => {
                var batch = try client.lookupBatch(&.{"1.1.1.1"}, .{});
                defer batch.deinit();
                try std.testing.expectEqual(error.Network, batch.get("1.1.1.1").?.failed.err);
            },
            .oauth_get => try std.testing.expectError(error.Network, client.oauth().metadata(.{})),
            .oauth_post => try std.testing.expectError(error.Network, client.oauth().revoke("id", "token", .{})),
        }
        const after = client.lookup("1.1.1.1") catch |err| {
            std.debug.print("after a failed {s}: {s}\n", .{ @tagName(write), @errorName(err) });
            return err;
        };
        after.deinit();
    }
}

// std writes a string that is not UTF-8 as an array of numbers, which the API
// refuses the whole body for: one visitor's bytes failed every address beside it.
test "a batch holding bytes that are not UTF-8 fails no other address" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("9.9.9.9");

    var client = try harness.client(.{ .cache = null, .retries = 0 });
    defer client.deinit();
    var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer agents.deinit(gpa);
    try agents.put(gpa, "1.1.1.1", "bad\x80agent");
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "9.9.9.9", "8.8.8.8\x80" }, .{ .user_agents = agents });
    defer batch.deinit();

    try std.testing.expectEqual(1, harness.stub.callCount());
    try std.testing.expectEqualStrings(
        "{\"ips\":[\"1.1.1.1\",\"9.9.9.9\"],\"user_agents\":{\"1.1.1.1\":\"bad\u{FFFD}agent\"}}",
        harness.stub.seen()[0].body,
    );
    try std.testing.expect(batch.get("1.1.1.1").? == .ok);
    try std.testing.expect(batch.get("9.9.9.9").? == .ok);
    const refused = batch.get("8.8.8.8\x80").?.failed;
    try std.testing.expectEqual(error.BadRequest, refused.err);
    try std.testing.expectEqualStrings("the address is not UTF-8, so it is no IP address", refused.diagnostics.message());
}

// A path segment of "." or ".." names another path, which the API redirects.
test "a dot segment is refused, never sent" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();

    var client = try harness.client(.{});
    defer client.deinit();
    try std.testing.expectError(error.BadRequest, client.lookup("."));
    try std.testing.expectError(error.BadRequest, client.lookup(".."));
    try std.testing.expectEqual(0, harness.stub.callCount());
}

// The API refuses a part with a leading zero, and read as decimal the first and
// last of these are private addresses, answered locally as clean ones.
test "an IPv4 part with a leading zero makes no address" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("8.8.8.8");

    var client = try harness.client(.{});
    defer client.deinit();
    for ([_][]const u8{ "010.8.8.8", "::ffff:08.8.8.8", "2606:4700::08.8.8.8", "::ffff:010.0.0.1" }) |ip| {
        var diag: vpndetection.Diagnostics = .{};
        if (client.lookupWith(ip, .{ .diagnostics = &diag })) |answer| {
            answer.deinit();
            std.debug.print("\"{s}\" was answered\n", .{ip});
            return error.TestExpectedError;
        } else |err| try std.testing.expectEqual(error.BadRequest, err);
        try std.testing.expectEqualStrings("not a valid IP address", diag.message());
    }
    try std.testing.expectEqual(0, harness.stub.callCount());
}

// The cache and a batch key an answer on the address and the agent, so text
// holding a space must not spell another pair's key.
test "an address holding a space is not answered as another address and agent" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var client = try harness.client(.{});
    defer client.deinit();
    (try client.lookupWith("1.1.1.1", .{ .user_agent = "x y" })).deinit();
    try std.testing.expectError(error.BadRequest, client.lookup("1.1.1.1 x y"));

    var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer agents.deinit(gpa);
    try agents.put(gpa, "1.1.1.1", "x");
    var batch = try client.lookupBatch(&.{ "1.1.1.1", "1.1.1.1 x" }, .{ .user_agents = agents });
    defer batch.deinit();
    try std.testing.expect(batch.get("1.1.1.1").? == .ok);
    try std.testing.expect(batch.get("1.1.1.1 x").? == .failed);
}

// `{any}` walks every member, pointers to structs included, and writes a slice
// of bytes as their numbers. `{f}` does not compile for a client.
test "a dumped client shows neither the API key nor a login in the base URL" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    var client = try vpndetection.Client.init(gpa, threaded.io(), .{
        .api_key = "mk_test_s3cretkey",
        .base_url = "https://someone:s3cretpass@api.example.test",
    });
    defer client.deinit();

    const printed = try std.fmt.allocPrint(gpa, "{any} {any} {any} {any} {any}", .{
        client, &client, client.database(), client.oauth(), client.transport,
    });
    defer gpa.free(printed);
    for ([_][]const u8{ "s3cretkey", "s3cretpass", "someone" }) |secret| {
        try std.testing.expect(std.mem.indexOf(u8, printed, secret) == null);
        const bytes = try std.fmt.allocPrint(gpa, "{any}", .{secret});
        defer gpa.free(bytes);
        try std.testing.expect(std.mem.indexOf(u8, printed, std.mem.trim(u8, bytes, "{ }")) == null);
    }
}

test "a login in the base URL is not in the link for a browser, and breaks no call" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    var buffer: [64]u8 = undefined;
    const host = harness.stub.baseUrl(&buffer)["http://".len..];
    const base_url = try std.mem.concat(gpa, u8, &.{ "http://someone:s3cret%40pass@", host });
    defer gpa.free(base_url);
    var client = try vpndetection.Client.init(gpa, harness.io(), .{ .base_url = base_url, .retries = 0 });
    defer client.deinit();

    const link = try client.oauth().authorizationUrl("id", "https://example.test/cb", "challenge", .{});
    defer gpa.free(link);
    const want = try std.mem.concat(gpa, u8, &.{ "http://", host, "/oauth/authorize?" });
    defer gpa.free(want);
    try std.testing.expect(std.mem.startsWith(u8, link, want));
    try std.testing.expect(std.mem.indexOf(u8, link, "s3cret") == null);

    (try client.lookup("1.1.1.1")).deinit();
    try std.testing.expectEqualStrings("", harness.stub.seen()[0].authorization);
}

// A `/`, `?` or `#` written as it is in a password ends the host early, so
// `user:12/34@host` names the host `user`, and the key went there. The stub stands
// for that host.
test "a password that cuts the host short sends the key nowhere" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    var buffer: [64]u8 = undefined;
    const named = harness.stub.baseUrl(&buffer);
    for ([_][]const u8{ "/34@api.example.test", "/@api.example.test", "?34@api.example.test", "#34@api.example.test" }) |rest| {
        const base_url = try std.mem.concat(gpa, u8, &.{ named, rest });
        defer gpa.free(base_url);
        var client = vpndetection.Client.init(gpa, harness.io(), .{
            .api_key = "mk_test_s3cretkey",
            .base_url = base_url,
            .retries = 0,
        }) catch |err| {
            try std.testing.expectEqual(error.InvalidBaseUrl, err);
            continue;
        };
        defer client.deinit();
        if (client.lookup("1.1.1.1")) |answer| answer.deinit() else |_| {}
        for (harness.stub.seen()) |call| {
            std.debug.print("{s}: {s} carried \"{s}\"\n", .{ rest, call.path, call.authorization });
        }
        return error.TestUnexpectedResult;
    }
    try std.testing.expectEqual(0, harness.stub.callCount());
}

// Zig 0.16 splits a login at its first `@` and reads the rest as the host, or, past
// a `]`, drops it and asks [::1]. 0.17 splits at the last, where both logins work.
test "a second @ in a login is refused, or the login ends at the last" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    var buffer: [64]u8 = undefined;
    const host = harness.stub.baseUrl(&buffer)["http://".len..];
    for ([_][]const u8{ "alice:p@ss@", "alice:p@[::1]x@" }) |login| {
        errdefer std.debug.print("{s}\n", .{login});
        const base_url = try std.mem.concat(gpa, u8, &.{ "http://", login, host });
        defer gpa.free(base_url);
        var client = vpndetection.Client.init(gpa, harness.io(), .{ .base_url = base_url, .retries = 0 }) catch |err| {
            try std.testing.expectEqual(error.InvalidBaseUrl, err);
            continue;
        };
        defer client.deinit();
        (try client.lookup("1.1.1.1")).deinit();
    }
}

/// Zig 0.17's parser refuses some hosts itself, as `InvalidHostName`, before
/// the client's own check of them.
fn expectRefusedHost(want: []const u8, got: []const u8) !void {
    if (std.mem.eql(u8, got, "InvalidHostName")) return;
    try std.testing.expectEqualStrings(want, got);
}

// std asserts on a host name past 255 bytes rather than failing, which ended
// the process.
test "a host name too long to resolve fails as Network on every way out" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    var client = vpndetection.Client.init(gpa, threaded.io(), .{
        .base_url = "http://" ++ @as([300]u8, @splat('a')),
        .retries = 0,
    }) catch |err| {
        // Zig 0.17's parser refuses such a host itself, so no client is built.
        try std.testing.expectEqual(error.InvalidBaseUrl, err);
        return;
    };
    defer client.deinit();

    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(error.Network, client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
    try std.testing.expectEqualStrings("NameTooLong", diagnostics.message());
    var batch = try client.lookupBatch(&.{"1.1.1.1"}, .{});
    defer batch.deinit();
    try std.testing.expectEqual(error.Network, batch.get("1.1.1.1").?.failed.err);
    try std.testing.expectError(error.Network, client.oauth().revoke("id", "token", .{}));
}

// Each of these is within 255 bytes and still ended the process in std's
// resolver.
test "a host name the resolver cannot take fails as Network" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const label = @as([63]u8, @splat('a')) ++ ".";
    const cases = [_]struct { host: []const u8, want: []const u8 }{
        .{ .host = label ++ label ++ label ++ @as([62]u8, @splat('a')), .want = "NameTooLong" },
        .{ .host = label ++ label ++ label ++ label[0..63], .want = "NameTooLong" },
        .{ .host = "api..example.invalid", .want = "InvalidHostName" },
        .{ .host = ".example.invalid", .want = "InvalidHostName" },
        .{ .host = @as([64]u8, @splat('a')) ++ ".invalid", .want = "InvalidHostName" },
        .{ .host = "api%2E%2Eexample.invalid", .want = "InvalidHostName" },
        .{ .host = "[" ++ @as([300]u8, @splat('a')) ++ "]", .want = "NameTooLong" },
        .{ .host = "[a..b]", .want = "InvalidHostName" },
        .{ .host = "api%00.example.invalid", .want = "InvalidHostName" },
    };
    for (cases) |case| {
        errdefer std.debug.print("{s}\n", .{case.host});
        const base_url = try std.mem.concat(gpa, u8, &.{ "http://", case.host });
        defer gpa.free(base_url);
        var client = vpndetection.Client.init(gpa, threaded.io(), .{ .base_url = base_url, .retries = 0 }) catch |err| {
            try std.testing.expectEqual(error.InvalidBaseUrl, err);
            continue;
        };
        defer client.deinit();
        var diagnostics: vpndetection.Diagnostics = .{};
        try std.testing.expectError(error.Network, client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
        try expectRefusedHost(case.want, diagnostics.message());
    }
}

// `match` is held to its type like every other member of an answer.
test "a proxy's match that is null or no string fails the lookup" {
    const gpa = std.testing.allocator;
    var wrong: usize = 0;
    for ([_][]const u8{ "resproxy", "mobproxy" }) |object| {
        for ([_][]const u8{ "null", "7", "true", "[]", "{}" }) |bad| {
            const harness = try Harness.start(gpa);
            defer harness.deinit();
            try harness.stub.route("/1.1.1.1", .ok(try harness.stub.printed(
                "{{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"{s}\":{{\"match\":{s}}}}}",
                .{ object, bad },
            )));
            var client = try harness.client(.{ .retries = 0 });
            defer client.deinit();
            if (client.lookup("1.1.1.1")) |answer| {
                answer.deinit();
                std.debug.print("{s}.match {s} was read\n", .{ object, bad });
                wrong += 1;
            } else |err| try std.testing.expectEqual(error.ServerError, err);
        }
    }
    try std.testing.expectEqual(0, wrong);
}

/// The longest body `POST /batch` reads.
const api_batch_bytes = 3 * 1024 * 1024;

// A body past the limit is refused whole, so a batch cut by count alone lost
// every address sent beside a few very long lines.
test "over-long lines in a batch never fail the addresses sent with them" {
    const gpa = std.testing.allocator;
    var wrong: usize = 0;
    for ([_]bool{ true, false }) |cached| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        harness.stub.batch_body_limit = api_batch_bytes;
        const arena = harness.stub.arena.allocator();
        var ips: std.ArrayList([]const u8) = .empty;
        for (0..1000) |i| {
            // Spread through the batch, as a log's junk is: two in every five.
            if (i % 5 < 2) {
                const line = try arena.alloc(u8, 9000);
                @memset(line, 'x');
                _ = try std.fmt.bufPrint(line, "{d:0>4}", .{i});
                try ips.append(arena, line);
                continue;
            }
            const ip = try harness.stub.printed("45.83.{d}.{d}", .{ i / 200, i % 200 + 1 });
            try harness.stub.routeLookup(ip);
            try ips.append(arena, ip);
        }
        var client = try harness.client(.{ .retries = 0, .cache = if (cached) .{} else null });
        defer client.deinit();

        var batch = try client.lookupBatch(ips.items, .{});
        defer batch.deinit();

        var failed: usize = 0;
        for (ips.items) |ip| {
            if (ip.len < 9000 and batch.get(ip).? != .ok) failed += 1;
        }
        var longest: usize = 0;
        for (harness.stub.seen()) |call| longest = @max(longest, call.body.len);
        if (failed != 0 or longest > api_batch_bytes or harness.stub.callCount() != 2) {
            std.debug.print("cached {}: {d} of 600 addresses failed, {d} requests, the longest {d} bytes\n", .{
                cached, failed, harness.stub.callCount(), longest,
            });
            wrong += 1;
        }
    }
    try std.testing.expectEqual(0, wrong);
}

// An agent counts against the body as it is written: a control character is six
// bytes of JSON, and a byte that is no UTF-8 goes as three.
test "a batch counts its user agents as they are written" {
    const gpa = std.testing.allocator;
    var wrong: usize = 0;
    for ([_]struct { byte: u8, len: usize }{ .{ .byte = 1, .len = 600 }, .{ .byte = 0xff, .len = 1100 } }) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        harness.stub.batch_body_limit = api_batch_bytes;
        const arena = harness.stub.arena.allocator();
        const agent = try arena.alloc(u8, case.len);
        @memset(agent, case.byte);
        var ips: std.ArrayList([]const u8) = .empty;
        var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
        for (0..1000) |i| {
            const ip = try harness.stub.printed("45.83.{d}.{d}", .{ i / 200, i % 200 + 1 });
            try harness.stub.routeLookup(ip);
            try ips.append(arena, ip);
            try agents.put(arena, ip, agent);
        }
        var client = try harness.client(.{ .retries = 0 });
        defer client.deinit();

        var batch = try client.lookupBatch(ips.items, .{ .user_agents = agents });
        defer batch.deinit();

        var failed: usize = 0;
        for (batch.values()) |entry| {
            if (entry != .ok) failed += 1;
        }
        var longest: usize = 0;
        for (harness.stub.seen()) |call| longest = @max(longest, call.body.len);
        if (failed != 0 or longest > api_batch_bytes or harness.stub.callCount() != 2) {
            std.debug.print("agents of byte {d}: {d} failed, {d} requests, the longest {d} bytes\n", .{
                case.byte, failed, harness.stub.callCount(), longest,
            });
            wrong += 1;
        }
    }
    try std.testing.expectEqual(0, wrong);
}

// A line no request can hold goes alone, and the refusal is its own.
test "an entry too long for any batch request fails alone" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    harness.stub.batch_body_limit = api_batch_bytes;
    const long = try harness.stub.arena.allocator().alloc(u8, api_batch_bytes);
    @memset(long, 'x');
    try harness.stub.routeLookup("45.83.91.1");
    try harness.stub.routeLookup("45.83.91.2");
    var client = try harness.client(.{});
    defer client.deinit();

    var batch = try client.lookupBatch(&.{ "45.83.91.1", long, "45.83.91.2" }, .{});
    defer batch.deinit();

    try std.testing.expect(batch.get("45.83.91.1").? == .ok);
    try std.testing.expect(batch.get("45.83.91.2").? == .ok);
    const failure = batch.get(long).?.failed;
    try std.testing.expectEqual(error.BadRequest, failure.err);
    try std.testing.expectEqual(@as(?u16, 413), failure.diagnostics.status);
    try std.testing.expectEqualStrings("request body too large", failure.diagnostics.message());
    try std.testing.expectEqual(3, harness.stub.callCount());
}

// A link nobody can fetch is an answer the call cannot read, whichever of the
// three calls asked for it: retried, and never quoted, since its query is its
// signature.
test "a download link that is no whole http URL is a retried ServerError, holding none of it" {
    const gpa = std.testing.allocator;
    const long_host = "http://" ++ @as([300]u8, @splat('a')) ++ "/file?sig=s3cret";
    var scratch = support.Scratch.start();
    defer scratch.deinit();
    var wrong: usize = 0;
    for ([_][]const u8{
        "/storage/file?sig=s3cret",                       "storage/file?sig=s3cret",
        "//127.0.0.1/file?sig=s3cret",                    "http://127.0.0.1:99999/file?sig=s3cret",
        "http://[::1/file?sig=s3cret",                    "http:///file?sig=s3cret",
        "ftp://127.0.0.1/file?sig=s3cret",                long_host,
        "http://bucket..s3.example.test/file?sig=s3cret", "http://" ++ @as([64]u8, @splat('a')) ++ ".test/file?sig=s3cret",
        "http://127.0.0.1::/file?sig=s3cret",
    }) |link| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const headers = [_]Route.Header{.{ .name = "Location", .value = link }};
        try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
        var client = try harness.client(.{ .api_key = "key", .retries = 1 });
        defer client.deinit();

        var diagnostics: vpndetection.Diagnostics = .{};
        defer diagnostics.deinit();
        if (client.database().downloadUrl("cdn_ip_v1", .csvgz, .{ .diagnostics = &diagnostics })) |url| {
            gpa.free(url);
            std.debug.print("{s} was handed back\n", .{link});
            wrong += 1;
            continue;
        } else |err| if (err != error.ServerError) {
            std.debug.print("{s} failed as {t}\n", .{ link, err });
            wrong += 1;
            continue;
        }
        try std.testing.expectEqual(2, harness.stub.callCount());
        try std.testing.expectEqual(@as(?u16, 302), diagnostics.status);
        try std.testing.expect(std.mem.indexOf(u8, diagnostics.message(), "s3cret") == null);
        try std.testing.expect(std.mem.indexOfAny(u8, diagnostics.message(), "/?@") == null);

        try std.testing.expectError(error.ServerError, client.database().downloadBytes("cdn_ip_v1", .csvgz, .{}));
        try std.testing.expectError(error.ServerError, client.database().download("cdn_ip_v1", .csvgz, scratch.path("x"), .{}));
    }
    try std.testing.expectEqual(0, wrong);

    // A whole link is handed back as served, byte for byte, whatever its host is
    // spelled like.
    for ([_][]const u8{
        "https://s3.example.test/file?X-Amz-Credential=a%2Fb&s=c%26d%2Be",
        "HTTPS://s3.example.test/file?sig=1",
        "http://[2606:4700::1]:9000/file?sig=1",
        "https://my_bucket.s3.example.test:443/file?sig=1",
        "https://s3.example.test:/file?sig=1",
    }) |link| {
        errdefer std.debug.print("{s}\n", .{link});
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const headers = [_]Route.Header{.{ .name = "Location", .value = link }};
        try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
        var client = try harness.client(.{ .api_key = "key", .retries = 0 });
        defer client.deinit();

        const url = try client.database().downloadUrl("cdn_ip_v1", .csvgz, .{});
        defer gpa.free(url);
        try std.testing.expectEqualStrings(link, url);
    }
}

// A batch sends what it is given, so an entry may be text a visitor wrote: the
// message for one the answer left out names an address alone, and never a zone,
// which holds any text.
test "a batch entry the answer left out is named only when it is an address" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.route("/batch", .{ .body = "{\"results\":{},\"errors\":{}}", .verbatim = true });
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();
    const named = [_][2][]const u8{
        .{ "8.8.8.8", "8.8.8.8" },
        .{ "2606:4700:4700:0:0:0:0:64", "2606:4700:4700::64" },
        .{ "::ffff:9.9.9.9", "9.9.9.9" },
    };
    const unnamed = [_][]const u8{
        "forged",
        "8.8.8.8\nforged",
        "example.com/forged",
        "2606:4700:4700::1111%x/forged",
        "forged " ++ @as([300]u8, @splat('a')),
    };
    var ips: [named.len + unnamed.len][]const u8 = undefined;
    for (named, 0..) |case, i| ips[i] = case[0];
    @memcpy(ips[named.len..], &unnamed);

    var batch = try client.lookupBatch(&ips, .{});
    defer batch.deinit();

    var buffer: [128]u8 = undefined;
    for (named) |case| {
        const failure = batch.get(case[0]).?.failed;
        try std.testing.expectEqual(error.ServerError, failure.err);
        try std.testing.expectEqualStrings(
            try std.fmt.bufPrint(&buffer, "the batch answer did not include {s}", .{case[1]}),
            failure.diagnostics.message(),
        );
    }
    for (unnamed) |text| {
        const failure = batch.get(text).?.failed;
        try std.testing.expectEqual(error.ServerError, failure.err);
        try std.testing.expectEqual(@as(?u16, 200), failure.diagnostics.status);
        try std.testing.expectEqualStrings("the batch answer did not include this address", failure.diagnostics.message());
    }
}

// An empty port is none. `downloadUrl` hands such a link back, so a transfer has
// to open it too, and std refuses it as written.
test "a download link whose port is left empty is opened" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const headers = [_]Route.Header{.{ .name = "Location", .value = "http://no-such-host.invalid:/file?sig=1" }};
    try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    defer diagnostics.deinit();

    // The host names nothing, so the transfer gets as far as looking it up.
    const got = client.database().downloadBytes("cdn_ip_v1", .csvgz, .{ .diagnostics = &diagnostics });

    try std.testing.expectError(error.Network, got);
    try std.testing.expect(!std.mem.eql(u8, "InvalidPort", diagnostics.message()));
}

// A scheme is case-insensitive, and std's client takes only the lower-case one.
test "an upper-case scheme is taken in a base URL and in a download link" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.route("/oauth/revoke", .ok("{}"));
    const link = try harness.stub.printed("HTTP://127.0.0.1:{d}{s}", .{ harness.stub.port, storage_path });
    const headers = [_]Route.Header{.{ .name = "Location", .value = link }};
    try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
    try harness.stub.route(storage_path, .ok("file"));
    var buffer: [64]u8 = undefined;
    const base_url = try std.mem.concat(gpa, u8, &.{ "HTTP://", harness.stub.baseUrl(&buffer)["http://".len..] });
    defer gpa.free(base_url);
    var client = try vpndetection.Client.init(gpa, harness.io(), .{ .base_url = base_url, .retries = 0 });
    defer client.deinit();

    (try client.lookup("1.1.1.1")).deinit();
    try client.oauth().revoke("id", "token", .{});
    const bytes = try client.database().downloadBytes("cdn_ip_v1", .csvgz, .{});
    defer gpa.free(bytes);
    try std.testing.expectEqualStrings("file", bytes);

    // Nothing listens on port 1, so this gets as far as connecting.
    var secure = try vpndetection.Client.init(gpa, harness.io(), .{ .base_url = "HtTpS://127.0.0.1:1", .retries = 0 });
    defer secure.deinit();
    var diagnostics: vpndetection.Diagnostics = .{};
    try std.testing.expectError(error.Network, secure.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
    try std.testing.expectEqualStrings("ConnectionRefused", diagnostics.message());
}

/// The real `Io`, except that /etc/resolv.conf is read from `path`, and
/// /etc/hosts from `hosts` where one is set. std's own resolver still reads the
/// machine's, so only the client's check sees these. Global state, since a vtable
/// function receives only the real `Io`'s userdata.
const ResolvConfAt = struct {
    var vtable: Io.VTable = undefined;
    var open: *const fn (?*anyopaque, Io.Dir, []const u8, Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File = undefined;
    var path: []const u8 = undefined;
    var hosts: ?[]const u8 = null;

    fn install(real: Io, at: []const u8) Io {
        hosts = null;
        vtable = real.vtable.*;
        open = vtable.dirOpenFile;
        vtable.dirOpenFile = dirOpenFile;
        path = at;
        return .{ .userdata = real.userdata, .vtable = &vtable };
    }

    fn dirOpenFile(userdata: ?*anyopaque, dir: Io.Dir, sub_path: []const u8, options: Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File {
        if (std.mem.eql(u8, sub_path, "/etc/resolv.conf")) return open(userdata, .cwd(), path, options);
        if (std.mem.eql(u8, sub_path, "/etc/hosts")) if (hosts) |file| return open(userdata, .cwd(), file, options);
        return open(userdata, dir, sub_path, options);
    }
};

// std asks for a name with fewer dots than `ndots` under each search domain
// first, and asserts on the two together past 253 bytes, which ended the
// process. Kubernetes pods have such domains and `ndots:5`.
test "a host name too long for a search domain fails as Network, from the base URL and a download link" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const label = @as([63]u8, @splat('a')) ++ ".";
    // 228 bytes: with the domain below and the dot between, 254.
    const host = label ++ label ++ label ++ @as([28]u8, @splat('b')) ++ ".invalid";
    const message = "the resolver cannot take the host name with the search domains of /etc/resolv.conf";

    var scratch = support.Scratch.start();
    defer scratch.deinit();
    try scratch.tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "resolv.conf",
        .data = "nameserver 127.0.0.1\nsearch a-pod.search.example.test\noptions ndots:5\n",
    });

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const headers = [_]Route.Header{.{ .name = "Location", .value = "http://" ++ host ++ "/file?sig=s3cret" }};
    try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
    const io = ResolvConfAt.install(harness.io(), scratch.path("resolv.conf"));
    var diagnostics: vpndetection.Diagnostics = .{};
    defer diagnostics.deinit();
    const options: vpndetection.CallOptions = .{ .diagnostics = &diagnostics };

    var far = try vpndetection.Client.init(gpa, io, .{ .base_url = "http://" ++ host, .retries = 0 });
    defer far.deinit();
    try std.testing.expectError(error.Network, far.lookupWith("1.1.1.1", options));
    try std.testing.expectEqualStrings(message, diagnostics.message());
    var batch = try far.lookupBatch(&.{"1.1.1.1"}, .{});
    defer batch.deinit();
    try std.testing.expectEqualStrings(message, batch.get("1.1.1.1").?.failed.diagnostics.message());
    try std.testing.expectError(error.Network, far.oauth().revoke("id", "token", .{ .diagnostics = &diagnostics }));
    try std.testing.expectEqualStrings(message, diagnostics.message());

    var buffer: [64]u8 = undefined;
    var near = try vpndetection.Client.init(gpa, io, .{ .base_url = harness.stub.baseUrl(&buffer), .retries = 0 });
    defer near.deinit();
    const link = try near.database().downloadUrl("cdn_ip_v1", .csvgz, options);
    defer gpa.free(link);
    try std.testing.expectError(error.Network, near.database().downloadBytes("cdn_ip_v1", .csvgz, options));
    try std.testing.expectEqualStrings(message, diagnostics.message());
}

// std answers a name /etc/hosts holds before any search, reading past a line its
// buffer cannot hold, and only where the line starts with an address.
test "a name /etc/hosts holds is not refused for a search domain" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const message = "the resolver cannot take the host name with the search domains of /etc/resolv.conf";

    var scratch = support.Scratch.start();
    defer scratch.deinit();
    var other = support.Scratch.start();
    defer other.deinit();
    // A search domain with an empty label, which no short name can be asked under.
    try scratch.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "resolv.conf", .data = "search .local\noptions ndots:5\n" });
    const HostsCase = struct { hosts: []const u8, refused: bool };
    for ([_]HostsCase{
        .{ .hosts = "127.0.0.1 api.hosts-test.invalid\n", .refused = false },
        .{ .hosts = "127.0.0.1 " ++ @as([600]u8, @splat('x')) ++ "\n::1 api.hosts-test.invalid\n", .refused = false },
        .{ .hosts = "not-an-address api.hosts-test.invalid\n", .refused = true },
        .{ .hosts = "127.0.0.1 another.hosts-test.invalid\n", .refused = true },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case.hosts});
        try other.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "hosts", .data = case.hosts });
        const io = ResolvConfAt.install(threaded.io(), scratch.path("resolv.conf"));
        ResolvConfAt.hosts = other.path("hosts");
        var client = try vpndetection.Client.init(gpa, io, .{ .base_url = "http://api.hosts-test.invalid", .retries = 0 });
        defer client.deinit();
        var diagnostics: vpndetection.Diagnostics = .{};
        defer diagnostics.deinit();
        // The machine's own files don't hold the name, so a lookup let through fails too.
        try std.testing.expectError(error.Network, client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
        try std.testing.expectEqual(case.refused, std.mem.eql(u8, message, diagnostics.message()));
    }
}

// Before 0.17 std searches for a `.localhost` subdomain like any other name, so
// one it cannot take has to be refused. `localhost` itself never is.
test "a .localhost name is refused for a search domain only where std searches for it" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const searched = builtin.zig_version.order(.{ .major = 0, .minor = 17, .patch = 0 }) == .lt;
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const message = "the resolver cannot take the host name with the search domains of /etc/resolv.conf";

    var scratch = support.Scratch.start();
    defer scratch.deinit();
    try scratch.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "resolv.conf", .data = "search .local\noptions ndots:5\n" });
    const io = ResolvConfAt.install(threaded.io(), scratch.path("resolv.conf"));
    const Local = struct { base_url: []const u8, refused: bool };
    for ([_]Local{
        .{ .base_url = "http://api.localhost:1", .refused = searched },
        .{ .base_url = "http://localhost:1", .refused = false },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case.base_url});
        var client = try vpndetection.Client.init(gpa, io, .{ .base_url = case.base_url, .retries = 0 });
        defer client.deinit();
        var diagnostics: vpndetection.Diagnostics = .{};
        defer diagnostics.deinit();
        // Nothing listens on port 1, so a lookup let through fails too.
        try std.testing.expectError(error.Network, client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }));
        try std.testing.expectEqual(case.refused, std.mem.eql(u8, message, diagnostics.message()));
    }
}

// std's parser panics on a zone past 255 bytes, which a percent-encoded one in a
// download link reaches within a host name's limits.
test "a download link with a long IPv6 zone fails as Network" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    const link = comptime blk: {
        var text: []const u8 = "http://[fe80::1";
        for (0..50) |_| text = text ++ "%61";
        text = text ++ ".";
        for (0..60) |_| text = text ++ "%61";
        break :blk text ++ "]/file";
    };
    const headers = [_]Route.Header{.{ .name = "Location", .value = link }};
    try harness.stub.route("/api/v1/database/download", .{ .status = 302, .headers = &headers });
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();

    // Zig 0.17's parser refuses such a link itself, as it is handed back.
    if (client.database().downloadBytes("cdn_ip_v1", .csvgz, .{})) |bytes| {
        gpa.free(bytes);
        return error.TestExpectedError;
    } else |err| try std.testing.expect(err == error.Network or err == error.ServerError);
}

// std hands its resolver the brackets too, which names no host, so an IPv6
// address never connected.
test "a base URL and a download link with an IPv6 address connect" {
    const gpa = std.testing.allocator;
    const harness = Harness.startOn(gpa, .{ .ip6 = .loopback(0) }) catch |err| switch (err) {
        error.AddressUnavailable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("9.9.9.9");
    try harness.stub.route("/.well-known/oauth-authorization-server", .{ .status = 500 });
    try routeDownload(harness, .ok("file"));
    var client = try harness.client(.{ .api_key = "mk_test_1234", .retries = 0 });
    defer client.deinit();

    (try client.lookup("1.1.1.1")).deinit();
    var batch = try client.lookupBatch(&.{"9.9.9.9"}, .{});
    batch.deinit();
    try std.testing.expectError(error.ServerError, client.oauth().metadata(.{}));
    const bytes = try client.database().downloadBytes("cdn_ip_v1", .csvgz, .{});
    defer gpa.free(bytes);
    try std.testing.expectEqualStrings("file", bytes);

    var buffer: [64]u8 = undefined;
    const host = harness.stub.baseUrl(&buffer)["http://".len..];
    try std.testing.expect(std.mem.startsWith(u8, host, "[::1]:"));
    const calls = harness.stub.seen();
    try std.testing.expectEqual(5, calls.len);
    for (calls) |call| try std.testing.expectEqualStrings(host, call.header("host").?);

    // An upper-case scheme reaches the address too, and its connection is freed.
    const shouted = try std.mem.concat(gpa, u8, &.{ "HTTP://", host });
    defer gpa.free(shouted);
    var other = try vpndetection.Client.init(gpa, harness.io(), .{ .base_url = shouted, .retries = 0 });
    defer other.deinit();
    (try other.lookup("1.1.1.1")).deinit();
}
