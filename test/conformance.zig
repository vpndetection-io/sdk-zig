//! Asserts the shared conformance corpus that every VPNDetection SDK asserts.
//!
//! The corpus is generated into testdata/ and is identical across languages, so
//! a behavior that drifts here fails here rather than surfacing as two client
//! libraries quietly disagreeing about the same address.

const std = @import("std");
const vpndetection = @import("vpndetection");

const support = @import("support.zig");
const corpus = support.corpus;

const Harness = support.Harness;
const Route = support.Route;

test "isBogon matches the canonical ranges" {
    const data = try corpus.load(std.testing.allocator);
    defer data.deinit();

    for (data.value.isBogon) |case| {
        std.testing.expectEqual(case.expect, vpndetection.isBogon(case.ip)) catch |err| {
            std.debug.print("isBogon({s}) should be {} ({s})\n", .{ case.ip, case.expect, case.why });
            return err;
        };
    }
}

// A server listening on :: sees every IPv4 visitor as ::ffff:a.b.c.d. Read whole
// that is inside ::ffff:0:0/96, so an SDK that did not unmap answered each one
// locally as a bogon.
test "an IPv4-mapped address is the IPv4 address it carries" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    for (data.value.ipv4Mapped) |case| {
        errdefer std.debug.print("{s} carries {s} ({s})\n", .{ case.ip, case.carries, case.why });
        try std.testing.expectEqual(case.expect, vpndetection.isBogon(case.ip));

        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.routeLookup(case.carries);
        var client = try harness.client(.{ .retries = 0 });
        defer client.deinit();

        const result = try client.lookup(case.ip);
        defer result.deinit();
        try std.testing.expectEqualStrings(case.carries, result.value.ip);
        try std.testing.expectEqual(case.expect, result.is_bogon);
        if (case.expect) {
            try std.testing.expectEqual(0, harness.stub.callCount());
        } else {
            try std.testing.expect(harness.stub.calledOnly(try harness.stub.printed("/{s}", .{case.carries})));
            const again = try client.lookup(case.carries);
            defer again.deinit();
            try std.testing.expectEqual(1, harness.stub.callCount());
        }

        // The mapped form alone: asked beside its plain form, a batch that sent
        // the address as given would still have been answered for the plain one.
        var fresh = try harness.client(.{ .retries = 0 });
        defer fresh.deinit();
        const before = harness.stub.callCount();
        var batch = try fresh.lookupBatch(&.{case.ip}, .{});
        defer batch.deinit();
        try std.testing.expectEqual(1, batch.count());
        try std.testing.expectEqualStrings(case.ip, batch.keys()[0]);
        try std.testing.expectEqualStrings(case.carries, batch.get(case.ip).?.ok.value.ip);
        if (case.expect) {
            try std.testing.expectEqual(before, harness.stub.callCount());
        } else {
            try std.testing.expectEqual(before + 1, harness.stub.callCount());
            const sent = try std.json.parseFromSlice(struct { ips: []const []const u8 }, gpa, harness.stub.seen()[before].body, .{});
            defer sent.deinit();
            try std.testing.expectEqual(1, sent.value.ips.len);
            try std.testing.expectEqualStrings(case.carries, sent.value.ips[0]);
        }
    }
}

const SentBatch = struct {
    ips: []const []const u8,
    user_agents: ?std.json.ArrayHashMap([]const u8) = null,
};

/// An origin answering every spelling of a group (and the text it carries) with
/// the answer for the carried text, so what counts is how many requests arrive
/// and for which text, never whether one was answered.
fn routeSpellings(harness: *Harness, case: corpus.SpellingCase) !void {
    const body = try harness.stub.printed("{{\"ip\":\"{s}\",\"is_vpn\":false}}", .{case.carries});
    try harness.stub.route(try harness.stub.printed("/{s}", .{case.carries}), .ok(body));
    for (case.ips) |ip| {
        try harness.stub.route(try harness.stub.printed("/{s}", .{ip}), .ok(body));
    }
}

// One IPv6 address has many spellings, and the API answers each in one text, so
// the cache, the board of requests in the air and the request itself read it.
test "every spelling of an IPv6 address is one request, for its canonical text" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    // Every group is measured before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    for (data.value.ipv6Spellings) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try routeSpellings(harness, case);
        var client = try harness.client(.{ .retries = 0 });
        defer client.deinit();

        for (case.ips) |ip| {
            const result = try client.lookup(ip);
            defer result.deinit();
            try std.testing.expectEqualStrings(case.carries, result.value.ip);
        }
        if (!harness.stub.calledOnly(try harness.stub.printed("/{s}", .{case.carries}))) {
            std.debug.print("{s} ({s}): {d} requests\n", .{ case.carries, case.why, harness.stub.callCount() });
            wrong = error.TestExpectedEqual;
        }
    }
    if (wrong) |err| return err;
}

test "a batch of spellings sends the address once and keys each answer as passed" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    // Every group is measured before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    // The cache off as well: a batch holds an address once whatever remembers it.
    for ([_]bool{ true, false }) |cached| {
        for (data.value.ipv6Spellings) |case| {
            const harness = try Harness.start(gpa);
            defer harness.deinit();
            try routeSpellings(harness, case);
            var client = try harness.client(.{ .retries = 0, .cache = if (cached) .{} else null });
            defer client.deinit();

            var batch = try client.lookupBatch(case.ips, .{});
            defer batch.deinit();
            try std.testing.expectEqual(1, harness.stub.callCount());
            const sent = try std.json.parseFromSlice(SentBatch, gpa, harness.stub.seen()[0].body, .{});
            defer sent.deinit();
            if (sent.value.ips.len != 1 or !std.mem.eql(u8, case.carries, sent.value.ips[0])) {
                std.debug.print("{s} ({s}): the batch body held {d} addresses, the first {s}\n", .{
                    case.carries,
                    case.why,
                    sent.value.ips.len,
                    sent.value.ips[0],
                });
                wrong = error.TestExpectedEqual;
            }

            try std.testing.expectEqual(case.ips.len, batch.count());
            for (case.ips, batch.keys()) |ip, key| {
                try std.testing.expectEqualStrings(ip, key);
                try std.testing.expectEqualStrings(case.carries, batch.get(ip).?.ok.value.ip);
            }
            if (cached) {
                // Landed under the canonical text, so any spelling is then a hit.
                const hit = try client.lookup(case.ips[case.ips.len - 1]);
                defer hit.deinit();
                try std.testing.expectEqual(1, harness.stub.callCount());
            }
        }
    }
    if (wrong) |err| return err;
}

test "a batch sends one agent under the canonical text of an address's spellings" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    // Every group is measured before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    for (data.value.ipv6Spellings) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try routeSpellings(harness, case);
        var client = try harness.client(.{ .retries = 0 });
        defer client.deinit();

        var agents: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer agents.deinit(gpa);
        for (case.ips) |ip| {
            try agents.put(gpa, ip, "agent-a");
        }
        var batch = try client.lookupBatch(case.ips, .{ .user_agents = agents });
        defer batch.deinit();

        try std.testing.expectEqual(1, harness.stub.callCount());
        const sent = try std.json.parseFromSlice(SentBatch, gpa, harness.stub.seen()[0].body, .{});
        defer sent.deinit();
        const carried_agent = if (sent.value.user_agents) |held| held.map.get(case.carries) else null;
        if (sent.value.ips.len != 1 or !std.mem.eql(u8, case.carries, sent.value.ips[0]) or
            carried_agent == null or !std.mem.eql(u8, "agent-a", carried_agent.?))
        {
            std.debug.print("{s} ({s}): the batch body held {d} addresses, the agent under {s}: {?s}\n", .{
                case.carries,
                case.why,
                sent.value.ips.len,
                case.carries,
                carried_agent,
            });
            wrong = error.TestExpectedEqual;
        }
        for (case.ips) |ip| {
            try std.testing.expect(batch.get(ip).? == .ok);
        }
    }
    if (wrong) |err| return err;
}

// RFC 5952: lowercase hex, no leading zeros, the first longest run of two or more
// zero groups as `::`, and no `::` for one zero group. What is no IPv6 address is
// sent as given, for the API to judge.
test "the text sent is RFC 5952's, and what is no IPv6 address is sent as given" {
    const gpa = std.testing.allocator;
    const cases = [_][2][]const u8{
        .{ "2606:4700:0:0:1:0:0:1111", "2606:4700::1:0:0:1111" },
        .{ "2606:4700:0:1:0:0:0:1111", "2606:4700:0:1::1111" },
        .{ "2606:4700:4700:1:0:0:0:0", "2606:4700:4700:1::" },
        .{ "2606:4700:0:4700:1:2:3:4", "2606:4700:0:4700:1:2:3:4" },
        .{ "2A00:1450:4001:0801:0000:0000:0000:200E", "2a00:1450:4001:801::200e" },
        .{ "0:0:0:0:0:ffff:808:808", "8.8.8.8" },
        .{ "::FFFF:8.8.8.8", "8.8.8.8" },
        .{ "8.8.8.8", "8.8.8.8" },
        .{ "2606:4700:4700::1111%eth0", "2606:4700:4700::1111%eth0" },
    };
    for (cases) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        try harness.stub.routeLookup(case[0]);
        try harness.stub.routeLookup(case[1]);
        var client = try harness.client(.{ .retries = 0 });
        defer client.deinit();

        const result = try client.lookup(case[0]);
        defer result.deinit();
        errdefer std.debug.print("{s} should be sent as {s}\n", .{ case[0], case[1] });
        try std.testing.expect(harness.stub.calledOnly(try harness.stub.printed("/{s}", .{case[1]})));
    }
}

test "a bogon is answered locally, with the ip it was passed as" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();

    const spelling = "FE80:0:0:0:0:0:0:1";
    const result = try client.lookup(spelling);
    defer result.deinit();
    try std.testing.expect(result.is_bogon);
    try std.testing.expectEqualStrings(spelling, result.value.ip);

    var batch = try client.lookupBatch(&.{ spelling, "fe80::1" }, .{});
    defer batch.deinit();
    try std.testing.expectEqual(2, batch.count());
    try std.testing.expectEqualStrings(spelling, batch.get(spelling).?.ok.value.ip);
    try std.testing.expectEqualStrings("fe80::1", batch.get("fe80::1").?.ok.value.ip);
    try std.testing.expectEqual(0, harness.stub.callCount());
}

// The corpus's, and more: an `@` anywhere past the host, and the hosts std's
// resolver ends the process on, with one past them.
test "a base url with an @ past its host is refused, and any other login kept" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const section = data.value.baseUrlLogin;
    try std.testing.expect(section.refused.len > 0 and section.accepted.len > 0);
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();

    const refused = [_][]const u8{
        "https://proxy.example.test/v1/@edge",
        "https://proxy.example.test/@",
        "https://proxy.example.test?user=a@b",
        "https://proxy.example.test#a@b",
        "https://alice:123/456\r\n@api.vpndetection.io",
        "https://alice:p@ss/word@api.vpndetection.io",
        "http://[a..b]/@x",
        "http://[" ++ @as([300]u8, @splat('a')) ++ "]?@x",
        "http://api%00.example.invalid#@x",
    };
    var wrong: usize = 0;
    for ([_][]const []const u8{ section.refused, &refused }) |list| {
        for (list) |base_url| {
            var client = vpndetection.Client.init(gpa, threaded.io(), .{ .base_url = base_url }) catch |err| {
                try std.testing.expectEqual(error.InvalidBaseUrl, err);
                continue;
            };
            client.deinit();
            std.debug.print("built a client for {s}\n", .{base_url});
            wrong += 1;
        }
    }
    try std.testing.expectEqual(0, wrong);

    const kept = [_][]const u8{
        "https://alice:123%2F456@api.vpndetection.io",
        "https://user:pass@proxy.example.test/v1",
        "https://user@proxy.example.test:8443",
    };
    for ([_][]const []const u8{ section.accepted, &kept }) |list| {
        for (list) |base_url| {
            errdefer std.debug.print("refused {s}\n", .{base_url});
            var client = try vpndetection.Client.init(gpa, threaded.io(), .{ .base_url = base_url });
            client.deinit();
        }
    }
}

// The address is a path of its own on the API, so a few words are other calls.
test "text that is no address is refused with nothing sent" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const expect = data.value.notAddresses.expect;

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    // The caller's own address, which `myip` sent as a path would answer with.
    try harness.stub.route("/myip", .ok("{\"ip\":\"45.83.91.1\",\"is_vpn\":false}"));
    var client = try harness.client(.{});
    defer client.deinit();

    // Every text is measured before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    for (data.value.notAddresses.texts) |text| {
        var diag: vpndetection.Diagnostics = .{};
        defer diag.deinit();
        const before = harness.stub.callCount();
        if (client.lookupWith(text, .{ .diagnostics = &diag })) |answer| {
            answer.deinit();
            std.debug.print("notAddresses \"{s}\": answered, want {s}\n", .{ text, expect.kind });
            wrong = error.TestExpectedError;
        } else |err| {
            const sent = harness.stub.callCount() - before;
            // The whole message is the API's, so none of the text is in it.
            if (!std.mem.eql(u8, expect.kind, vpndetection.kindName(err)) or
                vpndetection.isRetryable(err) != expect.retryable or diag.status != null or
                !std.mem.eql(u8, expect.message, diag.message()) or sent != expect.requests)
            {
                std.debug.print("notAddresses \"{s}\": {t}, \"{s}\", {d} requests\n", .{ text, err, diag.message(), sent });
                wrong = error.TestExpectedEqual;
            }
        }
    }
    if (wrong) |err| return err;
}

// A batch reads its entries from a request body, where no text is another call.
test "a batch still sends text that is no address, and hands back its error" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    var batch = try client.lookupBatch(&.{ "8.8.8", "AS15169" }, .{});
    defer batch.deinit();
    try std.testing.expectEqual(1, harness.stub.callCount());
    try std.testing.expectEqualStrings("{\"ips\":[\"8.8.8\",\"AS15169\"]}", harness.stub.seen()[0].body);
    for (batch.values()) |entry| {
        try std.testing.expectEqual(error.BadRequest, entry.failed.err);
        try std.testing.expectEqual(@as(?u16, 400), entry.failed.diagnostics.status);
    }
}

// Each value through a real 429, with one retry. None may hold the call for the
// time it names.
test "a 429 is retried or not by the Retry-After it carries" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const section = data.value.retryAfter;

    // Every value is measured before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    for (section.cases) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const arena = harness.stub.arena.allocator();
        try harness.stub.route("/8.8.8.8", .{
            .status = section.status,
            .body = try corpus.json(arena, section.body),
            .headers = try arena.dupe(Route.Header, &.{.{ .name = "Retry-After", .value = case.value }}),
        });
        var client = try harness.client(.{ .retries = 1 });
        defer client.deinit();
        var diag: vpndetection.Diagnostics = .{};
        defer diag.deinit();

        const started = std.Io.Clock.awake.now(harness.io());
        const got: ?vpndetection.CallError = if (client.lookupWith("8.8.8.8", .{ .diagnostics = &diag })) |answer| blk: {
            answer.deinit();
            break :blk null;
        } else |err| err;
        const elapsed_ms = started.untilNow(harness.io(), .awake).toMilliseconds();

        // What the header was read as: a wait of nothing, one too long to sleep,
        // or nothing readable. The last is a named exception to `quota`: this
        // library reads any Retry-After as a throttle, on purpose, since a value
        // it cannot read still says the server asked it to wait.
        const read = if (std.mem.eql(u8, case.expect, "wait"))
            diag.retry_after_s != null and diag.retry_after_s.? == 0
        else if (std.mem.eql(u8, case.expect, "backoff"))
            diag.retry_after_s != null and diag.retry_after_s.? > 2_147_483
        else
            std.mem.eql(u8, case.expect, "quota") and diag.retry_after_s == null;
        if (got == null or got.? != error.RateLimited or harness.stub.callCount() != 2 or !read or elapsed_ms > 5000) {
            std.debug.print("retryAfter/{s} ({s}): {?}, {d} requests, {?d} s, {d} ms\n", .{
                case.value,         case.expect, got, harness.stub.callCount(),
                diag.retry_after_s, elapsed_ms,
            });
            wrong = error.TestExpectedEqual;
        }
    }
    if (wrong) |err| return err;
}

test "a 200 that is no answer is a retried server error" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const section = data.value.unreadable;

    var wrong: ?anyerror = null;
    for ([_][]const corpus.Unreadable.Text{ section.controls, section.cases }, 0..) |group, index| {
        const refused = index == 1;
        for (group) |case| {
            const harness = try Harness.start(gpa);
            defer harness.deinit();
            try harness.stub.route("/8.8.8.8", .{ .status = section.status, .body = case.text });
            var client = try harness.client(.{ .retries = 1 });
            defer client.deinit();
            var diag: vpndetection.Diagnostics = .{};
            defer diag.deinit();

            if (client.lookupWith("8.8.8.8", .{ .diagnostics = &diag })) |answer| {
                answer.deinit();
                if (refused) {
                    std.debug.print("unreadable/{s}: answered, want {s}\n", .{ case.name, section.expect.kind });
                    wrong = error.TestExpectedError;
                }
            } else |err| {
                if (!refused or !std.mem.eql(u8, section.expect.kind, vpndetection.kindName(err)) or
                    vpndetection.isRetryable(err) != section.expect.retryable or
                    diag.status != section.status or harness.stub.callCount() != 2)
                {
                    std.debug.print("unreadable/{s}: {t}, {d} requests, status {?d}\n", .{
                        case.name, err, harness.stub.callCount(), diag.status,
                    });
                    wrong = error.TestExpectedEqual;
                }
            }
        }
    }
    if (wrong) |err| return err;
}

test "a bogon is answered locally in the widest shape" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    var client = try harness.client(.{});
    defer client.deinit();

    const result = try client.lookup("10.0.0.1");
    defer result.deinit();

    try std.testing.expect(result.is_bogon);
    try std.testing.expectEqualStrings("10.0.0.1", result.value.ip);
    for (data.value.bogonResponse.flagsFalse) |name| {
        try std.testing.expectEqual(corpus.Member{ .flag = false }, corpus.member(result.value, name));
    }
    for (data.value.bogonResponse.emptyObjects) |name| {
        try std.testing.expectEqual(corpus.Member.empty_object, corpus.member(result.value, name));
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    // Every member is checked before failing, so one run names each it got wrong.
    var wrong: ?anyerror = null;
    const expected = try corpus.members(arena.allocator(), .bogon);
    for (expected.keys(), expected.values()) |name, want| {
        corpus.expectMember(arena.allocator(), result.value, name, want) catch |err| {
            wrong = err;
        };
    }
    if (wrong) |err| return err;
    try std.testing.expectEqual(0, harness.stub.callCount());
}

test "a lookup preserves absent versus false across every plan shape" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    // Every case's members are checked before failing, so one run names each
    // member it got wrong.
    var wrong: ?anyerror = null;
    for (data.value.lookup, 0..) |case, index| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();

        const ip = case.body.object.get("ip").?.string;
        const body = try corpus.json(harness.stub.arena.allocator(), case.body);
        try harness.stub.route(try harness.stub.printed("/{s}", .{ip}), .{
            .status = case.status,
            .body = body,
        });

        var client = try harness.client(.{});
        defer client.deinit();
        var diag: vpndetection.Diagnostics = .{};
        defer diag.deinit();
        const served = client.lookupWith(ip, .{ .diagnostics = &diag });
        // An answer that raises hands back its result in the diagnostics.
        const result: vpndetection.Lookup = if (case.expect.raises) |raises| blk: {
            const err = raised(served, case.name) orelse return error.TestUnexpectedResult;
            std.testing.expectEqualStrings(raises.kind, vpndetection.kindName(err)) catch |e| {
                std.debug.print("{s}: raised {s}, want {s}\n", .{ case.name, vpndetection.kindName(err), raises.kind });
                return e;
            };
            try std.testing.expectEqual(raises.retryable, vpndetection.isRetryable(err));
            try std.testing.expectEqual(@as(?u16, raises.status), diag.status);
            try std.testing.expectEqualStrings(capped_message, diag.message());
            // Never retried: the client's two retries stay unspent.
            try std.testing.expectEqual(1, harness.stub.callCount());
            break :blk (diag.result orelse return error.TestUnexpectedResult).*;
        } else try served;
        defer if (case.expect.raises == null) result.deinit();

        try std.testing.expectEqualStrings(case.expect.ip, result.value.ip);
        try std.testing.expectEqual(case.expect.isBogon, result.is_bogon);
        for (case.expect.present.map.keys(), case.expect.present.map.values()) |name, want| {
            std.testing.expectEqual(
                corpus.Member{ .flag = want },
                corpus.member(result.value, name),
            ) catch |err| {
                std.debug.print("{s}: {s} must be present and {}\n", .{ case.name, name, want });
                return err;
            };
        }
        for (case.expect.absent) |name| {
            std.testing.expectEqual(corpus.Member.absent, corpus.member(result.value, name)) catch |err| {
                std.debug.print("{s}: {s} must be ABSENT\n", .{ case.name, name });
                return err;
            };
        }
        // The held members read as the language's absence, never `false` or an
        // empty string, and the wire left them out.
        for (case.expect.heldAbsent) |path| {
            std.testing.expectEqual(corpus.Member.absent, corpus.held(result.value, path)) catch |err| {
                std.debug.print("{s}: {s} must be ABSENT, never false or an empty string\n", .{ case.name, path });
                return err;
            };
            const carried = try corpus.carries(arena.allocator(), result.raw, path);
            std.testing.expect(!carried) catch |err| {
                std.debug.print("{s}: {s} must be left out of the answer\n", .{ case.name, path });
                return err;
            };
        }
        for (case.expect.emptyPresent) |name| {
            std.testing.expectEqual(
                corpus.Member.empty_object,
                corpus.member(result.value, name),
            ) catch |err| {
                std.debug.print("{s}: {s} must be present and EMPTY\n", .{ case.name, name });
                return err;
            };
        }
        const expected = try corpus.members(arena.allocator(), .{ .lookup = index });
        for (expected.keys(), expected.values()) |name, want| {
            corpus.expectMember(arena.allocator(), result.value, name, want) catch |err| {
                std.debug.print("{s}: {s}\n", .{ case.name, name });
                wrong = err;
            };
        }
    }
    if (wrong) |err| return err;
}

test "a 429 is classified by Retry-After, not by its status" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    for (data.value.errors) |case| {
        const harness = try Harness.start(gpa);
        defer harness.deinit();

        const arena = harness.stub.arena.allocator();
        var headers: std.ArrayList(Route.Header) = .empty;
        for (case.headers.map.keys(), case.headers.map.values()) |name, value| {
            try headers.append(arena, .{ .name = name, .value = value });
        }
        try harness.stub.route("/1.1.1.1", .{
            .status = case.status,
            .body = try corpus.json(arena, case.body),
            .headers = try headers.toOwnedSlice(arena),
        });

        // A case that must not be retried gets retries anyway, and the request
        // count is what shows none was spent; a retryable one gets none, so it
        // surfaces rather than looping.
        var client = try harness.client(.{ .retries = if (case.expect.retryable) 0 else 2 });
        defer client.deinit();

        var diagnostics: vpndetection.Diagnostics = .{};
        const err = errorOf(client.lookupWith("1.1.1.1", .{ .diagnostics = &diagnostics }), case.name);
        std.testing.expectEqual(1, harness.stub.callCount()) catch |e| {
            std.debug.print("{s}: retried\n", .{case.name});
            return e;
        };
        std.testing.expectEqualStrings(case.expect.kind, vpndetection.kindName(err)) catch |e| {
            std.debug.print("{s}: wrong kind\n", .{case.name});
            return e;
        };
        try std.testing.expectEqual(case.expect.retryable, vpndetection.isRetryable(err));
        try std.testing.expectEqual(case.status, diagnostics.status.?);
        if (case.expect.message) |message| {
            try std.testing.expectEqualStrings(message, diagnostics.message());
        }
        if (case.expect.retryAfterSeconds) |seconds| {
            try std.testing.expectEqual(seconds, diagnostics.retry_after_s.?);
        }
    }
}

test "a batch dedupes, short circuits bogons and keys by address" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("dedup-bogon-and-order-free-keying");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.routeLookup("8.8.8.8");

    var client = try harness.client(.{});
    defer client.deinit();
    var batch = try client.lookupBatch(case.input, .{});
    defer batch.deinit();

    // Keyed by address, not positional, and in the order each was first seen.
    try std.testing.expectEqual(case.expect.keys.len, batch.count());
    for (case.expect.keys, batch.keys()) |want, got| {
        try std.testing.expectEqualStrings(want, got);
    }
    try std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount());
    for (case.expect.bogonKeys) |ip| {
        try std.testing.expect(batch.get(ip).?.ok.is_bogon);
    }
}

test "one bad address does not lose the rest of the batch" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("partial-failure-does-not-fail-the-batch");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var client = try harness.client(.{ .retries = 0 });
    defer client.deinit();
    var batch = try client.lookupBatch(case.input, .{});
    defer batch.deinit();

    for (case.expect.keys, batch.keys()) |want, got| {
        try std.testing.expectEqualStrings(want, got);
    }
    for (case.expect.errorKeys) |ip| {
        const failure = batch.get(ip).?.failed;
        const want = case.expect.errorKinds.?.object.get(ip).?.string;
        try std.testing.expectEqualStrings(want, vpndetection.kindName(failure.err));
        try std.testing.expectEqualStrings("not a valid IP address", failure.diagnostics.message());
    }
    try std.testing.expectEqual(@as(?bool, false), batch.get("1.1.1.1").?.ok.value.is_vpn);
}

/// Serves each address of a batch case the body the case gives it.
fn routeServed(harness: *Harness, case: corpus.BatchCase) !void {
    const served = case.served.?.object;
    for (served.keys(), served.values()) |ip, body| {
        try harness.stub.route(try harness.stub.printed("/{s}", .{ip}), .{
            .body = try corpus.json(harness.stub.arena.allocator(), body),
        });
    }
}

/// An entry that failed, or a failed test.
fn failureOf(entry: vpndetection.Batch.Entry, name: []const u8, ip: []const u8) !vpndetection.Batch.Failure {
    return switch (entry) {
        .failed => |failure| failure,
        .ok => {
            std.debug.print("{s}: {s} was answered, want its error\n", .{ name, ip });
            return error.TestUnexpectedResult;
        },
    };
}

// The error is the entry's value as a failing address's is, carrying the
// entry's own answer, and the other entries are answered.
test "a capped batch entry is that entry's error and the batch returns" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("a-capped-entry-is-that-entrys-error");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try routeServed(harness, case);

    var client = try harness.client(.{ .retries = 2, .api_key = "key" });
    defer client.deinit();
    var batch = try client.lookupBatch(case.input, .{});
    defer batch.deinit();

    for (case.expect.keys, batch.keys()) |want, got| {
        try std.testing.expectEqualStrings(want, got);
    }
    for (case.expect.errorKeys) |ip| {
        const failure = try failureOf(batch.get(ip).?, case.name, ip);
        const want = case.expect.errorKinds.?.object.get(ip).?.string;
        try std.testing.expectEqualStrings(want, vpndetection.kindName(failure.err));
        try std.testing.expectEqual(case.expect.errorRetryable.?.object.get(ip).?.bool, vpndetection.isRetryable(failure.err));
        try std.testing.expectEqual(@as(?u16, @intCast(case.expect.errorStatus.?.object.get(ip).?.integer)), failure.diagnostics.status);
        try std.testing.expectEqualStrings(capped_message, failure.diagnostics.message());
        const result = failure.diagnostics.result orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(case.expect.errorResultIp.?.object.get(ip).?.string, result.value.ip);
        try std.testing.expectEqual(@as(?bool, true), result.value.cap_reached);
    }
    for (case.expect.keys) |ip| {
        const failed = for (case.expect.errorKeys) |key| {
            if (std.mem.eql(u8, key, ip)) break true;
        } else false;
        if (!failed) {
            try std.testing.expectEqual(@as(?bool, false), batch.get(ip).?.ok.value.cap_reached);
        }
    }
    // One request, and none per entry: nothing is retried.
    try std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount());
}

// The cache keeps a capped answer a minute at most (`cache.zig` pins the
// expiry), and every hit raises again, a batch entry's included.
test "a capped answer raises again from the cache" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("a-capped-answer-raises-again-from-cache");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try routeServed(harness, case);

    var client = try harness.client(.{ .retries = 2, .api_key = "key" });
    defer client.deinit();
    const ip = case.input[0];
    const kind = case.expect.errorKinds.?.object.get(ip).?.string;

    for (0..case.repeat.?) |call| {
        var diag: vpndetection.Diagnostics = .{};
        defer diag.deinit();
        const err = raised(client.lookupWith(ip, .{ .diagnostics = &diag }), case.name) orelse return error.TestUnexpectedResult;
        std.testing.expectEqualStrings(kind, vpndetection.kindName(err)) catch |e| {
            std.debug.print("{s}: lookup {d} raised {s}, want {s}\n", .{ case.name, call + 1, vpndetection.kindName(err), kind });
            return e;
        };
        try std.testing.expectEqualStrings(ip, (diag.result orelse return error.TestUnexpectedResult).value.ip);
    }
    var batch = try client.lookupBatch(case.input, .{});
    defer batch.deinit();
    const failure = try failureOf(batch.get(ip).?, case.name, ip);
    try std.testing.expectEqualStrings(kind, vpndetection.kindName(failure.err));
    try std.testing.expectEqualStrings(ip, (failure.diagnostics.result orelse return error.TestUnexpectedResult).value.ip);

    try std.testing.expect(case.expect.everyCallRaises.?);
    try std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount());
}

test "a cache hit issues no second request" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("cache-hit-issues-no-second-request");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var client = try harness.client(.{});
    defer client.deinit();
    for (0..case.repeat orelse 1) |_| {
        var batch = try client.lookupBatch(case.input, .{});
        batch.deinit();
    }
    try std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount());
}

// Both the boundary and the absence of any cap: a batch of any size is chunks of
// 1000, never a refusal.
test "a large batch is sent in chunks of a thousand" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    for ([_][]const u8{ "chunks-of-one-thousand", "uncapped-input-is-chunked" }) |name| {
        const case = data.value.batchCase(name);
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        for (case.input) |ip| {
            try harness.stub.routeLookup(ip);
        }

        var client = try harness.client(.{ .cache = null });
        defer client.deinit();
        var batch = try client.lookupBatch(case.input, .{});
        defer batch.deinit();

        try std.testing.expectEqual(case.expect.keyCount.?, batch.count());
        std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount()) catch |err| {
            std.debug.print("{s}: requests\n", .{name});
            return err;
        };
        for (case.input) |ip| {
            try std.testing.expectEqualStrings(ip, batch.get(ip).?.ok.value.ip);
        }
    }
}

// A per-entry failure carries no headers, so its 429 can only be a spent
// quota, and a 500 is the server's; neither is retried per entry, because
// retries belong to the call and the call succeeded.
test "an entry error is classified by its status" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();
    const case = data.value.batchCase("an-entry-error-is-classified-by-its-status");

    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");
    try harness.stub.route("/8.8.8.8", .{
        .status = 429,
        .body = "{\"error\":\"overage cap reached; raise or remove it in Billing\"}",
    });
    try harness.stub.route("/9.9.9.9", .{ .status = 500, .body = "{\"error\":\"lookup failed\"}" });

    var client = try harness.client(.{ .retries = 3 });
    defer client.deinit();
    var batch = try client.lookupBatch(case.input, .{});
    defer batch.deinit();

    for (case.expect.keys, batch.keys()) |want, got| {
        try std.testing.expectEqualStrings(want, got);
    }
    var kinds = case.expect.errorKinds.?.object.iterator();
    while (kinds.next()) |entry| {
        const failure = batch.get(entry.key_ptr.*).?.failed;
        try std.testing.expectEqualStrings(entry.value_ptr.string, vpndetection.kindName(failure.err));
    }
    try std.testing.expectEqual(case.expect.httpRequests.?, harness.stub.callCount());
}

test "two clients never share a cached answer" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var first = try harness.client(.{ .api_key = "key-a" });
    defer first.deinit();
    var second = try harness.client(.{ .api_key = "key-b" });
    defer second.deinit();

    (try first.lookup("1.1.1.1")).deinit();
    (try second.lookup("1.1.1.1")).deinit();

    // Two keys can be on different plans and so entitled to different fields; a
    // shared cache would serve one of them the other's shape.
    try std.testing.expectEqual(2, harness.stub.callCount());
}

test "caching can be turned off" {
    const gpa = std.testing.allocator;
    const harness = try Harness.start(gpa);
    defer harness.deinit();
    try harness.stub.routeLookup("1.1.1.1");

    var client = try harness.client(.{ .cache = null });
    defer client.deinit();
    (try client.lookup("1.1.1.1")).deinit();
    (try client.lookup("1.1.1.1")).deinit();

    try std.testing.expectEqual(2, harness.stub.callCount());
}

// A value the API adds to a closed vocabulary must not break a release already
// installed, so each case's answer reads, and the typed result, written back
// out, carries every expected member as served.
test "a vocabulary value no published list holds comes back as served" {
    const gpa = std.testing.allocator;
    const data = try corpus.load(gpa);
    defer data.deinit();

    try std.testing.expect(data.value.vocabulary.cases.len > 0);
    for (data.value.vocabulary.cases) |case| {
        errdefer std.debug.print("vocabulary case {s}\n", .{case.name});
        const harness = try Harness.start(gpa);
        defer harness.deinit();
        const arena = harness.stub.arena.allocator();

        const path = if (std.mem.eql(u8, case.call, "lookup"))
            try harness.stub.printed("/{s}", .{case.target.?})
        else if (std.mem.eql(u8, case.call, "myEntitlement"))
            "/api/v1/entitlement"
        else if (std.mem.eql(u8, case.call, "listDatabases"))
            "/api/v1/database/list"
        else if (std.mem.eql(u8, case.call, "listDownloads"))
            "/api/v1/database/downloads"
        else
            std.debug.panic("vocabulary case {s} calls {s}, which this suite does not know", .{ case.name, case.call });
        try harness.stub.route(path, .ok(try corpus.json(arena, case.answer)));

        var client = try harness.client(.{});
        defer client.deinit();
        const database = client.database();

        const written = if (std.mem.eql(u8, case.call, "lookup")) blk: {
            const answer = try client.lookup(case.target.?);
            defer answer.deinit();
            break :blk try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(answer.value, .{})});
        } else if (std.mem.eql(u8, case.call, "myEntitlement")) blk: {
            const answer = try client.myEntitlement();
            defer answer.deinit();
            break :blk try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(answer.value, .{})});
        } else if (std.mem.eql(u8, case.call, "listDatabases")) blk: {
            const answer = try database.list(.{});
            defer answer.deinit();
            break :blk try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(.{ .databases = answer.value }, .{})});
        } else blk: {
            const answer = try database.downloads(null, .{});
            defer answer.deinit();
            break :blk try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(.{ .downloads = answer.value }, .{})});
        };
        const result = try std.json.parseFromSliceLeaky(std.json.Value, arena, written, .{});

        for (case.expect.map.keys(), case.expect.map.values()) |key, want| {
            const expected = try corpus.json(arena, want);
            errdefer std.debug.print("  {s} should be {s}\n", .{ key, expected });
            const got = corpus.at(result, key) orelse return error.TestExpectedEqual;
            try std.testing.expectEqualStrings(expected, try corpus.json(arena, got));
        }
    }
}

test "every generated range is reachable through the predicate" {
    const data = try corpus.load(std.testing.allocator);
    defer data.deinit();

    for (data.value.bogons.v4) |cidr| {
        try std.testing.expect(vpndetection.isBogon(cidr[0..std.mem.indexOfScalar(u8, cidr, '/').?]));
    }
    for (data.value.bogons.v6) |cidr| {
        try std.testing.expect(vpndetection.isBogon(cidr[0..std.mem.indexOfScalar(u8, cidr, '/').?]));
    }
}

/// What a call that should have raised raised, or null after saying it did not.
fn raised(result: vpndetection.CallError!vpndetection.Lookup, name: []const u8) ?vpndetection.CallError {
    if (result) |answer| {
        answer.deinit();
        std.debug.print("{s}: the call should have raised\n", .{name});
        return null;
    } else |err| {
        return err;
    }
}

/// The message every SDK raises a capped answer with, pinned here word for word.
const capped_message = "the organization's quota is used up; this answer has the basics";

fn errorOf(result: vpndetection.CallError!vpndetection.Lookup, name: []const u8) vpndetection.CallError {
    if (result) |answer| {
        answer.deinit();
        std.debug.panic("{s}: the lookup should have failed", .{name});
    } else |err| {
        return err;
    }
}
