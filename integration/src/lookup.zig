//! The published library looking addresses up against the staging API.
//!
//! Nothing here pins a field COUNT. The tiers are asserted as a RELATION, each
//! one serving a superset of the tier below it, so a pricing change stays a
//! pricing change instead of arriving as a red SDK build. What a served answer
//! must satisfy on every tier: `ip` always, and `is_vpn` unless the answer
//! says it is a reduced one with `cap_reached`, which the library raises as
//! `quota_exceeded`, its answer the error's `result`; a present flag is a real
//! boolean; a field a higher tier serves is ABSENT on a
//! lower one rather than false; a populated detail object carries its documented keys; an empty
//! one means its flag is false.

const std = @import("std");
const vpndetection = @import("vpndetection");

const staging = @import("staging.zig");

const Tier = staging.tiers.Tier;

test "a lookup without a key answers ip and is_vpn at the least" {
    const gpa = std.testing.allocator;
    var fixture = try staging.answerFor(gpa, .unauth);
    defer fixture.deinit();

    try std.testing.expect(fixture.has("ip"));
    try std.testing.expect(fixture.has("is_vpn"));
    try staging.assertShape(fixture);
    std.debug.print("testing against {s}\n", .{staging.upstream});
}

test "a key reaches the wire and its answer keeps its shape" {
    const gpa = std.testing.allocator;
    for (Tier.ladder) |tier| {
        if (tier.secret() == null) {
            continue;
        }
        tier.require() catch continue;
        var fixture = try staging.answerFor(gpa, tier);
        defer fixture.deinit();
        try staging.assertShape(fixture);
    }
}

test "each tier serves a superset of the tier below" {
    const gpa = std.testing.allocator;
    var buffer: [Tier.ladder.len]Tier = undefined;
    const open = try staging.tiers.requireLadder(&buffer);

    var below: ?staging.Fixture = null;
    defer if (below) |*fixture| fixture.deinit();

    for (open) |tier| {
        var fixture = try staging.answerFor(gpa, tier);
        errdefer fixture.deinit();
        std.debug.print("{t}: {d} fields\n", .{ tier, tierFields(fixture) });
        // A reduced answer is no rung of the ladder: it leaves out what the
        // plan serves, so it compares with nothing.
        if (fixture.basics()) {
            std.debug.print("{t} answered a reduced answer, so it is left out of the comparison\n", .{tier});
            fixture.deinit();
            continue;
        }

        if (below) |lower| {
            for (lower.served.value.object.keys()) |field| {
                if (!fixture.has(field)) {
                    std.debug.print("{t} drops {s}, which {t} serves\n", .{ tier, field, lower.rung.tier });
                    return error.TestExpectedEqual;
                }
            }
            // Without this, a run in which every key resolved to the same plan
            // would pass: identical sets satisfy containment in both directions.
            if (tier.widens() and tierFields(fixture) <= tierFields(lower)) {
                std.debug.print("{t} answers {d} field(s) and {t} answers {d}, so it is no wider\n", .{
                    tier,            tierFields(fixture),
                    lower.rung.tier, tierFields(lower),
                });
                return error.TestExpectedEqual;
            }
        }
        if (tier == .free) {
            fixture.deinit();
            continue;
        }
        if (below) |*previous| {
            previous.deinit();
        }
        below = fixture;
    }
}

/// cap_reached is on every answer to a key: it is not a field a tier serves.
fn tierFields(fixture: staging.Fixture) usize {
    return fixture.fields() - @intFromBool(fixture.has("cap_reached"));
}

test "a free-plan key answers the core answer, and a spent quota raises quota_exceeded" {
    try Tier.free.require();
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .free, .{ .cache = null });
    defer rung.deinit();

    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();
    const answer = rung.client.lookupWith(staging.probe, .{ .diagnostics = &diag }) catch |err| {
        // Past its organization's quota a lookup is a 429 without
        // `Retry-After`: never an answer, never retried, until the quota resets.
        try std.testing.expectEqual(error.QuotaExceeded, err);
        try std.testing.expectEqual(@as(?u16, 429), diag.status);
        try std.testing.expectEqual(@as(?u64, null), diag.retry_after_s);
        try std.testing.expect(diag.result == null);
        try std.testing.expectEqual(1, rung.proxy.seen().len);
        return;
    };
    defer answer.deinit();
    try std.testing.expect(rung.proxy.carriedKey());

    const served = try std.json.parseFromSlice(std.json.Value, gpa, answer.raw, .{});
    defer served.deinit();
    const wire = served.value.object;
    // The core answer is whole, and no paid member is ever in it.
    inline for (.{ "ip", "is_bogon", "is_vpn", "is_relay", "is_tor", "is_anycast", "relay", "tor", "location", "asn", "hostname" }) |member| {
        try std.testing.expect(wire.contains(member));
    }
    inline for (.{ "is_hosting", "is_cdn", "is_bot", "is_resproxy", "company", "abuse" }) |member| {
        try std.testing.expect(!wire.contains(member));
    }
    try std.testing.expectEqual(@as(?bool, null), answer.value.is_hosting);
    try std.testing.expectEqual(@as(?bool, null), answer.value.is_bot);
    try std.testing.expectEqual(@as(?bool, false), answer.value.cap_reached);
    if (answer.value.asn) |asn| {
        try std.testing.expectEqual(@as(?[]const u8, null), asn.type);
    }
}

test "a free-plan key's batch of two is refused as a bad request, once" {
    try Tier.free.require();
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .free, .{ .cache = null });
    defer rung.deinit();

    var batch = try rung.client.lookupBatch(&.{ staging.probe, "8.8.8.8" }, .{});
    defer batch.deinit();

    for ([_][]const u8{ staging.probe, "8.8.8.8" }) |ip| {
        switch (batch.get(ip).?) {
            .ok => return error.TestExpectedError,
            .failed => |failure| {
                try std.testing.expectEqual(error.BadRequest, failure.err);
                try std.testing.expectEqual(@as(?u16, 402), failure.diagnostics.status);
            },
        }
    }
    // One request, never retried.
    try std.testing.expectEqual(1, rung.proxy.seen().len);
    try std.testing.expectEqualStrings("/batch", rung.proxy.seen()[0].path);
}

test "a free-plan key's batch of one is answered" {
    try Tier.free.require();
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .free, .{ .cache = null });
    defer rung.deinit();

    var batch = try rung.client.lookupBatch(&.{staging.probe}, .{});
    defer batch.deinit();

    // Past its organization's quota the entry is that address's
    // `quota_exceeded`: a 429 in `errors`, as the single lookup would answer.
    const answered = switch (batch.get(staging.probe).?) {
        .ok => true,
        .failed => |failure| blk: {
            try std.testing.expectEqual(error.QuotaExceeded, failure.err);
            try std.testing.expectEqual(@as(?u16, 429), failure.diagnostics.status);
            try std.testing.expect(failure.diagnostics.result == null);
            break :blk false;
        },
    };
    // Read off the wire, which says the same: an answered address is in
    // `results` with `cap_reached` false, and a refused one is in `errors`.
    const body = rung.proxy.body("/batch") orelse return error.TestExpectedEqual;
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, body, .{});
    defer parsed.deinit();
    const results = parsed.value.object.get("results") orelse return error.TestExpectedEqual;
    const errors = parsed.value.object.get("errors") orelse return error.TestExpectedEqual;
    try std.testing.expectEqual(answered, results.object.contains(staging.probe));
    try std.testing.expectEqual(!answered, errors.object.contains(staging.probe));
    if (results.object.get(staging.probe)) |entry| {
        const flag = entry.object.get("cap_reached") orelse return error.TestExpectedEqual;
        try std.testing.expect(flag == .bool);
        try std.testing.expect(!flag.bool);
    }
}

test "a field a higher tier serves is absent on a lower one, never false" {
    const gpa = std.testing.allocator;
    var buffer: [Tier.ladder.len]Tier = undefined;
    const open = try staging.tiers.requireLadder(&buffer);

    var fixtures: [Tier.ladder.len]staging.Fixture = undefined;
    var loaded: usize = 0;
    defer for (fixtures[0..loaded]) |*fixture| fixture.deinit();
    for (open) |tier| {
        fixtures[loaded] = try staging.answerFor(gpa, tier);
        loaded += 1;
    }

    // The positive half: a field the wire carried must have reached the result,
    // which is what makes a served `false` survive a mapper that copies on
    // truthiness. A field the client does not model at all is the API moving
    // ahead of the pinned spec, not a drop.
    for (fixtures[0..loaded]) |fixture| {
        for (fixture.served.value.object.keys()) |field| {
            const held = staging.modelled(fixture.lookup.value, field);
            if (held.known and !held.present) {
                std.debug.print("{t} serves {s} and the client dropped it\n", .{ fixture.rung.tier, field });
                return error.TestExpectedEqual;
            }
        }
    }

    for (fixtures[0..loaded], 0..) |lower, i| {
        for (fixtures[i + 1 .. loaded]) |higher| {
            for (higher.served.value.object.keys()) |field| {
                if (lower.has(field)) {
                    continue;
                }
                const held = staging.modelled(lower.lookup.value, field);
                if (held.known and held.present) {
                    std.debug.print("{s} is not in the {t} plan, so the result must not read as a value\n", .{
                        field,
                        lower.rung.tier,
                    });
                    return error.TestExpectedEqual;
                }
            }
        }
    }
}

test "a bogon is answered without touching the network" {
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .unauth, .{});
    defer rung.deinit();

    const result = try rung.client.lookup("10.0.0.1");
    defer result.deinit();

    try std.testing.expect(result.is_bogon);
    try std.testing.expectEqual(@as(?bool, false), result.value.is_vpn);
    try std.testing.expect(vpndetection.isBogon("10.0.0.1"));
    try std.testing.expect(rung.client.isBogon("10.0.0.1"));
    try std.testing.expectEqual(0, rung.proxy.seen().len);

    // Computed rather than served, so it carries every field whatever the plan.
    // `ip` is a plain value rather than an optional, which is why the loop has
    // nothing to say about it.
    // `cap_reached` and `user_agent` are the exceptions the other way: the first
    // marks a served answer to a key, the second answers a user agent sent with
    // a served lookup, and a bogon is never served, so both are always null
    // here.
    inline for (std.meta.fields(vpndetection.Answer)) |field| {
        const marker = comptime std.mem.eql(u8, field.name, "cap_reached") or
            std.mem.eql(u8, field.name, "user_agent");
        if (@typeInfo(field.type) == .optional and !marker and @field(result.value, field.name) == null) {
            std.debug.print("{s} must be present on a bogon\n", .{field.name});
            return error.TestExpectedEqual;
        }
        if (marker and @field(result.value, field.name) != null) {
            std.debug.print("{s} must be null on a bogon\n", .{field.name});
            return error.TestExpectedEqual;
        }
    }
}

test "a batch without a key is refused once, and its bogon still answered" {
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .unauth, .{ .cache = null });
    defer rung.deinit();

    // Two addresses on the wire: a batch of one is answered as its lookup.
    var batch = try rung.client.lookupBatch(&.{ staging.probe, "8.8.8.8", "10.0.0.1" }, .{});
    defer batch.deinit();

    switch (batch.get("10.0.0.1").?) {
        .ok => |answer| try std.testing.expect(answer.is_bogon),
        .failed => return error.TestExpectedEqual,
    }
    switch (batch.get(staging.probe).?) {
        .ok => return error.TestExpectedError,
        .failed => |failure| {
            try std.testing.expectEqual(error.Unauthorized, failure.err);
            try std.testing.expectEqual(@as(?u16, 401), failure.diagnostics.status);
        },
    }
    // One request, never retried.
    try std.testing.expectEqual(1, rung.proxy.seen().len);
    try std.testing.expectEqualStrings("/batch", rung.proxy.seen()[0].path);
}

test "a batch collapses duplicates and keeps bogons off the wire" {
    // A batch needs a paid plan, and starter is the cheapest.
    try Tier.starter.require();
    const gpa = std.testing.allocator;
    const rung = try staging.Rung.start(gpa, .starter, .{ .cache = null });
    defer rung.deinit();

    const input = [_][]const u8{ staging.probe, "8.8.8.8", staging.probe, "10.0.0.1", "8.8.8.8" };
    var batch = try rung.client.lookupBatch(&input, .{});
    defer batch.deinit();

    try std.testing.expectEqual(3, batch.count());
    // One route, POST /batch, and the addresses read off the bodies it carried
    // rather than a call count, so a retry against a wobbling staging cannot
    // read as a failure to deduplicate.
    var sent: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer sent.deinit(gpa);
    for (rung.proxy.seen()) |fact| {
        try std.testing.expect(fact.carried_key);
        try std.testing.expectEqual(std.http.Method.POST, fact.method);
        try std.testing.expectEqualStrings("/batch", fact.path);
        var chunk: std.StringArrayHashMapUnmanaged(void) = .empty;
        defer chunk.deinit(gpa);
        for (fact.ips) |ip| {
            try chunk.put(gpa, ip, {});
            try sent.put(gpa, ip, {});
        }
        try std.testing.expectEqual(fact.ips.len, chunk.count());
    }
    try std.testing.expectEqual(2, sent.count());
    try std.testing.expect(sent.contains(staging.probe));
    try std.testing.expect(sent.contains("8.8.8.8"));

    switch (batch.get("10.0.0.1").?) {
        .ok => |answer| try std.testing.expect(answer.is_bogon),
        .failed => return error.TestExpectedEqual,
    }
    for ([_][]const u8{ staging.probe, "8.8.8.8" }) |ip| {
        try std.testing.expect(batch.get(ip).? == .ok);
    }
}
