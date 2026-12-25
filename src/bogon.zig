const std = @import("std");

const bogons = @import("bogons.zig");

/// Whether an address is a bogon: private, loopback, link-local, documentation,
/// multicast or otherwise not routable on the public internet, including the
/// IPv6 equivalents and the 6to4 and Teredo ranges that wrap them.
///
/// These can never be VPN or proxy infrastructure, so the client answers them
/// itself and they never cost a request. A zone on an IPv6 address
/// (`fe80::1%eth0`) is left out of the judgment. An address that will not parse
/// is not a bogon: a lookup refuses it, and a batch sends it for the API to
/// answer.
pub fn isBogon(ip: []const u8) bool {
    if (std.mem.indexOfScalar(u8, ip, ':') != null) {
        const addr = parseV6(unzoned(ip)) orelse return false;
        // An IPv4-mapped address is judged as the IPv4 address it carries. What
        // is left is IPv6, the IPv4-compatible ::a.b.c.d included, which stays
        // inside ::/96.
        if (mappedV4(addr)) |v4| {
            return isV4Bogon(v4);
        }
        return isV6Bogon(addr);
    }
    return isV4Bogon(parseV4(ip) orelse return false);
}

/// Whether `ip` is an IPv4 or an IPv6 address, an IPv6 one with or without a
/// zone: what `isBogon` judges.
pub fn isAddress(ip: []const u8) bool {
    if (std.mem.indexOfScalar(u8, ip, ':') != null) {
        return parseV6(unzoned(ip)) != null;
    }
    return parseV4(ip) != null;
}

/// The address without the zone an IPv6 one can carry, which names an interface
/// and is no part of the address. Any other string is returned as given, an IPv4
/// address with a `%` included, which is no address.
fn unzoned(ip: []const u8) []const u8 {
    const at = std.mem.indexOfScalar(u8, ip, '%') orelse return ip;
    if (at + 1 == ip.len or std.mem.indexOfScalar(u8, ip[0..at], ':') == null) {
        return ip;
    }
    return ip[0..at];
}

/// The longest address `carried` writes: eight groups of four digits and the
/// seven colons between them.
pub const max_carried_len = 39;

/// The address a call judges, caches and sends for the one it was handed,
/// written into `buffer` when it differs: the IPv4 address an IPv4-mapped IPv6
/// address (`::ffff:a.b.c.d`, in any spelling) carries, and any other IPv6
/// address in its canonical text (RFC 5952: lowercase hex, no leading zeros, the
/// first longest run of two or more zero groups as `::`), which is how the API
/// answers it whatever the spelling. An IPv4 address, a bogon (answered locally,
/// so its answer's `ip` stays as it was passed) and text that is no address are
/// returned as given.
///
/// A server listening on `::` sees every IPv4 visitor in that form, which read
/// whole is inside `::ffff:0:0/96`, so judging it whole would answer every such
/// visitor locally as a bogon. `::a.b.c.d` is IPv4-compatible rather than
/// mapped, and stays IPv6.
pub fn carried(ip: []const u8, buffer: *[max_carried_len]u8) []const u8 {
    if (std.mem.indexOfScalar(u8, ip, ':') == null) {
        return ip;
    }
    const addr = parseV6(ip) orelse return ip;
    if (mappedV4(addr)) |v4| {
        return writeV4(v4, buffer);
    }
    if (isV6Bogon(addr)) {
        return ip;
    }
    return writeV6(addr, buffer);
}

fn writeV4(v4: u32, buffer: *[max_carried_len]u8) []const u8 {
    return std.fmt.bufPrint(buffer, "{d}.{d}.{d}.{d}", .{
        v4 >> 24,
        (v4 >> 16) & 0xff,
        (v4 >> 8) & 0xff,
        v4 & 0xff,
    }) catch unreachable;
}

fn writeV6(addr: u128, buffer: *[max_carried_len]u8) []const u8 {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*group, index| {
        group.* = @truncate(addr >> @intCast(16 * (7 - index)));
    }
    // The first longest run of zero groups, a later one only replacing it by
    // being longer; one group is never written as `::`.
    var run_start: usize = 0;
    var run_len: usize = 0;
    var start: usize = 0;
    var len: usize = 0;
    for (groups, 0..) |group, index| {
        if (group != 0) {
            len = 0;
            continue;
        }
        if (len == 0) {
            start = index;
        }
        len += 1;
        if (len > run_len) {
            run_start = start;
            run_len = len;
        }
    }
    var written: usize = 0;
    var index: usize = 0;
    while (index < 8) {
        if (run_len >= 2 and index == run_start) {
            buffer[written] = ':';
            buffer[written + 1] = ':';
            written += 2;
            index += run_len;
            continue;
        }
        if (written > 0 and buffer[written - 1] != ':') {
            buffer[written] = ':';
            written += 1;
        }
        written += (std.fmt.bufPrint(buffer[written..], "{x}", .{groups[index]}) catch unreachable).len;
        index += 1;
    }
    return buffer[0..written];
}

/// The IPv4 half of an address in `::ffff:0:0/96`.
fn mappedV4(addr: u128) ?u32 {
    return if (addr >> 32 == 0xffff) @truncate(addr) else null;
}

fn isV6Bogon(addr: u128) bool {
    for (v6_ranges) |range| {
        if (addr & range.mask == range.net) {
            return true;
        }
    }
    return false;
}

fn isV4Bogon(addr: u32) bool {
    for (v4_ranges) |range| {
        if (addr & range.mask == range.net) {
            return true;
        }
    }
    return false;
}

/// The canonical ranges, masked at COMPILE time. The table costs nothing at run
/// time and a malformed entry is a compile error rather than a silent miss.
const v4_ranges: [bogons.bogon_v4.len]Range(u32) = blk: {
    @setEvalBranchQuota(100_000);
    var out: [bogons.bogon_v4.len]Range(u32) = undefined;
    for (bogons.bogon_v4, 0..) |cidr, i| {
        out[i] = parseCidr(u32, cidr, parseV4);
    }
    break :blk out;
};

const v6_ranges: [bogons.bogon_v6.len]Range(u128) = blk: {
    @setEvalBranchQuota(100_000);
    var out: [bogons.bogon_v6.len]Range(u128) = undefined;
    for (bogons.bogon_v6, 0..) |cidr, i| {
        out[i] = parseCidr(u128, cidr, parseV6);
    }
    break :blk out;
};

fn Range(comptime T: type) type {
    return struct { net: T, mask: T };
}

fn parseCidr(comptime T: type, comptime cidr: []const u8, comptime parse: anytype) Range(T) {
    const width = @bitSizeOf(T);
    const slash = std.mem.indexOfScalar(u8, cidr, '/') orelse
        @compileError("bogon range without a prefix length: " ++ cidr);
    const bits = std.fmt.parseInt(u8, cidr[slash + 1 ..], 10) catch
        @compileError("bogon range with an unreadable prefix length: " ++ cidr);
    if (bits > width) {
        @compileError("bogon range wider than its family: " ++ cidr);
    }
    const net = parse(cidr[0..slash]) orelse @compileError("unparseable bogon range: " ++ cidr);
    const shift: std.math.Log2Int(T) = @intCast(width - bits);
    const mask: T = if (bits == 0) 0 else ~@as(T, 0) << shift;
    return .{ .net = net & mask, .mask = mask };
}

/// Four decimal parts, none with a leading zero: the API refuses one, and read
/// as decimal here it made `010.8.8.8` a private address.
fn parseV4(text: []const u8) ?u32 {
    var out: u32 = 0;
    var seen: usize = 0;
    var it = std.mem.splitScalar(u8, text, '.');
    while (it.next()) |part| {
        if (seen == 4 or part.len == 0 or part.len > 3 or (part.len > 1 and part[0] == '0')) {
            return null;
        }
        var octet: u32 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') {
                return null;
            }
            octet = octet * 10 + (c - '0');
        }
        if (octet > 255) {
            return null;
        }
        out = (out << 8) | octet;
        seen += 1;
    }
    return if (seen == 4) out else null;
}

/// Handles the `::` run and a trailing IPv4 literal (::ffff:1.2.3.4), which
/// several of the canonical ranges use.
fn parseV6(text: []const u8) ?u128 {
    var head: [8]u16 = undefined;
    var tail: [8]u16 = undefined;

    const run = std.mem.indexOf(u8, text, "::") orelse {
        const groups = parseGroups(text, &head) orelse return null;
        return if (groups == 8) assemble(head[0..8], &.{}) else null;
    };
    // An IPv4 literal ends an address, so none comes before the `::`.
    if (std.mem.indexOfScalar(u8, text[0..run], '.') != null) {
        return null;
    }
    const head_len = parseGroups(text[0..run], &head) orelse return null;
    const tail_len = parseGroups(text[run + 2 ..], &tail) orelse return null;
    // `::` stands for at least one group.
    if (head_len + tail_len > 7) {
        return null;
    }
    return assemble(head[0..head_len], tail[0..tail_len]);
}

fn assemble(head: []const u16, tail: []const u16) u128 {
    var out: u128 = 0;
    for (head) |group| {
        out = (out << 16) | group;
    }
    for (0..8 - head.len - tail.len) |_| {
        out <<= 16;
    }
    for (tail) |group| {
        out = (out << 16) | group;
    }
    return out;
}

fn parseGroups(text: []const u8, out: *[8]u16) ?usize {
    if (text.len == 0) {
        return 0;
    }
    var seen: usize = 0;
    var it = std.mem.splitScalar(u8, text, ':');
    while (it.next()) |part| {
        if (seen == 8) {
            return null;
        }
        // A v4 literal only ever occupies the last two groups.
        if (std.mem.indexOfScalar(u8, part, '.') != null) {
            const v4 = parseV4(part) orelse return null;
            if (seen + 2 > 8 or it.next() != null) {
                return null;
            }
            out[seen] = @truncate(v4 >> 16);
            out[seen + 1] = @truncate(v4);
            return seen + 2;
        }
        if (part.len == 0 or part.len > 4) {
            return null;
        }
        var group: u16 = 0;
        for (part) |c| {
            const digit: u16 = switch (c) {
                '0'...'9' => c - '0',
                'a'...'f' => c - 'a' + 10,
                'A'...'F' => c - 'A' + 10,
                else => return null,
            };
            group = (group << 4) | digit;
        }
        out[seen] = group;
        seen += 1;
    }
    return seen;
}

test "every generated range is reachable through the predicate" {
    for (bogons.bogon_v4) |cidr| {
        const slash = std.mem.indexOfScalar(u8, cidr, '/').?;
        try std.testing.expect(isBogon(cidr[0..slash]));
    }
    for (bogons.bogon_v6) |cidr| {
        const slash = std.mem.indexOfScalar(u8, cidr, '/').?;
        try std.testing.expect(isBogon(cidr[0..slash]));
    }
}

test "an IPv4-mapped address is judged as the IPv4 address it carries" {
    try std.testing.expect(isBogon("::ffff:10.0.0.1"));
    try std.testing.expect(!isBogon("::ffff:8.8.8.8"));
    try std.testing.expect(!isBogon("8.8.8.8"));
    // IPv4-compatible, not mapped: stays IPv6, inside ::/96.
    try std.testing.expect(isBogon("::8.8.8.8"));
}

test "carried writes the address a call sends, and passes anything else through" {
    var buffer: [max_carried_len]u8 = undefined;
    const cases = [_][2][]const u8{
        .{ "::ffff:8.8.8.8", "8.8.8.8" },
        .{ "0:0:0:0:0:FFFF:808:808", "8.8.8.8" },
        .{ "::ffff:ffff:ffff", "255.255.255.255" },
        .{ "::ffff:10.0.0.1", "10.0.0.1" },
        // RFC 5952: the first longest run of two or more zero groups.
        .{ "2606:4700:0:0:1:0:0:1", "2606:4700::1:0:0:1" },
        .{ "2606:4700:0:1:0:0:0:1", "2606:4700:0:1::1" },
        .{ "2606:4700:0:0:1:0:0:0", "2606:4700:0:0:1::" },
        .{ "2606:4700:0:0:0:0:0:0", "2606:4700::" },
        .{ "2606:0:0:0:0:0:0:1", "2606::1" },
        .{ "2606:4700:4700:0000:0000:0000:0000:1111", "2606:4700:4700::1111" },
        .{ "2A00:1450:0:0:0:0:0:1", "2a00:1450::1" },
        // One zero group stays written out.
        .{ "2606:4700:0:4700:1:2:3:4", "2606:4700:0:4700:1:2:3:4" },
        .{ "2606:4700:4700:1:2:3:4:0", "2606:4700:4700:1:2:3:4:0" },
        .{ "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" },
        .{ "2606:4700:4700::", "2606:4700:4700::" },
        // Not mapped: IPv6 either way, and written as RFC 5952 does.
        .{ "2606:4700::8.8.8.8", "2606:4700::808:808" },
        // A `::` standing for one group is read; one standing for none, or an
        // IPv4 literal before it, makes no address and is not rewritten.
        .{ "2606:2:3:4:5:6:7::", "2606:2:3:4:5:6:7:0" },
        .{ "2606:4700:1:2::3:4:5:6", "2606:4700:1:2::3:4:5:6" },
        .{ "2606:1.2.3.4::1", "2606:1.2.3.4::1" },
        .{ "::ffff:08.8.8.8", "::ffff:08.8.8.8" },
        .{ "2606:4700::08.8.8.8", "2606:4700::08.8.8.8" },
        // A bogon is answered locally, as passed.
        .{ "FE80:0:0:0:0:0:0:1", "FE80:0:0:0:0:0:0:1" },
        .{ "2001:DB8:0:0:1:0:0:1", "2001:DB8:0:0:1:0:0:1" },
        .{ "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:0" },
        .{ "::2606:4700", "::2606:4700" },
        .{ "::8.8.8.8", "::8.8.8.8" },
        .{ "::1", "::1" },
        // What is no IPv6 address, and IPv4, is the API's to judge.
        .{ "8.8.8.8", "8.8.8.8" },
        .{ "2606:4700:4700::1111%eth0", "2606:4700:4700::1111%eth0" },
        .{ "2606:4700:4700::1111/64", "2606:4700:4700::1111/64" },
        .{ "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8:9" },
        .{ "notanip", "notanip" },
        .{ "", "" },
    };
    for (cases) |case| {
        try std.testing.expectEqualStrings(case[1], carried(case[0], &buffer));
    }
}

test "an address that will not parse is not a bogon" {
    try std.testing.expect(!isBogon("notanip"));
    try std.testing.expect(!isBogon(""));
    try std.testing.expect(!isBogon("10.0.0"));
    try std.testing.expect(!isBogon("10.0.0.256"));
    try std.testing.expect(!isBogon("010.8.8.8"));
    try std.testing.expect(!isBogon("127.0.0.01"));
    try std.testing.expect(!isBogon("::ffff:010.0.0.1"));
    try std.testing.expect(!isBogon("fe80:::1"));
    try std.testing.expect(!isBogon("fe80::1:2:3:4:5:6:7"));
    try std.testing.expect(!isBogon("::1.2.3.4::"));
}
