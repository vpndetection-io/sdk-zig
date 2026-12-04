//! The library's smallest useful program, and the one the README opens with.
//!
//!     zig build example
//!     VPNDETECTION_API_KEY=... ./zig-out/bin/lookup 45.83.91.1

const std = @import("std");
const vpndetection = @import("vpndetection");

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const ip = if (args.len > 1) args[1] else "45.83.91.1";

    const key = init.environ_map.get("VPNDETECTION_API_KEY");
    var client = try vpndetection.Client.init(init.gpa, init.io, .{ .api_key = key });
    defer client.deinit();

    var diag: vpndetection.Diagnostics = .{};
    defer diag.deinit();
    const result = client.lookupWith(ip, .{ .diagnostics = &diag }) catch |err| switch (err) {
        error.QuotaExceeded => {
            // Your organization's quota is spent, and stays so until the quota
            // resets: the API answers 429 and the call is never retried.
            std.debug.print("{s}: {s}\n", .{ ip, diag.message() });
            return;
        },
        else => return err,
    };
    defer result.deinit();

    std.debug.print("{s}: is_vpn={?} is_hosting={}\n", .{
        result.value.ip,
        result.value.is_vpn,
        result.value.is_hosting orelse false,
    });
}
