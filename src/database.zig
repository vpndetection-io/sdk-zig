const std = @import("std");

const client_mod = @import("client.zig");
const errors = @import("errors.zig");
const http = @import("http.zig");

const CallError = errors.CallError;
const Diagnostics = errors.Diagnostics;
const Param = http.Transport.Param;
const Parsed = std.json.Parsed;

/// Not every dataset is built in every format: the `_provider` catalogs are
/// keyed by provider ID rather than by IP range, so no MMDB exists for them.
pub const Format = enum {
    csvgz,
    mmdb,

    pub fn toString(self: Format) []const u8 {
        return @tagName(self);
    }
};

/// Everything `download` can fail with.
///
/// The filesystem's errors are kept distinct from the API's rather than folded
/// into `error.Network`: a reset socket and a full disk are different problems,
/// and only one of them is ours to retry.
pub const DownloadError = CallError ||
    std.Io.File.OpenError ||
    std.Io.File.Writer.Error ||
    std.Io.Writer.Error ||
    std.Io.Dir.RenameError ||
    std.Io.Dir.DeleteFileError;

/// The database downloads. Every organization can download Tor IP, Relay IP and
/// Relay Provider from the start, and the others need a license. They need a key
/// carrying the `db.download` scope.
///
/// Reached through `Client.database`. The catalog calls return a
/// `std.json.Parsed` whose arena owns the whole answer, so `deinit` is the
/// entire cleanup; `downloadUrl` and `downloadBytes` return slices allocated
/// with the allocator you gave `Client.init` and owned by you.
pub const DatabaseApi = struct {
    client: *client_mod.Client,

    /// Every database family, whether your organization holds a license to it or
    /// not: `standing` says which.
    ///
    /// A license covers a family, so the ID you pass to a download is one of
    /// `Database.versions`, not `Database.base`.
    pub fn list(
        self: DatabaseApi,
        options: client_mod.CallOptions,
    ) CallError!Parsed([]const Database) {
        const answer = try self.fetch(DatabaseList, "/api/v1/database/list", &.{}, options);
        return .{ .arena = answer.arena, .value = answer.value.databases };
    }

    /// What is inside one database: schema, samples, row count and sizes.
    ///
    /// It carries `updated` and `entries` without downloading anything, so poll
    /// it to decide whether today's build is worth fetching.
    pub fn metadata(
        self: DatabaseApi,
        id: []const u8,
        options: client_mod.CallOptions,
    ) CallError!Parsed(DatabaseMetadata) {
        const query = [_]Param{.{ .name = "id", .value = id }};
        return self.fetch(DatabaseMetadata, "/api/v1/database/metadata", &query, options);
    }

    /// The digests of one published file, for verifying a download.
    ///
    /// The whole set is returned, so the caller picks which to check. They nest
    /// under `checksums` in the response, and reading a top-level `sha256` is how
    /// the Node SDK shipped this broken in 1.0.x.
    pub fn checksums(
        self: DatabaseApi,
        id: []const u8,
        format: Format,
        options: client_mod.CallOptions,
    ) CallError!Parsed(DbChecksums) {
        const query = [_]Param{
            .{ .name = "id", .value = id },
            .{ .name = "format", .value = format.toString() },
        };
        const answer = try self.fetch(ChecksumResponse, "/api/v1/database/checksum", &query, options);
        return .{ .arena = answer.arena, .value = answer.value.checksums };
    }

    /// Your organization's recent download attempts, newest first. Null takes
    /// the API's own default.
    pub fn downloads(
        self: DatabaseApi,
        limit: ?u32,
        options: client_mod.CallOptions,
    ) CallError!Parsed([]const Download) {
        var buffer: [16]u8 = undefined;
        var query: [1]Param = undefined;
        var count: usize = 0;
        if (limit) |n| {
            const text = std.fmt.bufPrint(&buffer, "{d}", .{n}) catch unreachable;
            query[0] = .{ .name = "limit", .value = text };
            count = 1;
        }
        const answer = try self.fetch(DownloadList, "/api/v1/database/downloads", query[0..count], options);
        return .{ .arena = answer.arena, .value = answer.value.downloads };
    }

    /// The time-limited URL for one dataset file, owned by the caller.
    ///
    /// The API answers 302 to object storage. The URL is returned rather than
    /// the bytes so the caller decides how to transfer a file that routinely
    /// runs to gigabytes; the link authorizes the START of a transfer, so one
    /// already running is not interrupted when it lapses. A redirect to anything
    /// but a whole http or https URL fails with `error.ServerError`, retried.
    pub fn downloadUrl(
        self: DatabaseApi,
        id: []const u8,
        format: Format,
        options: client_mod.CallOptions,
    ) CallError![]u8 {
        const query = [_]Param{
            .{ .name = "id", .value = id },
            .{ .name = "format", .value = format.toString() },
            .{ .name = "build", .value = options.build orelse "" },
        };
        var scratch: Diagnostics = .{};
        return http.send(&self.client.transport, self.client.gpa, self.client.io, .{
            .kind = .location,
            .path = "/api/v1/database/download",
            .query = if (options.build == null) query[0..2] else query[0..],
            .retries = options.retries orelse self.client.retries,
            .timeout = options.timeout orelse self.client.timeout,
            .diagnostics = options.diagnostics orelse &scratch,
        });
    }

    /// Writes one dataset file to `path`, returning the bytes written.
    ///
    /// Nothing beyond a single chunk is ever held in memory, whatever the
    /// dataset weighs, so this is the call to reach for by default.
    ///
    /// The bytes land in a neighbouring `<path>.part` that is renamed on
    /// completion, and a transfer that stops short of the length the origin
    /// declared is an error rather than a short file. Nothing partial survives
    /// a failure, so a `path` that exists is a whole dataset.
    ///
    /// The redirect is followed, and that second request carries NO API key:
    /// the link authorizes itself, and object storage is a third party.
    ///
    /// `retries` applies to reaching the API for the link, and to object storage
    /// failing before the first byte moves. A transfer that dies part way is
    /// never started again: resuming a half-moved gigabyte is a different
    /// problem from asking again. `timeout` bounds the same two things and
    /// nothing after the response head, so a transfer runs as long as it takes.
    pub fn download(
        self: DatabaseApi,
        id: []const u8,
        format: Format,
        path: []const u8,
        options: client_mod.CallOptions,
    ) DownloadError!u64 {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        const gpa = self.client.gpa;
        const io = self.client.io;

        var transfer: http.Transfer = undefined;
        try self.begin(&transfer, options, id, format, diag);
        defer transfer.deinit();

        const partial = try std.fmt.allocPrint(gpa, "{s}.part", .{path});
        defer gpa.free(partial);
        const buffer = try gpa.alloc(u8, 64 * 1024);
        defer gpa.free(buffer);

        const cwd: std.Io.Dir = .cwd();
        var file = try cwd.createFile(io, partial, .{});
        // Every way out of here but the last one removes the partial file, so a
        // failed transfer cannot leave behind something that reads as a dataset.
        errdefer cwd.deleteFile(io, partial) catch {};

        const written = written: {
            // Closed before the rename rather than at the end of the function:
            // renaming a file that is still open fails outright on Windows.
            defer file.close(io);
            var sink = file.writer(io, buffer);
            const moved = transfer.reader().streamRemaining(&sink.interface) catch |err| switch (err) {
                error.ReadFailed => return transfer.readFailure(diag),
                error.WriteFailed => return sink.err orelse error.WriteFailed,
            };
            sink.interface.flush() catch return sink.err orelse error.WriteFailed;
            break :written moved;
        };
        try transfer.verify(written, diag);

        try cwd.rename(partial, cwd, path, io);
        return written;
    }

    /// Downloads one dataset file and hands back its bytes, allocated with the
    /// allocator you gave `Client.init` and owned by you.
    ///
    /// **This holds the ENTIRE file in memory.** The catalog spans orders of
    /// magnitude, so reach for this at the small end and use `download` for
    /// anything you have not measured. `metadata` publishes the size per format
    /// without transferring anything, which is how you find out which end you
    /// are at.
    ///
    /// Byte for byte the same file `download` writes, and short of the declared
    /// length is the same error here as there.
    pub fn downloadBytes(
        self: DatabaseApi,
        id: []const u8,
        format: Format,
        options: client_mod.CallOptions,
    ) CallError![]u8 {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        const gpa = self.client.gpa;

        var transfer: http.Transfer = undefined;
        try self.begin(&transfer, options, id, format, diag);
        defer transfer.deinit();

        const reader = transfer.reader();
        // Sized once from the declared length where there is one: an allocator
        // that grows by doubling spends twice the file on its final grow, which
        // at the large end of the catalog is gigabytes of nothing.
        const declared = transfer.declared orelse
            return reader.allocRemaining(gpa, .unlimited) catch |err| switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.ReadFailed => transfer.readFailure(diag),
                error.StreamTooLong => unreachable, // .unlimited has no limit to exceed
            };
        const bytes = try gpa.alloc(u8, std.math.cast(usize, declared) orelse return error.OutOfMemory);
        errdefer gpa.free(bytes);
        // Short rather than all, so a transfer that stops early is reported with
        // the two lengths rather than as a bare end-of-stream.
        const received = reader.readSliceShort(bytes) catch |err| switch (err) {
            error.ReadFailed => return transfer.readFailure(diag),
        };
        try transfer.verify(received, diag);
        return bytes;
    }

    /// Asks the API for the presigned link and opens it. Only this header phase
    /// retries, and only it runs against the timeout: a 5xx, a transport failure
    /// or a timeout from object storage before any byte has moved is asked
    /// again, the same as any API call.
    fn begin(
        self: DatabaseApi,
        transfer: *http.Transfer,
        options: client_mod.CallOptions,
        id: []const u8,
        format: Format,
        diag: *Diagnostics,
    ) CallError!void {
        const gpa = self.client.gpa;
        const url = try self.downloadUrl(id, format, .{
            .retries = options.retries,
            .timeout = options.timeout,
            .diagnostics = diag,
            .build = options.build,
        });
        defer gpa.free(url);
        const target = http.dropEmptyPort(url);

        const io = self.client.io;
        const timeout = options.timeout orelse self.client.timeout;
        var delay = http.retry_base_delay;
        var remaining = options.retries orelse self.client.retries;
        while (true) {
            diag.reset();
            const args = .{ transfer, &self.client.transport, gpa, target, diag };
            if (http.bounded(io, timeout, diag, http.Transfer.begin, args)) {
                return;
            } else |err| {
                if (remaining == 0 or !errors.isRetryable(err) or !http.backOff(io, diag, &delay)) {
                    return err;
                }
                remaining -= 1;
            }
        }
    }

    fn fetch(
        self: DatabaseApi,
        comptime T: type,
        path: []const u8,
        query: []const Param,
        options: client_mod.CallOptions,
    ) CallError!Parsed(T) {
        var scratch: Diagnostics = .{};
        return http.getParsed(T, &self.client.transport, self.client.gpa, self.client.io, .{
            .path = path,
            .query = query,
            .retries = options.retries orelse self.client.retries,
            .timeout = options.timeout orelse self.client.timeout,
            .diagnostics = options.diagnostics orelse &scratch,
        });
    }
};

/// Mirrors `components.schemas.Database` in spec/openapi.yaml.
///
/// One dataset FAMILY. A license is held against the family, while a download
/// names one version of it, so the IDs `download`, `downloadBytes`,
/// `downloadUrl` and `checksums` take come from `versions` rather than from
/// here.
///
/// `license_type` and the other closed sets stay strings rather than Zig
/// enums: a value added to the API after this release would otherwise fail the
/// whole response to parse, and a client that cannot read today's answer is
/// worse than one that cannot name tomorrow's value.
pub const Database = struct {
    /// The family, e.g. `vpn_ip`. What the license is held against.
    base: []const u8,
    name: []const u8,
    summary: ?[]const u8 = null,
    /// What your license permits: `evaluation`, `standard` or `redistribute`.
    /// Null for a family you hold no license for, which `list` now returns.
    license_type: ?[]const u8 = null,
    starts: ?[]const u8 = null,
    /// Null when no end is set, and when there is no license.
    expires: ?[]const u8 = null,
    /// When a rolling license next renews. Null when the license has no defined
    /// term, when `expires` sets a hard stop instead, and when there is no
    /// license.
    renews_at: ?[]const u8 = null,
    /// The last day notice of non-renewal can be given for the term ending at
    /// `renews_at`. Null whenever that is, and when the agreement records no
    /// notice period.
    notice_due_at: ?[]const u8 = null,
    /// Whether you can download it now: false before the license starts, once it
    /// has ended, and when there is none.
    in_term: bool,
    /// `licensed` can be downloaded, `expired` is a license that has ended or
    /// starts on a later day, which `starts` says, and `unlicensed` is none.
    standing: []const u8,
    versions: []const DatabaseVersion,
    /// An Open database: free under CC BY-SA 4.0, so credit VPNDetection and
    /// share what you build from it under the same license. Every organization
    /// holds a `standard` license to it from the start.
    open: bool = false,
};

/// Mirrors `components.schemas.DatabaseVersion`. One published version of a
/// family, and the only place a downloadable ID comes from.
pub const DatabaseVersion = struct {
    /// The versioned dataset ID, e.g. `vpn_ip_v1`. This is what you download.
    id: []const u8,
    version: i64,
    summary: ?[]const u8 = null,
    formats: []const DatabaseFormatSize,
    /// The formats an evaluation sample is published in, if any. Spelled the
    /// way the wire spells it, so `std.json` needs no rename table.
    sample_formats: ?[]const []const u8 = null,
};

pub const DatabaseFormatSize = struct {
    format: []const u8,
    /// Null when the file has not been published yet.
    bytes: ?i64,
};

/// One attempt to fetch a file, refused ones included.
///
/// Every answer carries every member; a default only lets you build one by hand.
pub const Download = struct {
    dataset_id: []const u8,
    format: []const u8,
    /// `ok`, `unauthorized`, `denied`, `expired`, `unknown` or `unavailable`.
    outcome: []const u8,
    /// The size of the file in bytes, or null when there was none to give. It
    /// does not say the file arrived.
    bytes: ?i64 = null,
    created: []const u8,
    /// True when an Open database was downloaded, free under CC BY-SA 4.0. False
    /// for a sample of one, and for one delivered to your storage.
    open: bool = false,
    /// Whether it was the free sample and not the database itself.
    sample: bool = false,
    /// The status the request got. Null for a file delivered to your storage.
    http_status: ?i64 = null,
    /// The ID of the key that asked. Null for a download from the console, and
    /// for a file delivered to your storage.
    apikey_id: ?[]const u8 = null,
    /// The address the request came from. Null when there was no request, as for
    /// a delivery.
    client_ip: ?[]const u8 = null,
    /// The `User-Agent` the request sent, null when it sent none.
    user_agent: ?[]const u8 = null,
};

pub const DatabaseMetadataColumn = struct {
    name: []const u8,
    /// `type` is a keyword, so the field is spelled with an identifier literal;
    /// the wire name it matches is still `type`.
    type: []const u8,
    description: ?[]const u8 = null,
};

/// Mirrors `components.schemas.DatabaseMetadata`. The three maps are keyed by
/// format, which is why they are hash maps rather than structs.
pub const DatabaseMetadata = struct {
    id: []const u8,
    update_freq: ?[]const u8 = null,
    updated: []const u8,
    entries: i64,
    schema: std.json.ArrayHashMap([]const DatabaseMetadataColumn) = .{},
    sample: std.json.ArrayHashMap([]const std.json.Value) = .{},
    size: std.json.ArrayHashMap(i64) = .{},
    /// How many rows the sample holds, and what it weighs per format. Keyed the
    /// same way `size` is, because a sample is published per format too.
    sample_entries: ?i64 = null,
    sample_size: std.json.ArrayHashMap(i64) = .{},
};

/// The digests of one file, in lowercase hexadecimal. Every answer carries all
/// four, and one is enough to check a copy.
pub const DbChecksums = struct {
    md5: ?[]const u8 = null,
    sha1: ?[]const u8 = null,
    sha256: ?[]const u8 = null,
    sha512: ?[]const u8 = null,
};

const DatabaseList = struct { databases: []const Database };
const DownloadList = struct { downloads: []const Download };
const ChecksumResponse = struct {
    id: []const u8,
    format: []const u8,
    checksums: DbChecksums,
};
