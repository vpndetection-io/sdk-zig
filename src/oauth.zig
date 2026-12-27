//! Signing a person in with OAuth, so a program can be handed one of their API
//! keys instead of asking them to paste it: the device flow on their own
//! machine, or the authorization code flow where an app can take a browser
//! redirect.

const std = @import("std");

const client_mod = @import("client.zig");
const errors = @import("errors.zig");
const http = @import("http.zig");
const strict = @import("strict.zig");

const Allocator = std.mem.Allocator;
const Diagnostics = errors.Diagnostics;
const Io = std.Io;
const OauthCallError = errors.OauthCallError;
const Parsed = std.json.Parsed;

const device_code_grant = "urn:ietf:params:oauth:grant-type:device_code";
/// RFC 8628's default, for a device authorization whose interval is below 1.
const default_poll_interval_s = 5;
const slow_down_step_s = 5;
/// The only PKCE method the server accepts.
const pkce_method = "S256";
/// 32 bytes as unpadded base64url, which a SHA-256 digest also is.
const pkce_length = 43;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Per-call options for an `OauthApi` call.
pub const OauthOptions = struct {
    /// This call's own `Options.timeout`. On `pollDeviceToken` it bounds each
    /// request, never the whole wait. One that is not positive, or is longer
    /// than `std.math.maxInt(i64)` nanoseconds, fails the call with
    /// `error.BadRequest` before anything is sent.
    timeout: ?Io.Duration = null,
    /// Filled in with the status, the OAuth error code and description, and a
    /// message when the call fails.
    diagnostics: ?*Diagnostics = null,
};

/// What `deviceAuthorization` asks for. A value left null, or empty, is left
/// out of the request rather than sent empty.
pub const DeviceAuthorizationOptions = struct {
    /// The scopes to ask for, space-delimited and sent verbatim, e.g.
    /// `account.read apikeys.read apikeys.reveal`. The server narrows it to what
    /// the client may ask for without saying so; `TokenResponse.scope` is what
    /// was granted.
    scope: ?[]const u8 = null,
    /// The API the tokens are for (RFC 8707).
    resource: ?[]const u8 = null,
    timeout: ?Io.Duration = null,
    diagnostics: ?*Diagnostics = null,
};

/// What `authorizationUrl` asks for. A value left null, or empty, is left out of
/// the URL.
pub const AuthorizationUrlOptions = struct {
    /// The scopes to ask for, space-delimited, e.g. `apikeys.use`.
    scope: ?[]const u8 = null,
    /// A value of your own that the redirect brings back as it was sent. Check
    /// it before exchanging the code.
    state: ?[]const u8 = null,
    /// The API the tokens are for (RFC 8707).
    resource: ?[]const u8 = null,
};

/// What `register` asks for beyond the redirect URIs. A name left null, or
/// empty, is left out of the request.
pub const RegisterOptions = struct {
    /// Shown to the person as the client's own claim, marked unverified, beside
    /// where its redirect goes.
    client_name: ?[]const u8 = null,
    timeout: ?Io.Duration = null,
    diagnostics: ?*Diagnostics = null,
};

/// One sign-in's PKCE pair, from `createPkce`: `challenge` goes into the
/// authorization URL, `verifier` only to the exchange. Fixed-size, so there is
/// nothing to free.
pub const Pkce = struct {
    /// 32 random bytes as 43 characters of unpadded base64url.
    verifier: [pkce_length]u8,
    /// The verifier's SHA-256, as unpadded base64url.
    challenge: [pkce_length]u8,
    /// `S256`, the only method the server accepts.
    method: []const u8 = pkce_method,
};

/// The OAuth authorization server behind the API: the device flow, the
/// authorization code flow with PKCE, token refresh and revocation.
///
/// Every call takes a client ID. The device flow takes only a client we
/// registered, such as our CLI. Any other app uses the authorization code flow,
/// its client ID the https URL of a client metadata document it serves, or the
/// one `register` returns. None of these requests carries the client's API key.
/// Every answer is a `std.json.Parsed` whose arena owns it, so `deinit` is the
/// whole cleanup.
///
/// Reached through `Client.oauth`.
pub const OauthApi = struct {
    client: *client_mod.Client,

    /// The authorization server's discovery document. Nothing here needs it:
    /// every request is built from the client's base URL.
    pub fn metadata(self: OauthApi, options: OauthOptions) OauthCallError!Parsed(OauthMetadata) {
        var scratch: Diagnostics = .{};
        return self.fetch(OauthMetadata, .{
            .path = "/.well-known/oauth-authorization-server",
            .retries = self.client.retries,
            .timeout = options.timeout orelse self.client.timeout,
            .diagnostics = options.diagnostics orelse &scratch,
        });
    }

    /// Starts a device sign-in. Show the person `user_code` and
    /// `verification_uri`, then hand the answer to `pollDeviceToken`.
    ///
    /// It consumes nothing, so it is retried like any read. A refusal, such as
    /// `slow_down` when this address has started too many, or
    /// `unauthorized_client` for a client we did not register, is
    /// `error.OauthRejected`.
    pub fn deviceAuthorization(
        self: OauthApi,
        client_id: []const u8,
        options: DeviceAuthorizationOptions,
    ) OauthCallError!Parsed(DeviceAuthorization) {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        var fields: [3]Field = undefined;
        var count: usize = 0;
        fields[count] = .{ .name = "client_id", .value = client_id };
        count += 1;
        for ([_]Field{
            .{ .name = "scope", .value = options.scope orelse "" },
            .{ .name = "resource", .value = options.resource orelse "" },
        }) |optional| {
            if (optional.value.len > 0) {
                fields[count] = optional;
                count += 1;
            }
        }
        const gpa = self.client.gpa;
        const form = try encodeForm(gpa, fields[0..count]);
        defer gpa.free(form);
        return self.fetch(DeviceAuthorization, .{
            .method = .POST,
            .path = "/oauth/device_authorization",
            .form = form,
            .retries = self.client.retries,
            .timeout = options.timeout orelse self.client.timeout,
            .diagnostics = diag,
        });
    }

    /// Exchanges an approved device code for tokens, once.
    ///
    /// Never retried: the server consumes the code on approval, so a retry
    /// after a lost answer loses the tokens. While the person has not decided
    /// this is `error.OauthRejected` with code `authorization_pending`, which is
    /// what `pollDeviceToken` waits through.
    pub fn exchangeDeviceCode(
        self: OauthApi,
        client_id: []const u8,
        device_code: []const u8,
        options: OauthOptions,
    ) OauthCallError!Parsed(TokenResponse) {
        return self.exchange(&.{
            .{ .name = "grant_type", .value = device_code_grant },
            .{ .name = "device_code", .value = device_code },
            .{ .name = "client_id", .value = client_id },
        }, options);
    }

    /// Exchanges a refresh token for a new pair, once.
    ///
    /// Never retried: the server consumes the refresh token before it mints
    /// the new one, so keep the `refresh_token` this returns. A refresh names
    /// the key the person picked in `apikey_id` but never hands the key back.
    pub fn exchangeRefreshToken(
        self: OauthApi,
        client_id: []const u8,
        refresh_token: []const u8,
        options: OauthOptions,
    ) OauthCallError!Parsed(TokenResponse) {
        return self.exchange(&.{
            .{ .name = "grant_type", .value = "refresh_token" },
            .{ .name = "refresh_token", .value = refresh_token },
            .{ .name = "client_id", .value = client_id },
        }, options);
    }

    /// Revokes a token. A refresh token ends the whole sign-in and every token
    /// it issued, which is how a machine is signed out; an access token ends
    /// only itself. Revoking twice is revoking once, so it is retried like a
    /// read.
    pub fn revoke(
        self: OauthApi,
        client_id: []const u8,
        token: []const u8,
        options: OauthOptions,
    ) OauthCallError!void {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        const fields = [_]Field{
            .{ .name = "token", .value = token },
            .{ .name = "client_id", .value = client_id },
        };
        const body = try self.post("/oauth/revoke", &fields, .{
            .retries = self.client.retries,
            .timeout = options.timeout,
            .diagnostics = diag,
        });
        self.client.gpa.free(body);
    }

    /// Registers a client for the authorization code flow, for an app that
    /// cannot serve a Client ID Metadata Document, and answers its `client_id`.
    ///
    /// Each redirect URI must be https on a public host name, or http on a
    /// loopback address, which then matches on any port; the server refuses any
    /// other as `error.OauthRejected` with code `invalid_redirect_uri`. Nothing
    /// is kept until a person approves the client, so registering again costs
    /// nothing, and this is retried like any read. No URI at all, or one that is
    /// empty or not UTF-8, is `error.BadRequest` before anything is sent.
    pub fn register(
        self: OauthApi,
        redirect_uris: []const []const u8,
        options: RegisterOptions,
    ) OauthCallError!Parsed(ClientRegistration) {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        if (redirect_uris.len == 0) {
            diag.setMessage("redirect_uris must list at least one URI");
            return error.BadRequest;
        }
        for (redirect_uris) |uri| {
            if (uri.len == 0 or !std.unicode.utf8ValidateSlice(uri)) {
                diag.setMessage("a redirect URI is empty or not UTF-8");
                return error.BadRequest;
            }
        }
        const name = options.client_name orelse "";
        if (!std.unicode.utf8ValidateSlice(name)) {
            diag.setMessage("client_name is not UTF-8");
            return error.BadRequest;
        }
        const gpa = self.client.gpa;
        const body = try std.json.Stringify.valueAlloc(gpa, Registration{
            .redirect_uris = redirect_uris,
            .client_name = if (name.len > 0) name else null,
        }, .{ .emit_null_optional_fields = false });
        defer gpa.free(body);
        return self.fetch(ClientRegistration, .{
            .method = .POST,
            .path = "/oauth/register",
            .form = body,
            .content_type = "application/json",
            .retries = self.client.retries,
            .timeout = options.timeout orelse self.client.timeout,
            .diagnostics = diag,
        });
    }

    /// The URL to open in the person's browser for the authorization code flow,
    /// owned by the caller: free it with the allocator the client was built
    /// with. Makes no request. Once they decide, the server redirects to
    /// `redirect_uri` with a `code` for `exchangeAuthorizationCode` and the
    /// `state` given here, or with an `error`.
    ///
    /// A `user:password@` in the base URL is left out of the link, which is for
    /// a browser.
    ///
    /// Every value is percent-encoded, leaving only `A-Z a-z 0-9 - . _ ~`
    /// literal. An empty required value, or one that is not UTF-8, is
    /// `error.BadRequest`.
    pub fn authorizationUrl(
        self: OauthApi,
        client_id: []const u8,
        redirect_uri: []const u8,
        code_challenge: []const u8,
        options: AuthorizationUrlOptions,
    ) error{ BadRequest, OutOfMemory }![]u8 {
        const required = [_]Field{
            .{ .name = "client_id", .value = client_id },
            .{ .name = "redirect_uri", .value = redirect_uri },
            .{ .name = "code_challenge", .value = code_challenge },
        };
        var params: [8]Field = undefined;
        var count: usize = 0;
        params[count] = .{ .name = "response_type", .value = "code" };
        count += 1;
        for (required) |field| {
            if (field.value.len == 0) return error.BadRequest;
            params[count] = field;
            count += 1;
        }
        params[count] = .{ .name = "code_challenge_method", .value = pkce_method };
        count += 1;
        for ([_]Field{
            .{ .name = "scope", .value = options.scope orelse "" },
            .{ .name = "state", .value = options.state orelse "" },
            .{ .name = "resource", .value = options.resource orelse "" },
        }) |optional| {
            if (optional.value.len > 0) {
                params[count] = optional;
                count += 1;
            }
        }
        for (params[0..count]) |param| {
            if (!std.unicode.utf8ValidateSlice(param.value)) return error.BadRequest;
        }

        const gpa = self.client.gpa;
        var url: std.ArrayList(u8) = .empty;
        errdefer url.deinit(gpa);
        for (http.withoutLogin(self.client.transport.base_url.slice())) |part| {
            try url.appendSlice(gpa, part);
        }
        try url.appendSlice(gpa, "/oauth/authorize");
        for (params[0..count], 0..) |param, i| {
            try url.append(gpa, if (i == 0) '?' else '&');
            try url.appendSlice(gpa, param.name);
            try url.append(gpa, '=');
            try http.appendEncoded(gpa, &url, param.value);
        }
        return url.toOwnedSlice(gpa);
    }

    /// Exchanges the `code` a sign-in's redirect brought back for tokens, once.
    /// `code_verifier` is the `Pkce.verifier` whose challenge went into the
    /// authorization URL, and `redirect_uri` that URL's, exactly.
    ///
    /// Never retried: the server spends the code on first read, before it
    /// checks the verifier, so a retry could only be refused.
    pub fn exchangeAuthorizationCode(
        self: OauthApi,
        client_id: []const u8,
        code: []const u8,
        code_verifier: []const u8,
        redirect_uri: []const u8,
        options: OauthOptions,
    ) OauthCallError!Parsed(TokenResponse) {
        return self.exchange(&.{
            .{ .name = "grant_type", .value = "authorization_code" },
            .{ .name = "code", .value = code },
            .{ .name = "redirect_uri", .value = redirect_uri },
            .{ .name = "client_id", .value = client_id },
            .{ .name = "code_verifier", .value = code_verifier },
        }, options);
    }

    /// A fresh PKCE pair for one sign-in: 32 bytes from the `Io`'s
    /// cryptographically secure generator as the verifier, with its challenge.
    pub fn createPkce(self: OauthApi) Pkce {
        var bytes: [32]u8 = undefined;
        self.client.io.random(&bytes);
        var pkce: Pkce = .{ .verifier = undefined, .challenge = undefined };
        _ = std.base64.url_safe_no_pad.Encoder.encode(&pkce.verifier, &bytes);
        pkce.challenge = self.pkceChallenge(&pkce.verifier);
        return pkce;
    }

    /// The `S256` challenge for a PKCE verifier: its SHA-256, as unpadded
    /// base64url.
    pub fn pkceChallenge(self: OauthApi, verifier: []const u8) [pkce_length]u8 {
        _ = self;
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(verifier, &digest, .{});
        var challenge: [pkce_length]u8 = undefined;
        _ = std.base64.url_safe_no_pad.Encoder.encode(&challenge, &digest);
        return challenge;
    }

    /// Waits for the person to approve a device sign-in, and returns its tokens.
    ///
    /// Before EVERY request, the first included, it sleeps `device.interval`
    /// seconds, or 5 when that is below one, and adds 5 more for the rest of the
    /// call each time the server answers `slow_down`. It stops at the first
    /// answer that is neither `authorization_pending` nor `slow_down`: a refusal
    /// is `error.OauthAccessDenied`, a code that ran out
    /// `error.OauthExpiredToken`, and an ordinary failure ends it too. Running
    /// out of `device.expires_in`, counted from this call, is
    /// `error.OauthExpiredToken` with no status in the diagnostics. Calling it
    /// again with the same device authorization is safe until the code expires.
    ///
    /// There is no cancellation handle: it blocks until one of those outcomes.
    /// Canceling the `Io` task running it ends the wait as `error.Network`.
    pub fn pollDeviceToken(
        self: OauthApi,
        client_id: []const u8,
        device: DeviceAuthorization,
        options: OauthOptions,
    ) OauthCallError!Parsed(TokenResponse) {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        const io = self.client.io;

        // Refused before the first wait rather than at the first exchange, an
        // interval later, which is when 4.3.2 refused it.
        try http.checkTimeout(diag, options.timeout orelse self.client.timeout);
        var interval_s: i64 = if (device.interval >= 1) device.interval else default_poll_interval_s;
        const deadline = Io.Clock.awake.now(io).addDuration(.fromSeconds(@max(device.expires_in, 0)));
        while (true) {
            // No wait runs past the deadline: an interval ending after it sleeps
            // only the time left, and the expiry follows with nothing sent. In
            // full, an `interval` of 2147483647 held a poll with seconds left for
            // 68 years (4.3.2, measured 2026-09-26).
            const left = @max(Io.Clock.awake.now(io).durationTo(deadline).nanoseconds, 0);
            const interval = Io.Duration.fromSeconds(interval_s).nanoseconds;
            const to_deadline = left <= interval;
            io.sleep(.fromNanoseconds(if (to_deadline) left else interval), .awake) catch |err| {
                diag.reset();
                diag.setMessage(@errorName(err));
                return error.Network;
            };
            // A wait that ran to the deadline ends the poll without reading the
            // clock again: an `Io`'s timer may wake before its clock has moved
            // the whole delay, and the deadline would then read as not yet
            // reached, so one more request would go out at it.
            if (to_deadline or Io.Clock.awake.now(io).nanoseconds >= deadline.nanoseconds) {
                diag.reset();
                diag.setOauth("expired_token", null);
                return error.OauthExpiredToken;
            }
            const refused = if (self.exchangeDeviceCode(client_id, device.device_code, .{
                .timeout = options.timeout,
                .diagnostics = diag,
            })) |token|
                return token
            else |err| switch (err) {
                error.OauthRejected => diag.errorCode() orelse return err,
                else => return err,
            };
            if (std.mem.eql(u8, refused, "slow_down")) {
                // Saturates: at the top of an i64 a plain `+=` panics.
                interval_s +|= slow_down_step_s;
            } else if (!std.mem.eql(u8, refused, "authorization_pending")) {
                return error.OauthRejected;
            }
        }
    }

    fn exchange(self: OauthApi, fields: []const Field, options: OauthOptions) OauthCallError!Parsed(TokenResponse) {
        var scratch: Diagnostics = .{};
        const diag = options.diagnostics orelse &scratch;
        const body = try self.post("/oauth/token", fields, .{
            .retries = 0,
            .timeout = options.timeout,
            .diagnostics = diag,
        });
        defer self.client.gpa.free(body);
        const wire = try self.decode(WireTokenResponse, body, diag);
        return .{ .arena = wire.arena, .value = .{
            .access_token = wire.value.access_token,
            .token_type = wire.value.token_type,
            .expires_in = wire.value.expires_in,
            .refresh_token = wire.value.refresh_token,
            .scope = wire.value.scope,
            .apikey_id = wire.value.@"mslm:apikey_id",
            .apikey = wire.value.@"mslm:apikey",
        } };
    }

    /// A call that consumes nothing, under the client's retries. Each attempt is
    /// the request AND the decode of its answer, so a 2xx that does not parse is
    /// retried like a 5xx, its status kept: decoded after the retries were spent,
    /// an HTML 200 was one request (4.5.3, measured 2026-10-15).
    fn fetch(self: OauthApi, comptime T: type, request: http.OauthRequest) OauthCallError!Parsed(T) {
        var delay = http.retry_base_delay;
        var remaining = request.retries;
        var single = request;
        single.retries = 0;
        while (true) {
            if (self.fetchOnce(T, single)) |parsed| {
                return parsed;
            } else |err| switch (err) {
                error.OauthAccessDenied, error.OauthExpiredToken, error.OauthRejected => return err,
                else => |ordinary| {
                    if (remaining == 0 or !errors.isRetryable(ordinary) or
                        !http.backOff(self.client.io, request.diagnostics, &delay))
                    {
                        return ordinary;
                    }
                    remaining -= 1;
                },
            }
        }
    }

    fn fetchOnce(self: OauthApi, comptime T: type, request: http.OauthRequest) OauthCallError!Parsed(T) {
        const body = try http.sendOauth(&self.client.transport, self.client.gpa, self.client.io, request);
        defer self.client.gpa.free(body);
        return self.decode(T, body, request.diagnostics);
    }

    fn post(self: OauthApi, path: []const u8, fields: []const Field, sending: Sending) OauthCallError![]u8 {
        const gpa = self.client.gpa;
        const form = try encodeForm(gpa, fields);
        defer gpa.free(form);
        return http.sendOauth(&self.client.transport, gpa, self.client.io, .{
            .method = .POST,
            .path = path,
            .form = form,
            .retries = sending.retries,
            .timeout = sending.timeout orelse self.client.timeout,
            .diagnostics = sending.diagnostics,
        });
    }

    const Sending = struct {
        retries: u32,
        timeout: ?Io.Duration,
        diagnostics: *Diagnostics,
    };

    /// A 2xx body parsed into `T`. One that does not parse, or lacks a required
    /// member, is the ordinary `error.ServerError`, with the status kept.
    fn decode(self: OauthApi, comptime T: type, body: []const u8, diag: *Diagnostics) OauthCallError!Parsed(T) {
        const gpa = self.client.gpa;
        const parsed = try gpa.create(std.heap.ArenaAllocator);
        errdefer gpa.destroy(parsed);
        parsed.* = .init(gpa);
        errdefer parsed.deinit();

        const arena = parsed.allocator();
        // Parsed from a copy the arena owns, so every string in the answer
        // outlives the body the caller frees.
        const owned = try arena.dupe(u8, body);
        const value = strict.parseLeaky(T, arena, owned, .{
            .ignore_unknown_fields = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.setMessage("the answer did not match the documented shape");
                return error.ServerError;
            },
        };
        return .{ .arena = parsed, .value = value };
    }
};

/// The authorization server's discovery document (RFC 8414).
pub const OauthMetadata = struct {
    issuer: []const u8,
    authorization_endpoint: []const u8,
    token_endpoint: []const u8,
    device_authorization_endpoint: ?[]const u8 = null,
    revocation_endpoint: ?[]const u8 = null,
    scopes_supported: ?[]const []const u8 = null,
    response_types_supported: ?[]const []const u8 = null,
    grant_types_supported: ?[]const []const u8 = null,
    code_challenge_methods_supported: ?[]const []const u8 = null,
    token_endpoint_auth_methods_supported: ?[]const []const u8 = null,
    authorization_response_iss_parameter_supported: ?bool = null,
    client_id_metadata_document_supported: ?bool = null,
    registration_endpoint: ?[]const u8 = null,
    service_documentation: ?[]const u8 = null,
};

/// A device sign-in that has started and is waiting for the person.
pub const DeviceAuthorization = struct {
    /// What `pollDeviceToken` exchanges. Never show it.
    device_code: []const u8,
    /// What the person types at `verification_uri`.
    user_code: []const u8,
    verification_uri: []const u8,
    /// The same page with the code already filled in.
    verification_uri_complete: ?[]const u8 = null,
    /// Seconds until both codes expire.
    expires_in: i64,
    /// Seconds to wait between polls.
    interval: i64,
};

/// What a successful token exchange hands over.
pub const TokenResponse = struct {
    access_token: []const u8,
    /// Always `Bearer`.
    token_type: []const u8,
    /// Seconds until the access token expires.
    expires_in: i64,
    /// A refresh consumes the token it presents, so keep the one that comes
    /// back.
    refresh_token: ?[]const u8 = null,
    /// What was actually granted, which may be narrower than what was asked
    /// for. Empty, not null, when nothing was.
    scope: ?[]const u8 = null,
    /// The wire's `mslm:apikey_id`: the ID of the API key the person picked.
    /// Only a client we registered gets it, while this sign-in may still read
    /// that key back. Null when no key was picked, or when their role no longer
    /// allows reading keys back.
    apikey_id: ?[]const u8 = null,
    /// The wire's `mslm:apikey`: the API key itself, for a client we registered,
    /// from a device code or an authorization code and never from a refresh. Null
    /// without `apikey_id`, and also beside one whose secret cannot be read back:
    /// a key made before secrets were kept, until somebody rotates it.
    apikey: ?[]const u8 = null,
};

/// A registered client, from `register`: public and with no secret, it proves
/// each sign-in with PKCE.
pub const ClientRegistration = struct {
    /// The client ID for `authorizationUrl` and `exchangeAuthorizationCode`. Up
    /// to 2,048 characters, so store it whole.
    client_id: []const u8,
    /// When it was issued, in Unix seconds.
    client_id_issued_at: i64,
    /// The name the person will see, a placeholder when none was given or none
    /// can be shown.
    client_name: []const u8,
    redirect_uris: []const []const u8,
    grant_types: ?[]const []const u8 = null,
    response_types: ?[]const []const u8 = null,
    /// Always `none`.
    token_endpoint_auth_method: []const u8,
    /// The most this client may be granted.
    scope: ?[]const u8 = null,
};

/// `register`'s body: the redirect URIs in the order given, then the name.
const Registration = struct {
    redirect_uris: []const []const u8,
    client_name: ?[]const u8 = null,
};

/// `TokenResponse` as the wire spells it.
const WireTokenResponse = struct {
    access_token: []const u8,
    token_type: []const u8,
    expires_in: i64,
    refresh_token: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    @"mslm:apikey_id": ?[]const u8 = null,
    @"mslm:apikey": ?[]const u8 = null,
};

const Field = struct { name: []const u8, value: []const u8 };

/// `application/x-www-form-urlencoded`, leaving only the unreserved characters
/// literal: a `+` in a value must arrive as a `+`, so it goes as `%2B`.
fn encodeForm(gpa: Allocator, fields: []const Field) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (fields, 0..) |field, i| {
        if (i > 0) {
            try out.append(gpa, '&');
        }
        try http.appendEncoded(gpa, &out, field.name);
        try out.append(gpa, '=');
        try http.appendEncoded(gpa, &out, field.value);
    }
    return out.toOwnedSlice(gpa);
}

test "a form value keeps its plus, ampersand and equals" {
    const gpa = std.testing.allocator;
    const form = try encodeForm(gpa, &.{
        .{ .name = "device_code", .value = "a+b c&d=é" },
        .{ .name = "client_id", .value = "x" },
    });
    defer gpa.free(form);
    try std.testing.expectEqualStrings("device_code=a%2Bb%20c%26d%3D%C3%A9&client_id=x", form);
}
