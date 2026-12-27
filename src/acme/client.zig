const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const crypto = @import("crypto.zig");
const der = @import("der.zig");

pub const HttpResponse = struct {
    status: u16,
    headers: []const u8 = "",
    body: []const u8 = "",
};

/// Transport boundary for the ACME protocol. The production implementation is
/// a thin wrapper over the DDNSync HTTP client; tests can provide a fake.
pub const Transport = struct {
    context: *anyopaque,
    request: *const fn (
        context: *anyopaque,
        allocator: Allocator,
        method: std.http.Method,
        url: []const u8,
        headers: []const std.http.Header,
        payload: ?[]const u8,
        allow_retry: bool,
    ) anyerror!HttpResponse,
};

pub const DirectoryMeta = struct {
    termsOfService: ?[]const u8 = null,
    website: ?[]const u8 = null,
    caaIdentities: ?[]const []const u8 = null,
    externalAccountRequired: ?bool = null,
    profiles: ?std.json.Value = null,
};

pub const Directory = struct {
    newNonce: []const u8 = "",
    newAccount: []const u8 = "",
    newOrder: []const u8 = "",
    revokeCert: ?[]const u8 = null,
    keyChange: ?[]const u8 = null,
    renewalInfo: ?[]const u8 = null,
    meta: ?DirectoryMeta = null,

    pub fn valid(self: *const Directory) bool {
        return self.newNonce.len > 0 and self.newAccount.len > 0 and self.newOrder.len > 0;
    }
};

pub const Problem = struct {
    type: ?[]const u8 = null,
    detail: ?[]const u8 = null,
    title: ?[]const u8 = null,
    status: ?u16 = null,
    subproblems: ?[]const Problem = null,
};

pub const Identifier = struct {
    type: []const u8,
    value: []const u8,
};

pub const Order = struct {
    status: []const u8,
    identifiers: []const Identifier,
    authorizations: []const []const u8,
    finalize: []const u8,
    certificate: ?[]const u8 = null,
    @"error": ?Problem = null,
    profile: ?[]const u8 = null,
};

pub const OrderResource = struct {
    url: []const u8,
    order: Order,
};

pub const Challenge = struct {
    type: []const u8,
    url: []const u8,
    status: []const u8,
    token: ?[]const u8 = null,
    @"error": ?Problem = null,
    validated: ?[]const u8 = null,
};

pub const Authorization = struct {
    identifier: Identifier,
    status: []const u8,
    challenges: []const Challenge,
    expires: ?[]const u8 = null,
    wildcard: ?bool = null,
};

pub const Eab = struct {
    kid: []const u8,
    hmac_key: []const u8,
};

pub const PollOptions = struct {
    max_attempts: usize = 60,
    initial_delay_ms: u64 = 1000,
    max_delay_ms: u64 = 10000,
};

const ProtectedKid = struct {
    alg: []const u8 = "ES256",
    nonce: []const u8,
    url: []const u8,
    kid: []const u8,
};

const ProtectedJwk = struct {
    alg: []const u8 = "ES256",
    nonce: []const u8,
    url: []const u8,
    jwk: crypto.Jwk,
};

const EabProtected = struct {
    alg: []const u8 = "HS256",
    kid: []const u8,
    url: []const u8,
};

const NewAccountRequest = struct {
    termsOfServiceAgreed: bool,
    contact: ?[]const []const u8 = null,
    externalAccountBinding: ?crypto.Jws = null,
};

const NewOrderRequest = struct {
    identifiers: []const Identifier,
    profile: ?[]const u8 = null,
};

const FinalizeRequest = struct {
    csr: []const u8,
};

const max_bad_nonce_attempts: usize = 3;
const bad_nonce_type = "urn:ietf:params:acme:error:badNonce";

pub const Client = struct {
    allocator: Allocator,
    io: Io,
    transport: Transport,
    directory_url: []const u8,
    key: crypto.P256Key,
    directory: Directory = .{},
    account_url: ?[]const u8 = null,
    nonce: ?[]const u8 = null,
    last_problem: ?Problem = null,
    last_http_status: ?u16 = null,

    pub fn init(
        allocator: Allocator,
        io: Io,
        transport: Transport,
        directory_url: []const u8,
        key: crypto.P256Key,
        account_url: ?[]const u8,
    ) Client {
        return .{
            .allocator = allocator,
            .io = io,
            .transport = transport,
            .directory_url = directory_url,
            .key = key,
            .account_url = account_url,
        };
    }

    pub fn setAccountUrl(self: *Client, url: ?[]const u8) void {
        self.account_url = url;
    }

    pub fn refreshDirectory(self: *Client) !void {
        self.last_problem = null;
        const response = try self.transport.request(
            self.transport.context,
            self.allocator,
            .GET,
            self.directory_url,
            &[_]std.http.Header{},
            null,
            true,
        );
        self.last_http_status = response.status;
        if (headerValue(response.headers, "Replay-Nonce")) |nonce| {
            self.nonce = nonce;
        }
        if (response.status < 200 or response.status >= 300) {
            self.setProblemFromBody(response.status, response.body);
            return error.AcmeProblem;
        }
        const directory = try parseJson(Directory, self.allocator, response.body);
        if (!directory.valid()) return error.InvalidDirectory;
        self.directory = directory;
    }

    fn ensureDirectory(self: *Client) !void {
        if (!self.directory.valid()) {
            try self.refreshDirectory();
        }
    }

    fn takeNonce(self: *Client) ![]const u8 {
        if (self.nonce) |nonce| {
            self.nonce = null;
            return nonce;
        }
        const response = try self.transport.request(
            self.transport.context,
            self.allocator,
            .HEAD,
            self.directory.newNonce,
            &[_]std.http.Header{},
            null,
            true,
        );
        self.last_http_status = response.status;
        if (response.status < 200 or response.status >= 300) {
            self.setProblemFromBody(response.status, response.body);
            return error.AcmeProblem;
        }
        const nonce = headerValue(response.headers, "Replay-Nonce") orelse return error.MissingNonce;
        self.last_problem = null;
        return nonce;
    }

    fn setProblemFromBody(self: *Client, status: u16, body: []const u8) void {
        self.last_http_status = status;
        self.last_problem = null;
        if (body.len == 0) {
            self.last_problem = .{ .status = status };
            return;
        }
        const parsed = parseJson(Problem, self.allocator, body) catch {
            const detail = self.allocator.dupe(u8, body) catch null;
            self.last_problem = .{ .status = status, .detail = detail };
            return;
        };
        var problem = parsed;
        if (problem.status == null) problem.status = status;
        self.last_problem = problem;
    }

    fn signedPost(
        self: *Client,
        url: []const u8,
        payload_json: ?[]const u8,
        use_jwk: bool,
        accept: ?[]const u8,
    ) !HttpResponse {
        var attempt: usize = 0;
        while (attempt < max_bad_nonce_attempts) : (attempt += 1) {
            const nonce = try self.takeNonce();
            const protected_json = if (use_jwk) blk: {
                const jwk = try self.key.jwk(self.allocator);
                const header = ProtectedJwk{ .nonce = nonce, .url = url, .jwk = jwk };
                break :blk try std.json.Stringify.valueAlloc(self.allocator, header, .{});
            } else blk: {
                const kid = self.account_url orelse return error.AccountRequired;
                const header = ProtectedKid{ .nonce = nonce, .url = url, .kid = kid };
                break :blk try std.json.Stringify.valueAlloc(self.allocator, header, .{});
            };
            const jws = try self.key.signJwsEs256(self.allocator, protected_json, payload_json);
            const jws_json = try std.json.Stringify.valueAlloc(self.allocator, jws, .{});

            var header_storage: [2]std.http.Header = undefined;
            header_storage[0] = .{ .name = "Content-Type", .value = "application/jose+json" };
            var header_count: usize = 1;
            if (accept) |value| {
                header_storage[header_count] = .{ .name = "Accept", .value = value };
                header_count += 1;
            }
            const response = try self.transport.request(
                self.transport.context,
                self.allocator,
                .POST,
                url,
                header_storage[0..header_count],
                jws_json,
                false,
            );
            self.last_http_status = response.status;
            if (headerValue(response.headers, "Replay-Nonce")) |new_nonce| {
                self.nonce = new_nonce;
            }
            if (response.status >= 200 and response.status < 300) {
                self.last_problem = null;
                return response;
            }
            self.setProblemFromBody(response.status, response.body);
            const is_bad_nonce = if (self.last_problem) |problem|
                if (problem.type) |problem_type| std.mem.eql(u8, problem_type, bad_nonce_type) else false
            else
                false;
            if (!is_bad_nonce) return error.AcmeProblem;
        }
        return error.AcmeProblem;
    }

    fn postAsGet(self: *Client, url: []const u8, accept: ?[]const u8) !HttpResponse {
        try self.ensureDirectory();
        return self.signedPost(url, null, false, accept);
    }

    pub fn ensureAccount(
        self: *Client,
        contact: ?[]const []const u8,
        eab: ?Eab,
        terms_of_service_agreed: bool,
    ) ![]const u8 {
        try self.ensureDirectory();
        if (self.account_url) |url| return url;

        if (self.directory.meta) |meta| {
            if ((meta.externalAccountRequired orelse false) and eab == null) {
                return error.ExternalAccountRequired;
            }
        }

        var binding: ?crypto.Jws = null;
        if (eab) |credentials| {
            const hmac_key = try der.decodeBase64Flexible(self.allocator, credentials.hmac_key);
            const jwk = try self.key.jwk(self.allocator);
            const jwk_json = try std.json.Stringify.valueAlloc(self.allocator, jwk, .{});
            const eab_header = EabProtected{ .kid = credentials.kid, .url = self.directory.newAccount };
            const eab_protected = try std.json.Stringify.valueAlloc(self.allocator, eab_header, .{});
            binding = try crypto.P256Key.signJwsHs256(
                self.allocator,
                hmac_key,
                eab_protected,
                jwk_json,
            );
        }

        const request = NewAccountRequest{
            .termsOfServiceAgreed = terms_of_service_agreed,
            .contact = contact,
            .externalAccountBinding = binding,
        };
        const payload = try std.json.Stringify.valueAlloc(
            self.allocator,
            request,
            .{ .emit_null_optional_fields = false },
        );
        const response = try self.signedPost(self.directory.newAccount, payload, true, null);
        const location = headerValue(response.headers, "Location") orelse return error.MissingLocation;
        self.account_url = location;
        return location;
    }

    pub fn newOrder(
        self: *Client,
        domains: []const []const u8,
        profile: ?[]const u8,
    ) !OrderResource {
        try self.ensureDirectory();
        if (self.account_url == null) return error.AccountRequired;
        if (domains.len == 0) return error.EmptyDomains;
        const identifiers = try self.allocator.alloc(Identifier, domains.len);
        for (domains, 0..) |domain, index| {
            if (domain.len == 0) return error.EmptyDomain;
            identifiers[index] = .{ .type = "dns", .value = domain };
        }
        const request = NewOrderRequest{ .identifiers = identifiers, .profile = profile };
        const payload = try std.json.Stringify.valueAlloc(
            self.allocator,
            request,
            .{ .emit_null_optional_fields = false },
        );
        const response = try self.signedPost(self.directory.newOrder, payload, false, null);
        const order_url = headerValue(response.headers, "Location") orelse return error.MissingLocation;
        const order = try parseJson(Order, self.allocator, response.body);
        return .{ .url = order_url, .order = order };
    }

    pub fn fetchAuthorization(self: *Client, authorization_url: []const u8) !Authorization {
        const response = try self.postAsGet(authorization_url, null);
        return parseJson(Authorization, self.allocator, response.body);
    }

    pub fn triggerChallenge(self: *Client, challenge_url: []const u8) !void {
        try self.ensureDirectory();
        _ = try self.signedPost(challenge_url, "{}", false, null);
    }

    pub fn pollAuthorization(
        self: *Client,
        authorization_url: []const u8,
        options: PollOptions,
    ) !Authorization {
        try self.ensureDirectory();
        var delay = options.initial_delay_ms;
        var attempt: usize = 0;
        while (attempt < options.max_attempts) : (attempt += 1) {
            const response = try self.postAsGet(authorization_url, null);
            const authorization = try parseJson(Authorization, self.allocator, response.body);
            if (std.mem.eql(u8, authorization.status, "valid")) {
                self.last_problem = null;
                return authorization;
            }
            if (std.mem.eql(u8, authorization.status, "pending")) {
                if (attempt + 1 >= options.max_attempts) break;
                var wait_ms = delay;
                if (retryAfterMs(response.headers)) |retry_ms| {
                    wait_ms = @max(wait_ms, retry_ms);
                }
                if (wait_ms > 0) {
                    try sleepMillis(self.io, wait_ms);
                }
                delay = @min(delay * 2, options.max_delay_ms);
                continue;
            }
            for (authorization.challenges) |challenge| {
                if (challenge.@"error") |problem| {
                    self.last_problem = problem;
                    break;
                }
            }
            return error.AuthorizationFailed;
        }
        return error.PollTimeout;
    }

    pub fn finalizeOrder(
        self: *Client,
        finalize_url: []const u8,
        csr_der: []const u8,
    ) !Order {
        const csr = try der.base64UrlEncode(self.allocator, csr_der);
        const request = FinalizeRequest{ .csr = csr };
        const payload = try std.json.Stringify.valueAlloc(self.allocator, request, .{});
        const response = try self.signedPost(finalize_url, payload, false, null);
        return parseJson(Order, self.allocator, response.body);
    }

    pub fn pollOrder(
        self: *Client,
        order_url: []const u8,
        options: PollOptions,
    ) !Order {
        try self.ensureDirectory();
        var delay = options.initial_delay_ms;
        var attempt: usize = 0;
        while (attempt < options.max_attempts) : (attempt += 1) {
            const response = try self.postAsGet(order_url, null);
            const order = try parseJson(Order, self.allocator, response.body);
            if (std.mem.eql(u8, order.status, "valid")) {
                self.last_problem = null;
                return order;
            }
            if (std.mem.eql(u8, order.status, "pending") or
                std.mem.eql(u8, order.status, "ready") or
                std.mem.eql(u8, order.status, "processing"))
            {
                if (attempt + 1 >= options.max_attempts) break;
                var wait_ms = delay;
                if (retryAfterMs(response.headers)) |retry_ms| {
                    wait_ms = @max(wait_ms, retry_ms);
                }
                if (wait_ms > 0) {
                    try sleepMillis(self.io, wait_ms);
                }
                delay = @min(delay * 2, options.max_delay_ms);
                continue;
            }
            if (order.@"error") |problem| {
                self.last_problem = problem;
            }
            return error.OrderFailed;
        }
        return error.PollTimeout;
    }

    pub fn downloadCertificate(
        self: *Client,
        certificate_url: []const u8,
    ) ![]const u8 {
        const response = try self.postAsGet(certificate_url, "application/pem-certificate-chain");
        return response.body;
    }
};

fn parseJson(comptime T: type, allocator: Allocator, body: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, allocator, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

fn headerValue(headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, headers, "\n");
    _ = lines.next();
    while (lines.next()) |raw_line| {
        const line = if (std.mem.endsWith(u8, raw_line, "\r"))
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const field_name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(field_name, name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

fn retryAfterMs(headers: []const u8) ?u64 {
    const value = headerValue(headers, "Retry-After") orelse return null;
    const seconds = std.fmt.parseInt(u64, std.mem.trim(u8, value, " \t"), 10) catch return null;
    if (seconds > std.math.maxInt(u64) / 1000) return null;
    return seconds * 1000;
}

fn sleepMillis(io: Io, milliseconds: u64) !void {
    const casted = std.math.cast(i64, milliseconds) orelse std.math.maxInt(i64);
    try Io.sleep(io, Io.Duration.fromMilliseconds(casted), .awake);
}

test "ACME response header parsing is case insensitive" {
    const headers = "HTTP/1.1 200 OK\r\nReplay-Nonce: abc123\r\nLocation: https://ca.example/acct/7\r\n\r\n";
    try std.testing.expectEqualStrings("abc123", headerValue(headers, "replay-nonce").?);
    try std.testing.expectEqualStrings("https://ca.example/acct/7", headerValue(headers, "Location").?);
    try std.testing.expect(headerValue(headers, "Missing") == null);
}

const test_directory_json =
    \\{"newNonce":"https://ca.example/nonce",
    \\ "newAccount":"https://ca.example/new-account",
    \\ "newOrder":"https://ca.example/new-order",
    \\ "meta":{"externalAccountRequired":true}}
;

const TestAccountJws = struct {
    protected: []const u8,
    payload: []const u8,
    signature: []const u8,
};

const TestAccountPayload = struct {
    termsOfServiceAgreed: bool,
    contact: ?[]const []const u8 = null,
    externalAccountBinding: ?TestAccountJws = null,
};

const TestAccountEabHeader = struct {
    alg: []const u8,
    kid: []const u8,
    url: []const u8,
};

const TestAccountTransport = struct {
    account_body: ?[]const u8 = null,

    fn request(
        context: *anyopaque,
        allocator: Allocator,
        method: std.http.Method,
        url: []const u8,
        headers: []const std.http.Header,
        payload: ?[]const u8,
        allow_retry: bool,
    ) anyerror!HttpResponse {
        _ = allocator;
        _ = method;
        _ = headers;
        _ = allow_retry;
        const self: *TestAccountTransport = @ptrCast(@alignCast(context));
        if (std.mem.eql(u8, url, "https://ca.example/directory")) {
            return .{ .status = 200, .body = test_directory_json };
        }
        if (std.mem.eql(u8, url, "https://ca.example/nonce")) {
            return .{ .status = 200, .headers = "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce\r\n" };
        }
        if (std.mem.eql(u8, url, "https://ca.example/new-account")) {
            self.account_body = payload;
            return .{
                .status = 201,
                .headers = "HTTP/1.1 201 Created\r\nLocation: https://ca.example/acct/1\r\n",
            };
        }
        return error.UnexpectedUrl;
    }
};

test "ACME account registration signs an EAB binding" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    const key = crypto.P256Key.generate(io);
    var transport_state = TestAccountTransport{};
    var client = Client.init(
        allocator,
        io,
        .{ .context = &transport_state, .request = TestAccountTransport.request },
        "https://ca.example/directory",
        key,
        null,
    );

    const hmac_key_b64 = try der.base64UrlEncode(allocator, "eab-secret");
    const account_url = try client.ensureAccount(
        null,
        .{ .kid = "kid-1", .hmac_key = hmac_key_b64 },
        true,
    );
    try std.testing.expectEqualStrings("https://ca.example/acct/1", account_url);

    const body = transport_state.account_body orelse return error.TestUnexpectedResult;
    const outer = try parseJson(TestAccountJws, allocator, body);
    const payload_json = try der.decodeBase64Flexible(allocator, outer.payload);
    const request = try parseJson(TestAccountPayload, allocator, payload_json);
    try std.testing.expect(request.termsOfServiceAgreed);

    const binding = request.externalAccountBinding orelse return error.TestUnexpectedResult;
    const header_json = try der.decodeBase64Flexible(allocator, binding.protected);
    const header = try parseJson(TestAccountEabHeader, allocator, header_json);
    try std.testing.expectEqualStrings("HS256", header.alg);
    try std.testing.expectEqualStrings("kid-1", header.kid);
    try std.testing.expectEqualStrings("https://ca.example/new-account", header.url);

    const binding_payload = try der.decodeBase64Flexible(allocator, binding.payload);
    const expected_jwk = try std.json.Stringify.valueAlloc(allocator, try key.jwk(allocator), .{});
    try std.testing.expectEqualStrings(expected_jwk, binding_payload);

    const hmac_key = try der.decodeBase64Flexible(allocator, hmac_key_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{
        binding.protected,
        binding.payload,
    });
    var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, signing_input, hmac_key);
    const expected_signature = try der.base64UrlEncode(allocator, &mac);
    try std.testing.expectEqualStrings(expected_signature, binding.signature);

    const protected_json = try der.decodeBase64Flexible(allocator, outer.protected);
    const protected_header = try parseJson(struct {
        alg: []const u8,
        nonce: []const u8,
        url: []const u8,
    }, allocator, protected_json);
    try std.testing.expectEqualStrings("ES256", protected_header.alg);
    try std.testing.expectEqualStrings("https://ca.example/new-account", protected_header.url);
}
