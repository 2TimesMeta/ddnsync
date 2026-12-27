const std = @import("std");
const Allocator = std.mem.Allocator;

pub const der = @import("acme/der.zig");
pub const crypto = @import("acme/crypto.zig");
pub const client = @import("acme/client.zig");
pub const certificate = @import("acme/certificate.zig");

pub const P256Key = crypto.P256Key;
pub const Client = client.Client;
pub const PollOptions = client.PollOptions;
pub const Eab = client.Eab;
pub const Problem = client.Problem;
pub const CertificateInfo = certificate.CertificateInfo;

pub const Dns01Solver = struct {
    context: *anyopaque,
    present: *const fn (
        context: *anyopaque,
        allocator: Allocator,
        fqdn: []const u8,
        value: []const u8,
    ) anyerror!void,
    cleanup: *const fn (
        context: *anyopaque,
        allocator: Allocator,
        fqdn: []const u8,
        value: []const u8,
    ) anyerror!void,
    /// Called after every TXT record has been presented and before any
    /// challenge is triggered. A DNS implementation can wait or verify
    /// propagation here without the ACME layer knowing provider details.
    ready: ?*const fn (
        context: *anyopaque,
        allocator: Allocator,
    ) anyerror!void = null,
};

pub const IssueOptions = struct {
    profile: ?[]const u8 = null,
    contact: ?[]const []const u8 = null,
    eab: ?Eab = null,
    terms_of_service_agreed: bool = false,
    poll: PollOptions = .{},
};

pub const IssueResult = struct {
    account_url: []const u8,
    order_url: []const u8,
    certificate_pem: []const u8,
    private_key_pem: []const u8,
    csr_der: []const u8,
    certificate_info: CertificateInfo,
    cleanup_error: ?anyerror = null,
};

const PendingChallenge = struct {
    authorization_url: []const u8,
    challenge_url: []const u8,
    fqdn: []const u8,
    value: []const u8,
};

fn stripWildcard(domain: []const u8) []const u8 {
    var result = domain;
    if (std.mem.startsWith(u8, result, "*.")) result = result[2..];
    if (std.mem.endsWith(u8, result, ".")) result = result[0 .. result.len - 1];
    return result;
}

fn validateDomains(domains: []const []const u8) !void {
    if (domains.len == 0) return error.EmptyDomains;
    for (domains, 0..) |domain, index| {
        if (domain.len == 0) return error.EmptyDomain;
        for (domains[0..index]) |previous| {
            if (std.mem.eql(u8, previous, domain)) return error.DuplicateDomain;
        }
    }
}

fn cleanupPresented(
    allocator: Allocator,
    solver: Dns01Solver,
    challenges: []const PendingChallenge,
) ?anyerror {
    var first_error: ?anyerror = null;
    var index = challenges.len;
    while (index > 0) {
        index -= 1;
        const challenge = challenges[index];
        solver.cleanup(solver.context, allocator, challenge.fqdn, challenge.value) catch |err| {
            if (first_error == null) first_error = err;
        };
    }
    return first_error;
}

/// Issue a DNS-01 certificate. TXT records are presented before any validation
/// is requested and removed after all authorizations are valid. Callers that
/// see `cleanup_error != null` should retry cleanup and log the failure.
pub fn issueDns01(
    acme: *Client,
    domains: []const []const u8,
    options: IssueOptions,
    solver: Dns01Solver,
) !IssueResult {
    try validateDomains(domains);
    const allocator = acme.allocator;
    const account_url = try acme.ensureAccount(
        options.contact,
        options.eab,
        options.terms_of_service_agreed,
    );

    const order_resource = try acme.newOrder(domains, options.profile);
    var pending: std.ArrayList(PendingChallenge) = .empty;
    defer pending.deinit(allocator);

    for (order_resource.order.authorizations) |authorization_url| {
        const authorization = try acme.fetchAuthorization(authorization_url);
        if (std.mem.eql(u8, authorization.status, "valid")) continue;
        if (!std.mem.eql(u8, authorization.status, "pending")) {
            return error.AuthorizationFailed;
        }
        var selected: ?client.Challenge = null;
        for (authorization.challenges) |challenge| {
            if (std.mem.eql(u8, challenge.type, "dns-01")) {
                selected = challenge;
                break;
            }
        }
        const challenge = selected orelse return error.NoDns01Challenge;
        if (!std.mem.eql(u8, challenge.status, "pending")) {
            return error.UnexpectedChallengeStatus;
        }
        const token = challenge.token orelse return error.MissingChallengeToken;
        const base_domain = stripWildcard(authorization.identifier.value);
        if (base_domain.len == 0) return error.InvalidIdentifier;
        const fqdn = try std.fmt.allocPrint(allocator, "_acme-challenge.{s}", .{base_domain});
        const value = try acme.key.dns01Value(allocator, token);
        try pending.append(allocator, .{
            .authorization_url = authorization_url,
            .challenge_url = challenge.url,
            .fqdn = fqdn,
            .value = value,
        });
    }

    var presented_count: usize = 0;
    for (pending.items) |challenge| {
        presented_count += 1;
        solver.present(solver.context, allocator, challenge.fqdn, challenge.value) catch |err| {
            _ = cleanupPresented(allocator, solver, pending.items[0..presented_count]);
            return err;
        };
    }
    if (solver.ready) |ready| {
        ready(solver.context, allocator) catch |err| {
            _ = cleanupPresented(allocator, solver, pending.items);
            return err;
        };
    }
    for (pending.items) |challenge| {
        acme.triggerChallenge(challenge.challenge_url) catch |err| {
            _ = cleanupPresented(allocator, solver, pending.items);
            return err;
        };
    }
    for (pending.items) |challenge| {
        _ = acme.pollAuthorization(challenge.authorization_url, options.poll) catch |err| {
            _ = cleanupPresented(allocator, solver, pending.items);
            return err;
        };
    }
    const cleanup_error = cleanupPresented(allocator, solver, pending.items);

    const certificate_key = P256Key.generate(acme.io);
    const private_key_pem = try certificate_key.privateKeyPem(allocator);
    const csr_der = try certificate_key.createCsrDer(allocator, domains);

    var final_order = try acme.finalizeOrder(order_resource.order.finalize, csr_der);
    if (!std.mem.eql(u8, final_order.status, "valid")) {
        final_order = try acme.pollOrder(order_resource.url, options.poll);
    }
    const certificate_url = final_order.certificate orelse return error.MissingCertificateUrl;
    const certificate_pem = try acme.downloadCertificate(certificate_url);
    const info = try certificate.leafInfoFromPem(allocator, certificate_pem);

    return .{
        .account_url = account_url,
        .order_url = order_resource.url,
        .certificate_pem = certificate_pem,
        .private_key_pem = private_key_pem,
        .csr_der = csr_der,
        .certificate_info = info,
        .cleanup_error = cleanup_error,
    };
}

test "strip wildcard markers" {
    try std.testing.expectEqualStrings("example.com", stripWildcard("*.example.com"));
    try std.testing.expectEqualStrings("example.com", stripWildcard("example.com"));
    try std.testing.expectEqualStrings("example.com", stripWildcard("*.example.com."));
}

test "duplicate domains are rejected" {
    try std.testing.expectError(error.DuplicateDomain, validateDomains(&.{ "a.example.com", "a.example.com" }));
    try std.testing.expectError(error.EmptyDomains, validateDomains(&.{}));
}
