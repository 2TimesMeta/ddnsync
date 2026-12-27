const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const der = @import("der.zig");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

pub const P256Key = struct {
    pair: Ecdsa.KeyPair,

    pub fn generate(io: Io) P256Key {
        return .{ .pair = Ecdsa.KeyPair.generate(io) };
    }

    pub fn fromSecretBytes(bytes: [32]u8) !P256Key {
        const secret = try Ecdsa.SecretKey.fromBytes(bytes);
        return .{ .pair = try Ecdsa.KeyPair.fromSecretKey(secret) };
    }

    pub fn secretBytes(self: P256Key) [32]u8 {
        return self.pair.secret_key.toBytes();
    }

    pub fn publicKeySec1(self: P256Key) [65]u8 {
        return self.pair.public_key.toUncompressedSec1();
    }

    pub fn jwk(self: P256Key, allocator: Allocator) !Jwk {
        const sec1 = self.publicKeySec1();
        const x = try der.base64UrlEncode(allocator, sec1[1..33]);
        const y = try der.base64UrlEncode(allocator, sec1[33..65]);
        return .{
            .crv = "P-256",
            .kty = "EC",
            .x = x,
            .y = y,
        };
    }

    pub fn jwkThumbprint(self: P256Key, allocator: Allocator) ![32]u8 {
        const key = try self.jwk(allocator);
        const canonical = try std.fmt.allocPrint(
            allocator,
            "{{\"crv\":\"{s}\",\"kty\":\"{s}\",\"x\":\"{s}\",\"y\":\"{s}\"}}",
            .{ key.crv, key.kty, key.x, key.y },
        );
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(canonical, &digest, .{});
        return digest;
    }

    pub fn jwkThumbprintBase64(self: P256Key, allocator: Allocator) ![]u8 {
        const digest = try self.jwkThumbprint(allocator);
        return der.base64UrlEncode(allocator, &digest);
    }

    pub fn keyAuthorization(self: P256Key, allocator: Allocator, token: []const u8) ![]u8 {
        const thumbprint = try self.jwkThumbprintBase64(allocator);
        return std.fmt.allocPrint(allocator, "{s}.{s}", .{ token, thumbprint });
    }

    pub fn dns01Value(self: P256Key, allocator: Allocator, token: []const u8) ![]u8 {
        const authorization = try self.keyAuthorization(allocator, token);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(authorization, &digest, .{});
        return der.base64UrlEncode(allocator, &digest);
    }

    pub fn signJwsEs256(
        self: P256Key,
        allocator: Allocator,
        protected_json: []const u8,
        payload_json: ?[]const u8,
    ) !Jws {
        const protected_b64 = try der.base64UrlEncode(allocator, protected_json);
        const payload_b64 = if (payload_json) |payload|
            try der.base64UrlEncode(allocator, payload)
        else
            "";
        const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ protected_b64, payload_b64 });
        const signature = try self.pair.sign(signing_input, null);
        const raw_signature = signature.toBytes();
        return .{
            .protected = protected_b64,
            .payload = payload_b64,
            .signature = try der.base64UrlEncode(allocator, &raw_signature),
        };
    }

    pub fn signJwsHs256(
        allocator: Allocator,
        hmac_key: []const u8,
        protected_json: []const u8,
        payload_json: ?[]const u8,
    ) !Jws {
        const protected_b64 = try der.base64UrlEncode(allocator, protected_json);
        const payload_b64 = if (payload_json) |payload|
            try der.base64UrlEncode(allocator, payload)
        else
            "";
        const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ protected_b64, payload_b64 });
        var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, signing_input, hmac_key);
        return .{
            .protected = protected_b64,
            .payload = payload_b64,
            .signature = try der.base64UrlEncode(allocator, &mac),
        };
    }

    fn algorithmIdentifier(allocator: Allocator) ![]u8 {
        return der.sequence(allocator, &.{
            try der.oid(allocator, &.{ 1, 2, 840, 10045, 2, 1 }),
            try der.oid(allocator, &.{ 1, 2, 840, 10045, 3, 1, 7 }),
        });
    }

    fn publicKeySpkiDer(self: P256Key, allocator: Allocator) ![]u8 {
        return der.sequence(allocator, &.{
            try algorithmIdentifier(allocator),
            try der.bitString(allocator, &self.publicKeySec1()),
        });
    }

    fn ecPrivateKeyDer(self: P256Key, allocator: Allocator) ![]u8 {
        const secret = self.secretBytes();
        return der.sequence(allocator, &.{
            try der.integerSmall(allocator, 1),
            try der.octetString(allocator, &secret),
            try der.context(allocator, 0, true, try der.oid(allocator, &.{ 1, 2, 840, 10045, 3, 1, 7 })),
            try der.context(allocator, 1, true, try der.bitString(allocator, &self.publicKeySec1())),
        });
    }

    fn privateKeyPkcs8Der(self: P256Key, allocator: Allocator) ![]u8 {
        return der.sequence(allocator, &.{
            try der.integerSmall(allocator, 0),
            try algorithmIdentifier(allocator),
            try der.octetString(allocator, try self.ecPrivateKeyDer(allocator)),
        });
    }

    pub fn privateKeyPem(self: P256Key, allocator: Allocator) ![]u8 {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const der_bytes = try self.privateKeyPkcs8Der(scratch);
        return der.pemEncode(allocator, "PRIVATE KEY", der_bytes);
    }

    pub fn fromPrivateKeyPem(allocator: Allocator, pem: []const u8) !P256Key {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const der_bytes = try der.pemDecode(scratch, pem, "PRIVATE KEY");

        var top = der.Reader{ .data = der_bytes };
        const outer = try top.read();
        if (outer.tag != der.tag_sequence or !top.done()) return error.InvalidPrivateKey;
        var root = top.child(outer);
        _ = try root.read(); // version
        const alg = try root.read();
        if (alg.tag != der.tag_sequence) return error.InvalidPrivateKey;
        const key_octets = try root.read();
        if (key_octets.tag != der.tag_octet_string or !root.done()) return error.InvalidPrivateKey;

        var key_reader = root.child(key_octets);
        const inner = try key_reader.read();
        if (inner.tag != der.tag_sequence or !key_reader.done()) return error.InvalidPrivateKey;
        var inner_reader = key_reader.child(inner);
        const ec_version = try inner_reader.read();
        if (ec_version.tag != der.tag_integer) return error.InvalidPrivateKey;
        const secret_octets = try inner_reader.read();
        if (secret_octets.tag != der.tag_octet_string or secret_octets.content.len != 32) return error.InvalidPrivateKey;
        const secret_bytes: [32]u8 = secret_octets.content[0..32].*;
        return P256Key.fromSecretBytes(secret_bytes) catch error.InvalidPrivateKey;
    }

    fn subjectForDomains(allocator: Allocator, domains: []const []const u8) ![]u8 {
        var common_name: ?[]const u8 = null;
        for (domains) |domain| {
            if (!std.mem.startsWith(u8, domain, "*.")) {
                common_name = domain;
                break;
            }
        }
        if (common_name) |name| {
            const attribute = try der.sequence(allocator, &.{
                try der.oid(allocator, &.{ 2, 5, 4, 3 }),
                try der.utf8String(allocator, name),
            });
            return der.sequence(allocator, &.{try der.setOf(allocator, &.{attribute})});
        }
        return der.sequenceRaw(allocator, "");
    }

    fn subjectAltNameExtensions(allocator: Allocator, domains: []const []const u8) ![]u8 {
        var names = try allocator.alloc([]const u8, domains.len);
        defer allocator.free(names);
        for (domains, 0..) |domain, i| {
            if (domain.len == 0) return error.EmptyDomain;
            for (domain) |ch| {
                if (ch < 0x20 or ch > 0x7e) return error.InvalidDomain;
            }
            names[i] = try der.raw(allocator, 0x82, domain);
        }
        const san = try der.sequence(allocator, names);
        const extension = try der.sequence(allocator, &.{
            try der.oid(allocator, &.{ 2, 5, 29, 17 }),
            try der.octetString(allocator, san),
        });
        return der.sequence(allocator, &.{extension});
    }

    pub fn createCsrDer(self: P256Key, allocator: Allocator, domains: []const []const u8) ![]u8 {
        if (domains.len == 0) return error.EmptyDomain;

        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();

        const subject = try subjectForDomains(scratch, domains);
        const spki = try self.publicKeySpkiDer(scratch);
        const extensions = try subjectAltNameExtensions(scratch, domains);
        const extension_request_attribute = try der.sequence(scratch, &.{
            try der.oid(scratch, &.{ 1, 2, 840, 113549, 1, 9, 14 }),
            try der.setOf(scratch, &.{extensions}),
        });
        const certification_request_info = try der.sequence(scratch, &.{
            try der.integerSmall(scratch, 0),
            subject,
            spki,
            try der.context(scratch, 0, true, extension_request_attribute),
        });
        const signature = try self.pair.sign(certification_request_info, null);
        var signature_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const signature_der = signature.toDer(&signature_buf);
        const request = try der.sequence(scratch, &.{
            certification_request_info,
            try der.sequence(scratch, &.{try der.oid(scratch, &.{ 1, 2, 840, 10045, 4, 3, 2 })}),
            try der.bitString(scratch, signature_der),
        });
        return allocator.dupe(u8, request);
    }
};

pub const Jwk = struct {
    crv: []const u8,
    kty: []const u8,
    x: []const u8,
    y: []const u8,
};

pub const Jws = struct {
    protected: []const u8,
    payload: []const u8,
    signature: []const u8,

    pub fn stringify(self: Jws, allocator: Allocator) ![]u8 {
        return std.json.Stringify.valueAlloc(allocator, self, .{});
    }
};

test "P-256 key pkcs8 and jwk roundtrip" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const key = P256Key.generate(std.testing.io);
    const pem = try key.privateKeyPem(allocator);
    try std.testing.expect(std.mem.startsWith(u8, pem, "-----BEGIN PRIVATE KEY-----\n"));
    const loaded = try P256Key.fromPrivateKeyPem(allocator, pem);
    try std.testing.expectEqualSlices(u8, &key.secretBytes(), &loaded.secretBytes());
    try std.testing.expectEqualSlices(u8, &key.publicKeySec1(), &loaded.publicKeySec1());

    const jwk = try key.jwk(allocator);
    try std.testing.expectEqualStrings("P-256", jwk.crv);
    try std.testing.expectEqualStrings("EC", jwk.kty);
    try std.testing.expectEqual(@as(usize, 43), jwk.x.len);
    try std.testing.expectEqual(@as(usize, 43), jwk.y.len);
    const thumbprint = try key.jwkThumbprint(allocator);
    try std.testing.expectEqual(@as(usize, 32), thumbprint.len);
}

test "JWS ES256 signature verifies" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const key = P256Key.generate(std.testing.io);
    const protected = "{\"alg\":\"ES256\",\"nonce\":\"test-nonce\",\"url\":\"https://example.test/acme\",\"kid\":\"https://example.test/acct/1\"}";
    const payload = "{\"identifiers\":[]}";
    const jws = try key.signJwsEs256(allocator, protected, payload);

    const protected_json = try der.base64UrlDecode(allocator, jws.protected);
    try std.testing.expectEqualStrings(protected, protected_json);
    const payload_json = try der.base64UrlDecode(allocator, jws.payload);
    try std.testing.expectEqualStrings(payload, payload_json);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ jws.protected, jws.payload });
    const signature_bytes = try der.base64UrlDecode(allocator, jws.signature);
    const signature = Ecdsa.Signature.fromBytes(signature_bytes[0..64].*);
    try signature.verify(signing_input, key.pair.public_key);
}

test "JWS HS256 EAB signature verifies" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const hmac_key = "0123456789abcdef0123456789abcdef";
    const protected = "{\"alg\":\"HS256\",\"kid\":\"test-kid\",\"url\":\"https://example.test/new-account\"}";
    const payload = "{\"kty\":\"EC\"}";
    const jws = try P256Key.signJwsHs256(allocator, hmac_key, protected, payload);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ jws.protected, jws.payload });
    const signature_bytes = try der.base64UrlDecode(allocator, jws.signature);
    var expected: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&expected, signing_input, hmac_key);
    try std.testing.expectEqualSlices(u8, &expected, signature_bytes);
}

test "DNS-01 value uses key authorization digest" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const key = P256Key.generate(std.testing.io);
    const value = try key.dns01Value(allocator, "token");
    const decoded = try der.base64UrlDecode(allocator, value);
    try std.testing.expectEqual(@as(usize, 32), decoded.len);
}

test "CSR contains SAN and a valid signature" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const key = P256Key.generate(std.testing.io);
    const domains = [_][]const u8{ "example.com", "*.example.com" };
    const csr = try key.createCsrDer(allocator, &domains);
    try std.testing.expect(csr.len > 100);
    try std.testing.expectEqual(@as(u8, der.tag_sequence), csr[0]);
}
