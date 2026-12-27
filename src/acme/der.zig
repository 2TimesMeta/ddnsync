const std = @import("std");
const Allocator = std.mem.Allocator;

pub const EncodingError = error{InvalidDer};

pub const tag_sequence: u8 = 0x30;
pub const tag_set: u8 = 0x31;
pub const tag_integer: u8 = 0x02;
pub const tag_bit_string: u8 = 0x03;
pub const tag_octet_string: u8 = 0x04;
pub const tag_oid: u8 = 0x06;
pub const tag_utf8_string: u8 = 0x0c;
pub const tag_ia5_string: u8 = 0x16;

fn encodeLength(len: usize, dest: *[9]u8) usize {
    if (len < 0x80) {
        dest[0] = @intCast(len);
        return 1;
    }

    var tmp: [8]u8 = undefined;
    var n: usize = 0;
    var value = len;
    while (value > 0) : (value >>= 8) {
        tmp[n] = @truncate(value);
        n += 1;
    }
    dest[0] = @intCast(0x80 | n);
    for (0..n) |i| {
        dest[1 + i] = tmp[n - 1 - i];
    }
    return 1 + n;
}

pub fn raw(allocator: Allocator, tag: u8, content: []const u8) ![]u8 {
    var len_buf: [9]u8 = undefined;
    const len_len = encodeLength(content.len, &len_buf);
    const out = try allocator.alloc(u8, 1 + len_len + content.len);
    out[0] = tag;
    @memcpy(out[1 .. 1 + len_len], len_buf[0..len_len]);
    @memcpy(out[1 + len_len ..], content);
    return out;
}

fn concat(allocator: Allocator, items: []const []const u8) ![]u8 {
    var total: usize = 0;
    for (items) |item| total += item.len;
    const out = try allocator.alloc(u8, total);
    var index: usize = 0;
    for (items) |item| {
        @memcpy(out[index .. index + item.len], item);
        index += item.len;
    }
    return out;
}

fn wrapItems(allocator: Allocator, tag: u8, items: []const []const u8) ![]u8 {
    const content = try concat(allocator, items);
    defer allocator.free(content);
    return raw(allocator, tag, content);
}

pub fn sequence(allocator: Allocator, items: []const []const u8) ![]u8 {
    return wrapItems(allocator, tag_sequence, items);
}

pub fn setOf(allocator: Allocator, items: []const []const u8) ![]u8 {
    return wrapItems(allocator, tag_set, items);
}

pub fn sequenceRaw(allocator: Allocator, content: []const u8) ![]u8 {
    return raw(allocator, tag_sequence, content);
}

pub fn integerSmall(allocator: Allocator, value: u64) ![]u8 {
    var buf: [9]u8 = undefined;
    var index: usize = buf.len;
    var remaining = value;
    if (remaining == 0) {
        index -= 1;
        buf[index] = 0;
    } else {
        while (remaining > 0) : (remaining >>= 8) {
            index -= 1;
            buf[index] = @truncate(remaining);
        }
        if ((buf[index] & 0x80) != 0) {
            index -= 1;
            buf[index] = 0;
        }
    }
    return raw(allocator, tag_integer, buf[index..]);
}

fn appendBase128(list: *std.ArrayList(u8), allocator: Allocator, value: u32) !void {
    var tmp: [5]u8 = undefined;
    var count: usize = 0;
    var remaining = value;
    tmp[count] = @intCast(remaining & 0x7f);
    count += 1;
    remaining >>= 7;
    while (remaining > 0) : (remaining >>= 7) {
        tmp[count] = @intCast(0x80 | (remaining & 0x7f));
        count += 1;
    }
    var i = count;
    while (i > 0) {
        i -= 1;
        try list.append(allocator, tmp[i]);
    }
}

pub fn oid(allocator: Allocator, arcs: []const u32) ![]u8 {
    if (arcs.len < 2 or arcs[0] > 2) return error.InvalidOid;
    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(allocator);
    try appendBase128(&content, allocator, arcs[0] * 40 + arcs[1]);
    for (arcs[2..]) |arc| {
        try appendBase128(&content, allocator, arc);
    }
    return raw(allocator, tag_oid, content.items);
}

pub fn octetString(allocator: Allocator, content: []const u8) ![]u8 {
    return raw(allocator, tag_octet_string, content);
}

pub fn bitString(allocator: Allocator, bytes: []const u8) ![]u8 {
    const content = try allocator.alloc(u8, 1 + bytes.len);
    defer allocator.free(content);
    content[0] = 0;
    @memcpy(content[1..], bytes);
    return raw(allocator, tag_bit_string, content);
}

pub fn utf8String(allocator: Allocator, text: []const u8) ![]u8 {
    return raw(allocator, tag_utf8_string, text);
}

pub fn ia5String(allocator: Allocator, text: []const u8) ![]u8 {
    return raw(allocator, tag_ia5_string, text);
}

pub fn context(allocator: Allocator, number: u5, constructed: bool, content: []const u8) ![]u8 {
    const base: u8 = if (constructed) 0xa0 else 0x80;
    return raw(allocator, base | @as(u8, @intCast(number)), content);
}

pub fn base64UrlEncode(allocator: Allocator, input: []const u8) ![]u8 {
    const size = std.base64.url_safe_no_pad.Encoder.calcSize(input.len);
    const out = try allocator.alloc(u8, size);
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, input);
    return out;
}

pub fn base64UrlDecode(allocator: Allocator, text: []const u8) ![]u8 {
    const size = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(text);
    const out = try allocator.alloc(u8, size);
    try std.base64.url_safe_no_pad.Decoder.decode(out, text);
    return out;
}

/// Decode base64url or standard base64, with or without padding, and ignoring
/// whitespace. EAB HMAC keys are conventionally base64, while ACME fields are
/// base64url; accepting both keeps CA configuration predictable.
pub fn decodeBase64Flexible(allocator: Allocator, text: []const u8) ![]u8 {
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(allocator);
    var url_safe = false;
    for (text) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n' or ch == '=') continue;
        if (ch == '-' or ch == '_') url_safe = true;
        try clean.append(allocator, ch);
    }
    const decoder = if (url_safe) std.base64.url_safe_no_pad.Decoder else std.base64.standard_no_pad.Decoder;
    const size = try decoder.calcSizeForSlice(clean.items);
    const out = try allocator.alloc(u8, size);
    try decoder.decode(out, clean.items);
    return out;
}

pub fn pemEncode(allocator: Allocator, label: []const u8, der_bytes: []const u8) ![]u8 {
    const encoded_len = std.base64.standard.Encoder.calcSize(der_bytes.len);
    const encoded = try allocator.alloc(u8, encoded_len);
    defer allocator.free(encoded);
    _ = std.base64.standard.Encoder.encode(encoded, der_bytes);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, "-----BEGIN ");
    try out.appendSlice(allocator, label);
    try out.appendSlice(allocator, "-----\n");
    var index: usize = 0;
    while (index < encoded.len) {
        const end = @min(index + 64, encoded.len);
        try out.appendSlice(allocator, encoded[index..end]);
        try out.append(allocator, '\n');
        index = end;
    }
    try out.appendSlice(allocator, "-----END ");
    try out.appendSlice(allocator, label);
    try out.appendSlice(allocator, "-----\n");
    return out.toOwnedSlice(allocator);
}

pub fn pemDecode(allocator: Allocator, pem: []const u8, label: []const u8) ![]u8 {
    const begin_marker = try std.fmt.allocPrint(allocator, "-----BEGIN {s}-----", .{label});
    defer allocator.free(begin_marker);
    const end_marker = try std.fmt.allocPrint(allocator, "-----END {s}-----", .{label});
    defer allocator.free(end_marker);

    const begin_index = std.mem.indexOf(u8, pem, begin_marker) orelse return error.InvalidPem;
    const content_start = begin_index + begin_marker.len;
    const relative_end = std.mem.indexOf(u8, pem[content_start..], end_marker) orelse return error.InvalidPem;
    const content = pem[content_start .. content_start + relative_end];

    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(allocator);
    for (content) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') continue;
        try clean.append(allocator, ch);
    }
    const size = try std.base64.standard.Decoder.calcSizeForSlice(clean.items);
    const out = try allocator.alloc(u8, size);
    try std.base64.standard.Decoder.decode(out, clean.items);
    return out;
}

pub const Tlv = struct {
    tag: u8,
    content: []const u8,
};

pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn read(self: *Reader) EncodingError!Tlv {
        if (self.pos + 2 > self.data.len) return error.InvalidDer;
        const tag = self.data[self.pos];
        if ((tag & 0x1f) == 0x1f) return error.InvalidDer;
        self.pos += 1;
        var len: usize = self.data[self.pos];
        self.pos += 1;
        if ((len & 0x80) != 0) {
            const count = len & 0x7f;
            if (count == 0 or count > @sizeOf(usize) or self.pos + count > self.data.len) return error.InvalidDer;
            len = 0;
            for (self.data[self.pos .. self.pos + count]) |byte| {
                len = (len << 8) | byte;
            }
            self.pos += count;
        }
        if (len > self.data.len - self.pos) return error.InvalidDer;
        const content = self.data[self.pos .. self.pos + len];
        self.pos += len;
        return .{ .tag = tag, .content = content };
    }

    pub fn child(self: *const Reader, tlv: Tlv) Reader {
        _ = self;
        return .{ .data = tlv.content };
    }

    pub fn done(self: *const Reader) bool {
        return self.pos == self.data.len;
    }
};

test "base64url roundtrip" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const encoded = try base64UrlEncode(allocator, "subject?_test");
    try std.testing.expectEqualStrings("c3ViamVjdD9fdGVzdA", encoded);
    const decoded = try base64UrlDecode(allocator, encoded);
    try std.testing.expectEqualStrings("subject?_test", decoded);
}

test "base64 flexible accepts EAB key encodings" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const standard = try decodeBase64Flexible(allocator, "Zm9v+2Jhcg==");
    const url = try decodeBase64Flexible(allocator, "Zm9v-2Jhcg");
    try std.testing.expectEqualSlices(u8, standard, url);
}

test "der integer and oid encoding" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x01, 0x00 }, try integerSmall(allocator, 0));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x02, 0x00, 0x80 }, try integerSmall(allocator, 128));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x02, 0x01, 0x00 }, try integerSmall(allocator, 256));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x06, 0x03, 0x55, 0x04, 0x03 }, try oid(allocator, &.{ 2, 5, 4, 3 }));
}

test "pem roundtrip" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const input = "\x30\x82\x00\x01\x00";
    const pem = try pemEncode(allocator, "TEST DATA", input);
    const decoded = try pemDecode(allocator, pem, "TEST DATA");
    try std.testing.expectEqualSlices(u8, input, decoded);
}
