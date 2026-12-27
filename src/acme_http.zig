const std = @import("std");
const http = @import("http.zig");
const client = @import("acme/client.zig");

/// Adapts the DDNSync HTTP client to the ACME library's transport interface.
/// The owner of this struct must outlive every ACME client that uses it.
pub const StdHttp = struct {
    http_client: *std.http.Client,

    pub fn transport(self: *StdHttp) client.Transport {
        return .{
            .context = self,
            .request = request,
        };
    }

    fn request(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        method: std.http.Method,
        url: []const u8,
        headers: []const std.http.Header,
        payload: ?[]const u8,
        allow_retry: bool,
    ) anyerror!client.HttpResponse {
        const self: *StdHttp = @ptrCast(@alignCast(context));
        const response = if (allow_retry)
            try http.request(self.http_client, allocator, method, url, headers, payload)
        else
            try http.requestOnce(self.http_client, allocator, method, url, headers, payload);
        return .{
            .status = response.status,
            .headers = response.headers,
            .body = response.body,
        };
    }
};
