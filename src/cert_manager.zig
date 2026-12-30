const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const config = @import("config.zig");
const cert_ca = @import("cert_ca.zig");
const acme = @import("acme.zig");
const acme_http = @import("acme_http.zig");
const dns_txt = @import("dns_txt.zig");
const dns_txt_providers = @import("dns_txt_providers.zig");
const util = @import("util.zig");
const error_text = @import("error_text.zig");
const Logger = @import("logger.zig").Logger;

pub const default_propagation_delay_secs: u64 = 60;
pub const failure_retry_secs: i64 = 6 * 3600;
pub const max_renew_window_secs: i64 = 30 * 24 * 3600;

const max_state_size = 4 << 20;
const max_key_size = 64 << 10;
const private_mode = Io.File.Permissions.fromMode(0o600);
const public_mode = Io.File.Permissions.fromMode(0o644);
const private_dir_mode = Io.File.Permissions.fromMode(0o700);
const public_dir_mode = Io.File.Permissions.fromMode(0o755);

pub const ExecuteOptions = struct {
    propagation_delay_secs: u64 = default_propagation_delay_secs,
    /// Test seam for exercising the complete certificate flow without a real
    /// DNS provider account. Production callers leave this null.
    txt_ops_override: ?*const dns_txt.TxtOps = null,
};

pub const CertificateMeta = struct {
    task_id: []const u8 = "",
    domains: []const []const u8 = &.{},
    ca: []const u8 = "",
    directory_url: []const u8 = "",
    profile: []const u8 = "",
    not_before: i64 = 0,
    not_after: i64 = 0,
    fingerprint_sha256: []const u8 = "",
    issued_at: i64 = 0,
    account_url: []const u8 = "",
};

pub const TaskOutcome = struct {
    success: bool = false,
    error_code: []const u8 = "",
    message: []const u8 = "",
    info: ?acme.CertificateInfo = null,
    account_url: []const u8 = "",
};

pub const Inspection = struct {
    meta: ?CertificateMeta = null,
    info: ?acme.CertificateInfo = null,
    needs_issue: bool = true,
    reason: []const u8 = "",
    due_at: i64 = 0,
};

pub const TaskStatus = struct {
    id: []const u8 = "",
    state: []const u8 = "idle",
    message: []const u8 = "",
    error_code: []const u8 = "",
    last_attempt_at: i64 = 0,
    last_success_at: i64 = 0,
    last_checked_at: i64 = 0,
    not_before: i64 = 0,
    not_after: i64 = 0,
    fingerprint_sha256: []const u8 = "",
    domains: []const []const u8 = &.{},
    directory_url: []const u8 = "",
    output_dir: []const u8 = "",
    fullchain_path: []const u8 = "",
    privkey_path: []const u8 = "",
    cert_path: []const u8 = "",
    chain_path: []const u8 = "",
    updated_at: i64 = 0,
};

pub const StatusFile = struct {
    updated_at: i64 = 0,
    tasks: []TaskStatus = &.{},

    pub fn find(self: *StatusFile, id: []const u8) ?*TaskStatus {
        for (self.tasks) |*entry| {
            if (std.mem.eql(u8, entry.id, id)) return entry;
        }
        return null;
    }
};

const AccountFile = struct {
    directory_url: []const u8 = "",
    account_url: []const u8 = "",
    email: []const u8 = "",
    created_at: i64 = 0,
};

const SolverRecord = struct {
    fqdn: []const u8,
    value: []const u8,
};

const SolverState = struct {
    ops: *const dns_txt.TxtOps,
    txt_context: dns_txt.TxtContext,
    io: Io,
    logger: ?*Logger,
    propagation_delay_secs: u64 = default_propagation_delay_secs,
    records: std.ArrayList(SolverRecord) = .empty,
};

const IssueSuccess = struct {
    info: acme.CertificateInfo,
    account_url: []const u8,
    warning: []const u8 = "",
};

fn configBaseDir(config_path: []const u8) []const u8 {
    const dir = std.fs.path.dirname(config_path) orelse return ".";
    if (dir.len == 0) return ".";
    return dir;
}

fn join(allocator: Allocator, parts: []const []const u8) ![]u8 {
    return std.fs.path.join(allocator, parts);
}

pub fn acmeRoot(allocator: Allocator, config_path: []const u8) ![]u8 {
    return join(allocator, &.{ configBaseDir(config_path), "acme" });
}

pub fn accountsRoot(allocator: Allocator, config_path: []const u8) ![]u8 {
    return join(allocator, &.{ configBaseDir(config_path), "acme", "accounts" });
}

pub fn certificatesRoot(allocator: Allocator, config_path: []const u8) ![]u8 {
    return join(allocator, &.{ configBaseDir(config_path), "certificates" });
}

pub fn primaryCertificateDomain(task: *const config.CertificateTask) ![]const u8 {
    if (task.domains.len == 0 or task.domains[0].len == 0) return error.MissingCertificateDomains;
    return task.domains[0];
}

/// Build the outer directory name for a certificate task's primary domain:
/// strip a leading wildcard label, lowercase, and replace dots with underscores.
pub fn certificateDomainDirName(allocator: Allocator, domain: []const u8) ![]u8 {
    var base = domain;
    if (std.mem.startsWith(u8, base, "*.")) base = base[2..];
    if (base.len == 0 or base[0] == '.' or base[base.len - 1] == '.') {
        return error.InvalidCertificateDomain;
    }

    const out = try allocator.alloc(u8, base.len);
    errdefer allocator.free(out);
    for (base, 0..) |ch, index| {
        out[index] = switch (ch) {
            'a'...'z', '0'...'9', '-', '_' => ch,
            'A'...'Z' => ch + ('a' - 'A'),
            '.' => '_',
            else => return error.InvalidCertificateDomain,
        };
    }
    return out;
}

pub fn statusPath(allocator: Allocator, config_path: []const u8) ![]u8 {
    return join(allocator, &.{ configBaseDir(config_path), "acme", "status.json" });
}

fn isSafeTaskId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    for (id) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return false;
    }
    return true;
}

pub fn certificateDir(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    if (!isSafeTaskId(task_id)) return error.InvalidCertificateId;
    const domain_dir = try certificateDomainDirName(allocator, primary_domain);
    return join(allocator, &.{ configBaseDir(config_path), "certificates", domain_dir, task_id });
}

fn legacyCertificateDir(
    allocator: Allocator,
    config_path: []const u8,
    task_id: []const u8,
) ![]u8 {
    if (!isSafeTaskId(task_id)) return error.InvalidCertificateId;
    return join(allocator, &.{ configBaseDir(config_path), "certificates", task_id });
}

fn directoryExists(io: Io, path: []const u8) bool {
    var dir = if (std.fs.path.isAbsolute(path))
        Io.Dir.openDirAbsolute(io, path, .{}) catch return false
    else
        Io.Dir.cwd().openDir(io, path, .{}) catch return false;
    dir.close(io);
    return true;
}

/// Move a pre-domain-layout `<certificates>/<task-id>/` directory into
/// `<certificates>/<domain-dir>/<task-id>/` when the new location does not
/// already exist. This keeps existing issued certificates usable after upgrade.
pub fn migrateLegacyCertificateDir(
    io: Io,
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) !void {
    const new_dir = try certificateDir(allocator, config_path, primary_domain, task_id);
    if (directoryExists(io, new_dir)) return;
    const old_dir = try legacyCertificateDir(allocator, config_path, task_id);
    if (!directoryExists(io, old_dir)) return;

    if (std.fs.path.dirname(new_dir)) |domain_dir| {
        try ensureDir(io, domain_dir, public_dir_mode);
    }
    if (std.fs.path.isAbsolute(old_dir) and std.fs.path.isAbsolute(new_dir)) {
        try Io.Dir.renameAbsolute(old_dir, new_dir, io);
    } else {
        try Io.Dir.cwd().rename(old_dir, Io.Dir.cwd(), new_dir, io);
    }
}

fn certificateFilePath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
    file_name: []const u8,
) ![]u8 {
    const dir = try certificateDir(allocator, config_path, primary_domain, task_id);
    return join(allocator, &.{ dir, file_name });
}

pub fn fullchainPath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    return certificateFilePath(allocator, config_path, primary_domain, task_id, "fullchain.pem");
}

pub fn privkeyPath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    return certificateFilePath(allocator, config_path, primary_domain, task_id, "privkey.pem");
}

pub fn certPath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    return certificateFilePath(allocator, config_path, primary_domain, task_id, "cert.pem");
}

pub fn chainPath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    return certificateFilePath(allocator, config_path, primary_domain, task_id, "chain.pem");
}

pub fn metaPath(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) ![]u8 {
    return certificateFilePath(allocator, config_path, primary_domain, task_id, "meta.json");
}

fn ensureDir(io: Io, path: []const u8, mode: Io.File.Permissions) !void {
    try Io.Dir.cwd().createDirPath(io, path);
    Io.Dir.cwd().setFilePermissions(io, path, mode, .{}) catch {};
}

fn ensureAcmeDirs(io: Io, config_path: []const u8, allocator: Allocator) !void {
    const root = try acmeRoot(allocator, config_path);
    const accounts = try accountsRoot(allocator, config_path);
    try ensureDir(io, root, private_dir_mode);
    try ensureDir(io, accounts, private_dir_mode);
}

fn ensureCertificateDirs(
    io: Io,
    config_path: []const u8,
    allocator: Allocator,
    primary_domain: []const u8,
    task_id: []const u8,
) !void {
    try migrateLegacyCertificateDir(io, allocator, config_path, primary_domain, task_id);
    const root = try certificatesRoot(allocator, config_path);
    const dir = try certificateDir(allocator, config_path, primary_domain, task_id);
    try ensureDir(io, root, public_dir_mode);
    if (std.fs.path.dirname(dir)) |domain_dir| {
        try ensureDir(io, domain_dir, public_dir_mode);
    }
    try ensureDir(io, dir, public_dir_mode);
}

fn directoryFingerprint(allocator: Allocator, directory_url: []const u8) ![]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(directory_url, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    return allocator.dupe(u8, &hex);
}

fn accountStatePath(allocator: Allocator, config_path: []const u8, directory_url: []const u8) ![]u8 {
    const root = try accountsRoot(allocator, config_path);
    const fingerprint = try directoryFingerprint(allocator, directory_url);
    const name = try std.fmt.allocPrint(allocator, "{s}.json", .{fingerprint});
    return join(allocator, &.{ root, name });
}

fn accountKeyPath(allocator: Allocator, config_path: []const u8, directory_url: []const u8) ![]u8 {
    const root = try accountsRoot(allocator, config_path);
    const fingerprint = try directoryFingerprint(allocator, directory_url);
    const name = try std.fmt.allocPrint(allocator, "{s}.key.pem", .{fingerprint});
    return join(allocator, &.{ root, name });
}

fn loadAccountState(allocator: Allocator, io: Io, path: []const u8) !?AccountFile {
    const raw = util.readFile(io, allocator, path, max_state_size) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    const account = std.json.parseFromSliceLeaky(AccountFile, allocator, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return error.InvalidCertificateAccount;
    if (account.account_url.len == 0 or account.directory_url.len == 0) {
        return error.InvalidCertificateAccount;
    }
    return account;
}

fn resolveDirectoryUrl(task: *const config.CertificateTask) ![]const u8 {
    const preset = cert_ca.find(task.ca) orelse return error.InvalidCertificateCa;
    const directory_url = cert_ca.resolveDirectoryUrl(preset, task.staging, task.directory_url);
    if (directory_url.len == 0) return error.InvalidAcmeDirectory;
    return directory_url;
}

pub fn loadTaskMeta(
    allocator: Allocator,
    io: Io,
    config_path: []const u8,
    primary_domain: []const u8,
    task_id: []const u8,
) !?CertificateMeta {
    const path = try metaPath(allocator, config_path, primary_domain, task_id);
    const raw = util.readFile(io, allocator, path, max_state_size) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    const meta = std.json.parseFromSliceLeaky(CertificateMeta, allocator, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return null;
    return meta;
}

pub fn loadStatus(io: Io, allocator: Allocator, config_path: []const u8) !StatusFile {
    const path = try statusPath(allocator, config_path);
    const raw = util.readFile(io, allocator, path, max_state_size) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    return std.json.parseFromSliceLeaky(StatusFile, allocator, raw, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch .{};
}

pub fn saveStatus(io: Io, allocator: Allocator, config_path: []const u8, status: *const StatusFile) !void {
    const path = try statusPath(allocator, config_path);
    try ensureAcmeDirs(io, config_path, allocator);
    const json = try std.json.Stringify.valueAlloc(allocator, status.*, .{});
    try util.writeFileAtomic(io, path, json, private_mode);
}

pub fn upsertTaskStatus(
    io: Io,
    gpa: Allocator,
    config_path: []const u8,
    entry: TaskStatus,
    now: i64,
) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var status = try loadStatus(io, allocator, config_path);
    var tasks: std.ArrayList(TaskStatus) = .empty;
    for (status.tasks) |existing| {
        if (!std.mem.eql(u8, existing.id, entry.id)) {
            try tasks.append(allocator, existing);
        }
    }
    try tasks.append(allocator, entry);
    status.tasks = try tasks.toOwnedSlice(allocator);
    status.updated_at = now;
    try saveStatus(io, allocator, config_path, &status);
}

fn sameDomains(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a) |domain| {
        var found = false;
        for (b) |other| {
            if (std.ascii.eqlIgnoreCase(domain, other)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn fingerprintHex(allocator: Allocator, digest: [32]u8) ![]u8 {
    const hex = std.fmt.bytesToHex(digest, .lower);
    return allocator.dupe(u8, &hex);
}

fn readLeafInfo(
    allocator: Allocator,
    io: Io,
    path: []const u8,
) !?acme.CertificateInfo {
    const raw = util.readFile(io, allocator, path, max_state_size) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    return acme.certificate.leafInfoFromPem(allocator, raw) catch null;
}

/// Inspect the current certificate files for a task and decide whether a new
/// certificate must be issued. Missing, unreadable, or stale certificates are
/// considered due. Certificate validity is parsed from the certificate itself
/// rather than from cached metadata.
pub fn inspectTask(
    io: Io,
    allocator: Allocator,
    config_path: []const u8,
    task: *const config.CertificateTask,
    now: i64,
) !Inspection {
    const directory_url = try resolveDirectoryUrl(task);
    const primary_domain = try primaryCertificateDomain(task);
    try migrateLegacyCertificateDir(io, allocator, config_path, primary_domain, task.id);
    const full_path = try fullchainPath(allocator, config_path, primary_domain, task.id);
    const key_path = try privkeyPath(allocator, config_path, primary_domain, task.id);

    var result = Inspection{};
    result.info = try readLeafInfo(allocator, io, full_path);
    result.meta = try loadTaskMeta(allocator, io, config_path, primary_domain, task.id);

    const info = result.info orelse {
        result.needs_issue = true;
        result.reason = "尚未找到有效证书";
        return result;
    };
    const meta = result.meta orelse {
        result.needs_issue = true;
        result.reason = "证书元数据缺失";
        return result;
    };

    const key_raw = util.readFile(io, allocator, key_path, max_key_size) catch |err| switch (err) {
        error.FileNotFound => {
            result.needs_issue = true;
            result.reason = "证书私钥文件缺失";
            return result;
        },
        else => return err,
    };
    _ = acme.P256Key.fromPrivateKeyPem(allocator, key_raw) catch {
        result.needs_issue = true;
        result.reason = "证书私钥文件损坏";
        return result;
    };

    const actual_fingerprint = try fingerprintHex(allocator, info.fingerprint_sha256);
    if (meta.fingerprint_sha256.len == 0 or
        !std.ascii.eqlIgnoreCase(meta.fingerprint_sha256, actual_fingerprint))
    {
        result.needs_issue = true;
        result.reason = "证书文件与元数据不一致";
        return result;
    }
    if (!sameDomains(meta.domains, task.domains)) {
        result.needs_issue = true;
        result.reason = "证书域名与任务配置不一致";
        return result;
    }
    if (!std.mem.eql(u8, meta.directory_url, directory_url)) {
        result.needs_issue = true;
        result.reason = "ACME 目录与已签发证书不一致";
        return result;
    }
    if (!std.mem.eql(u8, meta.profile, task.profile)) {
        result.needs_issue = true;
        result.reason = "证书 Profile 与任务配置不一致";
        return result;
    }

    const not_before: i64 = @intCast(info.not_before);
    const not_after: i64 = @intCast(info.not_after);
    const lifetime = not_after - not_before;
    if (lifetime <= 0) {
        result.needs_issue = true;
        result.reason = "证书有效期数据异常";
        return result;
    }
    const window = @min(@divTrunc(lifetime, 3), max_renew_window_secs);
    result.due_at = not_after - window;
    if (now >= not_after) {
        result.needs_issue = true;
        result.reason = "证书已过期";
    } else if (now >= result.due_at) {
        result.needs_issue = true;
        result.reason = "证书已进入续期窗口";
    } else {
        result.needs_issue = false;
        result.reason = "";
    }
    return result;
}

pub fn setStatusPaths(
    allocator: Allocator,
    config_path: []const u8,
    primary_domain: []const u8,
    status: *TaskStatus,
) !void {
    const dir = try certificateDir(allocator, config_path, primary_domain, status.id);
    status.output_dir = dir;
    status.fullchain_path = try fullchainPath(allocator, config_path, primary_domain, status.id);
    status.privkey_path = try privkeyPath(allocator, config_path, primary_domain, status.id);
    status.cert_path = try certPath(allocator, config_path, primary_domain, status.id);
    status.chain_path = try chainPath(allocator, config_path, primary_domain, status.id);
}

fn errorMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.ConnectionRefused => "无法连接 ACME 或 DNS 服务商接口（连接被拒绝）",
        error.Timeout => "请求 ACME 或 DNS 服务商接口超时",
        error.UnknownHostName, error.NameServerFailure, error.NoAddressReturned => "无法解析 ACME 或 DNS 服务商接口域名",
        error.NetworkUnreachable, error.HostUnreachable, error.NetworkDown => "无法连接 ACME 或 DNS 服务商接口",
        error.TlsInitializationFailed, error.CertificateBundleLoadFailure => "ACME HTTPS 连接初始化失败",
        error.CertificateAccountKeyMissing => "ACME 账户密钥文件缺失，请重新配置或删除账户状态文件",
        error.CertificateProviderUnsupported => "所选 DNS 服务商不支持 TXT 验证",
        error.AuthorizationFailed => "域名验证失败，请检查 DNS 服务商和凭据",
        error.CleanupFailed => "DNS 验证记录清理失败",
        else => error_text.describe(err),
    };
}

fn captureProblem(allocator: Allocator, client: *acme.Client, detail: *?[]const u8) void {
    const problem = client.last_problem orelse return;
    const problem_type = problem.type orelse "";
    const text = problem.detail orelse problem.title orelse "";
    if (problem_type.len == 0 and text.len == 0) {
        if (problem.status) |status| {
            detail.* = std.fmt.allocPrint(allocator, "ACME HTTP {d}", .{status}) catch null;
        }
        return;
    }
    detail.* = std.fmt.allocPrint(allocator, "ACME {s}{s}{s}", .{
        problem_type,
        if (problem_type.len > 0 and text.len > 0) ": " else "",
        text,
    }) catch null;
}

fn removeSolverRecord(state: *SolverState, fqdn: []const u8, value: []const u8) void {
    var index: usize = 0;
    while (index < state.records.items.len) {
        const record = state.records.items[index];
        if (std.mem.eql(u8, record.fqdn, fqdn) and std.mem.eql(u8, record.value, value)) {
            _ = state.records.swapRemove(index);
            return;
        }
        index += 1;
    }
}

fn solverPresent(
    context: *anyopaque,
    allocator: Allocator,
    fqdn: []const u8,
    value: []const u8,
) anyerror!void {
    _ = allocator;
    const self: *SolverState = @ptrCast(@alignCast(context));
    try self.records.append(self.txt_context.allocator, .{ .fqdn = fqdn, .value = value });
    _ = self.ops.present(self.txt_context, .{
        .fqdn = fqdn,
        .value = value,
        .ttl_seconds = 0,
    }) catch |err| {
        if (self.logger) |log| {
            log.warn("证书任务 DNS-01 写入失败（{s} {s}）：{s}", .{
                self.txt_context.entry.provider,
                fqdn,
                @errorName(err),
            });
        }
        return err;
    };
    if (self.logger) |log| {
        log.info("已准备 DNS-01 记录（{s} {s}）", .{ self.txt_context.entry.provider, fqdn });
    }
}

fn solverCleanup(
    context: *anyopaque,
    allocator: Allocator,
    fqdn: []const u8,
    value: []const u8,
) anyerror!void {
    _ = allocator;
    const self: *SolverState = @ptrCast(@alignCast(context));
    _ = self.ops.cleanup(self.txt_context, .{
        .fqdn = fqdn,
        .value = value,
        .ttl_seconds = 0,
    }) catch |err| {
        if (self.logger) |log| {
            log.warn("证书任务 DNS-01 清理失败（{s} {s}）：{s}", .{
                self.txt_context.entry.provider,
                fqdn,
                @errorName(err),
            });
        }
        return err;
    };
    removeSolverRecord(self, fqdn, value);
    if (self.logger) |log| {
        log.info("已清理 DNS-01 记录（{s} {s}）", .{ self.txt_context.entry.provider, fqdn });
    }
}

fn solverReady(
    context: *anyopaque,
    allocator: Allocator,
) anyerror!void {
    _ = allocator;
    const self: *SolverState = @ptrCast(@alignCast(context));
    if (self.propagation_delay_secs == 0) return;
    if (self.logger) |log| {
        log.info("等待 DNS 记录传播（{d} 秒）", .{self.propagation_delay_secs});
    }
    const seconds: i64 = std.math.cast(i64, self.propagation_delay_secs) orelse std.math.maxInt(i64);
    try Io.sleep(self.io, Io.Duration.fromSeconds(seconds), .awake);
}

fn retryRemainingCleanup(state: *SolverState, attempts: usize) void {
    var attempt: usize = 0;
    while (attempt < attempts and state.records.items.len > 0) : (attempt += 1) {
        var index: usize = 0;
        while (index < state.records.items.len) {
            const record = state.records.items[index];
            _ = state.ops.cleanup(state.txt_context, .{
                .fqdn = record.fqdn,
                .value = record.value,
                .ttl_seconds = 0,
            }) catch |err| {
                if (state.logger) |log| {
                    log.warn("重试清理 DNS-01 记录失败（{s} {s}）：{s}", .{
                        state.txt_context.entry.provider,
                        record.fqdn,
                        @errorName(err),
                    });
                }
                index += 1;
                continue;
            };
            _ = state.records.swapRemove(index);
        }
        if (state.records.items.len > 0 and attempt + 1 < attempts) {
            Io.sleep(state.io, Io.Duration.fromSeconds(1), .awake) catch {};
        }
    }
}

fn splitCertificatePem(pem: []const u8) !struct { leaf: []const u8, chain: []const u8 } {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const start = std.mem.indexOf(u8, pem, begin_marker) orelse return error.InvalidCertificatePem;
    const end_rel = std.mem.indexOf(u8, pem[start..], end_marker) orelse return error.InvalidCertificatePem;
    var leaf_end = start + end_rel + end_marker.len;
    if (leaf_end < pem.len and pem[leaf_end] == '\r') leaf_end += 1;
    if (leaf_end < pem.len and pem[leaf_end] == '\n') leaf_end += 1;
    const leaf = pem[start..leaf_end];
    const chain = std.mem.trimStart(u8, pem[leaf_end..], " \t\r\n");
    return .{ .leaf = leaf, .chain = chain };
}

fn writeCertificateFiles(
    allocator: Allocator,
    io: Io,
    config_path: []const u8,
    task: *const config.CertificateTask,
    directory_url: []const u8,
    account_url: []const u8,
    certificate_pem: []const u8,
    private_key_pem: []const u8,
    info: acme.CertificateInfo,
) !void {
    const primary_domain = try primaryCertificateDomain(task);
    try ensureCertificateDirs(io, config_path, allocator, primary_domain, task.id);
    const parts = splitCertificatePem(certificate_pem) catch return error.InvalidCertificatePem;
    const key_path = try privkeyPath(allocator, config_path, primary_domain, task.id);
    const cert_path = try certPath(allocator, config_path, primary_domain, task.id);
    const chain_path = try chainPath(allocator, config_path, primary_domain, task.id);
    const full_path = try fullchainPath(allocator, config_path, primary_domain, task.id);
    const meta_path = try metaPath(allocator, config_path, primary_domain, task.id);

    const fingerprint = try fingerprintHex(allocator, info.fingerprint_sha256);
    const meta = CertificateMeta{
        .task_id = task.id,
        .domains = task.domains,
        .ca = task.ca,
        .directory_url = directory_url,
        .profile = task.profile,
        .not_before = @intCast(info.not_before),
        .not_after = @intCast(info.not_after),
        .fingerprint_sha256 = fingerprint,
        .issued_at = util.nowSecs(io),
        .account_url = account_url,
    };
    const meta_json = try std.json.Stringify.valueAlloc(allocator, meta, .{});

    try util.writeFileAtomic(io, key_path, private_key_pem, private_mode);
    try util.writeFileAtomic(io, cert_path, parts.leaf, public_mode);
    try util.writeFileAtomic(io, chain_path, parts.chain, public_mode);
    try util.writeFileAtomic(io, full_path, certificate_pem, public_mode);
    // The metadata file is written last so its presence with a matching
    // fingerprint means all earlier files were replaced.
    try util.writeFileAtomic(io, meta_path, meta_json, public_mode);
    // Make the public files readable even when the daemon was started with a
    // restrictive umask. The private key is explicitly kept at 0600.
    Io.Dir.cwd().setFilePermissions(io, key_path, private_mode, .{}) catch {};
    Io.Dir.cwd().setFilePermissions(io, cert_path, public_mode, .{}) catch {};
    Io.Dir.cwd().setFilePermissions(io, chain_path, public_mode, .{}) catch {};
    Io.Dir.cwd().setFilePermissions(io, full_path, public_mode, .{}) catch {};
    Io.Dir.cwd().setFilePermissions(io, meta_path, public_mode, .{}) catch {};
}

fn contactList(
    allocator: Allocator,
    task: *const config.CertificateTask,
) !?[]const []const u8 {
    if (task.email.len == 0) return null;
    var storage: std.ArrayList([]const u8) = .empty;
    const address = try std.fmt.allocPrint(allocator, "mailto:{s}", .{task.email});
    try storage.append(allocator, address);
    return try storage.toOwnedSlice(allocator);
}

fn doIssue(
    allocator: Allocator,
    io: Io,
    http_client: *std.http.Client,
    config_path: []const u8,
    task: *const config.CertificateTask,
    dns_entry: *const config.DnsEntry,
    options: ExecuteOptions,
    logger: ?*Logger,
    detail_out: *?[]const u8,
    warning_out: *?[]const u8,
) !IssueSuccess {
    if (!task.terms_of_service_agreed) return error.TermsOfServiceNotAgreed;
    if (!std.mem.eql(u8, task.dns_entry_id, dns_entry.id)) return error.CertificateDnsEntryMissing;
    const preset = cert_ca.find(task.ca) orelse return error.InvalidCertificateCa;
    const directory_url = cert_ca.resolveDirectoryUrl(preset, task.staging, task.directory_url);
    if (directory_url.len == 0) return error.InvalidAcmeDirectory;
    const ops = options.txt_ops_override orelse dns_txt_providers.find(dns_entry.provider) orelse
        return error.CertificateProviderUnsupported;

    try ensureAcmeDirs(io, config_path, allocator);
    const key_path = try accountKeyPath(allocator, config_path, directory_url);
    const state_path = try accountStatePath(allocator, config_path, directory_url);
    const account_state = try loadAccountState(allocator, io, state_path);
    if (account_state) |state| {
        if (!std.mem.eql(u8, state.directory_url, directory_url)) {
            return error.InvalidCertificateAccount;
        }
    }

    const key_pem = util.readFile(io, allocator, key_path, max_key_size) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (key_pem == null and account_state != null) return error.CertificateAccountKeyMissing;

    var key: acme.P256Key = undefined;
    if (key_pem) |pem| {
        key = acme.P256Key.fromPrivateKeyPem(allocator, pem) catch return error.InvalidCertificateAccountKey;
    } else {
        key = acme.P256Key.generate(io);
        const pem = try key.privateKeyPem(allocator);
        try util.writeFileAtomic(io, key_path, pem, private_mode);
    }

    var transport = acme_http.StdHttp{ .http_client = http_client };
    var client = acme.Client.init(
        allocator,
        io,
        transport.transport(),
        directory_url,
        key,
        if (account_state) |state| state.account_url else null,
    );

    const contact = try contactList(allocator, task);
    const eab: ?acme.Eab = if (task.eab_kid.len > 0 and task.eab_hmac_key.len > 0)
        .{ .kid = task.eab_kid, .hmac_key = task.eab_hmac_key }
    else
        null;
    const account_url = client.ensureAccount(contact, eab, true) catch |err| {
        captureProblem(allocator, &client, detail_out);
        return err;
    };
    if (account_state == null) {
        const state = AccountFile{
            .directory_url = directory_url,
            .account_url = account_url,
            .email = task.email,
            .created_at = util.nowSecs(io),
        };
        const state_json = try std.json.Stringify.valueAlloc(allocator, state, .{});
        try util.writeFileAtomic(io, state_path, state_json, private_mode);
        if (logger) |log| {
            log.info("已注册 ACME 账户（{s}）", .{preset.title});
        }
    }

    var solver_state = SolverState{
        .ops = ops,
        .txt_context = .{
            .entry = dns_entry,
            .client = http_client,
            .allocator = allocator,
            .io = io,
            .now = util.nowSecs(io),
            .logger = logger,
        },
        .io = io,
        .logger = logger,
        .propagation_delay_secs = options.propagation_delay_secs,
    };
    defer solver_state.records.deinit(allocator);

    const issue_options = acme.IssueOptions{
        .profile = if (task.profile.len > 0) task.profile else null,
        .contact = contact,
        .eab = eab,
        .terms_of_service_agreed = true,
    };
    const issue_result = acme.issueDns01(&client, task.domains, issue_options, .{
        .context = &solver_state,
        .present = solverPresent,
        .cleanup = solverCleanup,
        .ready = solverReady,
    }) catch |err| {
        captureProblem(allocator, &client, detail_out);
        retryRemainingCleanup(&solver_state, 3);
        if (solver_state.records.items.len > 0) {
            if (logger) |log| {
                log.warn("证书任务 {s} 仍有 {d} 条 DNS-01 记录未能清理", .{
                    task.id,
                    solver_state.records.items.len,
                });
            }
        }
        return err;
    };

    retryRemainingCleanup(&solver_state, 3);
    if (solver_state.records.items.len > 0) {
        if (logger) |log| {
            log.warn("证书任务 {s} 仍有 {d} 条 DNS-01 记录未能清理", .{
                task.id,
                solver_state.records.items.len,
            });
        }
        warning_out.* = "证书已签发，但部分 DNS 验证记录未能清理，请检查 DNS 服务商后台";
    }

    try writeCertificateFiles(
        allocator,
        io,
        config_path,
        task,
        directory_url,
        account_url,
        issue_result.certificate_pem,
        issue_result.private_key_pem,
        issue_result.certificate_info,
    );
    return .{
        .info = issue_result.certificate_info,
        .account_url = account_url,
    };
}

/// Issue a certificate for one task. Expected ACME, DNS provider, and account
/// errors are translated into a TaskOutcome so the scheduler can record them;
/// allocation failures and similar unexpected errors are still returned.
pub fn executeTask(
    io: Io,
    allocator: Allocator,
    http_client: *std.http.Client,
    config_path: []const u8,
    task: *const config.CertificateTask,
    dns_entry: *const config.DnsEntry,
    options: ExecuteOptions,
    logger: ?*Logger,
) !TaskOutcome {
    var detail: ?[]const u8 = null;
    var warning: ?[]const u8 = null;
    const success = doIssue(
        allocator,
        io,
        http_client,
        config_path,
        task,
        dns_entry,
        options,
        logger,
        &detail,
        &warning,
    ) catch |err| {
        const message = detail orelse errorMessage(err);
        if (logger) |log| {
            log.err("证书任务 {s} 签发失败：{s}", .{ task.id, message });
        }
        return .{
            .success = false,
            .error_code = @errorName(err),
            .message = message,
        };
    };
    if (logger) |log| {
        log.info("证书任务 {s} 签发成功，有效期至 {d}", .{
            task.id,
            success.info.not_after,
        });
    }
    return .{
        .success = true,
        .message = warning orelse "",
        .info = success.info,
        .account_url = success.account_url,
    };
}

test "certificate PEM splitting keeps the leaf and chain" {
    const sample =
        "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n" ++
        "-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";
    const parts = try splitCertificatePem(sample);
    try std.testing.expectEqualStrings(
        "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        parts.leaf,
    );
    try std.testing.expectEqualStrings(
        "-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n",
        parts.chain,
    );
}

test "task domain comparison ignores order and case" {
    try std.testing.expect(sameDomains(
        &.{ "Example.COM", "*.example.com" },
        &.{ "*.example.com", "example.com" },
    ));
    try std.testing.expect(!sameDomains(&.{"a.example.com"}, &.{"b.example.com"}));
}

test "certificate paths are derived from the config directory" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    try std.testing.expectEqualStrings(
        "/koolshare/configs/ddnsync/acme/status.json",
        try statusPath(allocator, "/koolshare/configs/ddnsync/config.json"),
    );
    try std.testing.expectEqualStrings(
        "/koolshare/configs/ddnsync/certificates/domain_com/abc123/fullchain.pem",
        try fullchainPath(allocator, "/koolshare/configs/ddnsync/config.json", "domain.com", "abc123"),
    );
    try std.testing.expectEqualStrings(
        "/koolshare/configs/ddnsync/certificates/example_com/55a082f511232add/fullchain.pem",
        try fullchainPath(allocator, "/koolshare/configs/ddnsync/config.json", "*.Example.com", "55a082f511232add"),
    );
    try std.testing.expectEqualStrings(
        "/koolshare/configs/ddnsync/certificates/domain_com/feedfacecafebeef",
        try certificateDir(allocator, "/koolshare/configs/ddnsync/config.json", "domain.com", "feedfacecafebeef"),
    );
    try std.testing.expectError(
        error.InvalidCertificateId,
        certificateDir(allocator, "/tmp/config.json", "domain.com", "../escape"),
    );
    try std.testing.expectError(
        error.InvalidCertificateDomain,
        certificateDir(allocator, "/tmp/config.json", "../escape", "abc123"),
    );
    try std.testing.expectEqualStrings(
        "domain_com",
        try certificateDomainDirName(allocator, "domain.com"),
    );
    try std.testing.expectEqualStrings(
        "sub_example_com",
        try certificateDomainDirName(allocator, "SUB.example.com"),
    );
}

test "certificate errors use certificate-specific network wording" {
    try std.testing.expectEqualStrings(
        "无法连接 ACME 或 DNS 服务商接口（连接被拒绝）",
        errorMessage(error.ConnectionRefused),
    );
    try std.testing.expectEqualStrings(
        "当前公网 IP 未加入 Namecheap API 白名单",
        errorMessage(error.NamecheapIpNotWhitelisted),
    );
}

test "legacy flat certificate directories migrate under the primary domain" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const config_path = try std.fmt.allocPrint(
        allocator,
        ".zig-cache/tmp/{s}/config.json",
        .{tmp.sub_path[0..]},
    );
    const old_file = try std.fs.path.join(allocator, &.{
        std.fs.path.dirname(config_path).?,
        "certificates",
        "abc123",
        "fullchain.pem",
    });
    try util.writeFileAtomic(io, old_file, "LEGACY-CERT", public_mode);

    try migrateLegacyCertificateDir(io, allocator, config_path, "domain.com", "abc123");
    const new_file = try fullchainPath(allocator, config_path, "domain.com", "abc123");
    try std.testing.expectEqualStrings(
        "LEGACY-CERT",
        try util.readFile(io, allocator, new_file, 64),
    );
    try std.testing.expectError(
        error.FileNotFound,
        util.readFile(io, allocator, old_file, 64),
    );

    // A second check is a no-op and keeps the migrated directory.
    try migrateLegacyCertificateDir(io, allocator, config_path, "domain.com", "abc123");
    try std.testing.expectEqualStrings(
        "LEGACY-CERT",
        try util.readFile(io, allocator, new_file, 64),
    );
}

test "certificate inspection reports validity, renewal window, and task changes" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const config_path = try std.fmt.allocPrint(
        allocator,
        ".zig-cache/tmp/{s}/config.json",
        .{tmp.sub_path[0..]},
    );
    const domains = [_][]const u8{ "example.com", "*.example.com" };
    const task = config.CertificateTask{
        .id = "inspect1",
        .ca = "custom",
        .directory_url = "https://ca.example/directory",
        .terms_of_service_agreed = true,
        .dns_entry_id = "dns1",
        .domains = &domains,
    };
    const leaf_pem = @embedFile("acme/testdata/leaf.pem");
    const info = try acme.certificate.leafInfoFromPem(allocator, leaf_pem);
    const private_key = acme.P256Key.generate(io);
    const key_pem = try private_key.privateKeyPem(allocator);
    try util.writeFileAtomic(
        io,
        try fullchainPath(allocator, config_path, "example.com", task.id),
        leaf_pem,
        public_mode,
    );
    try util.writeFileAtomic(
        io,
        try privkeyPath(allocator, config_path, "example.com", task.id),
        key_pem,
        private_mode,
    );
    const fingerprint = try fingerprintHex(allocator, info.fingerprint_sha256);
    const meta = CertificateMeta{
        .task_id = task.id,
        .domains = task.domains,
        .ca = task.ca,
        .directory_url = task.directory_url,
        .not_before = @intCast(info.not_before),
        .not_after = @intCast(info.not_after),
        .fingerprint_sha256 = fingerprint,
        .issued_at = @intCast(info.not_before),
        .account_url = "https://ca.example/acct/1",
    };
    try util.writeFileAtomic(
        io,
        try metaPath(allocator, config_path, "example.com", task.id),
        try std.json.Stringify.valueAlloc(allocator, meta, .{}),
        public_mode,
    );

    const not_before: i64 = @intCast(info.not_before);
    const not_after: i64 = @intCast(info.not_after);
    const valid = try inspectTask(io, allocator, config_path, &task, not_before + 1);
    try std.testing.expect(!valid.needs_issue);
    const due = try inspectTask(io, allocator, config_path, &task, not_after - 1);
    try std.testing.expect(due.needs_issue);
    try std.testing.expectEqualStrings("证书已进入续期窗口", due.reason);
    const expired = try inspectTask(io, allocator, config_path, &task, not_after + 1);
    try std.testing.expect(expired.needs_issue);
    try std.testing.expectEqualStrings("证书已过期", expired.reason);

    const changed_domains = [_][]const u8{ "example.com", "other.example.com" };
    var changed = task;
    changed.domains = &changed_domains;
    const mismatch = try inspectTask(
        io,
        allocator,
        config_path,
        &changed,
        not_before + 1,
    );
    try std.testing.expect(mismatch.needs_issue);
    try std.testing.expectEqualStrings("证书域名与任务配置不一致", mismatch.reason);
}
