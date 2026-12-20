const builtin = @import("builtin");
const std = @import("std");

const exit = std.process.exit;
const log = std.log;
const Init = std.process.Init;

const iptools = @import("iptools.zig");
const Ip6AddrPrefix = iptools.Ip6AddrPrefix;
const isGUA = iptools.isGUA;
const findGUA = iptools.findGUA;
const FirewalldInterface = @import("FirewalldInterface.zig");

const ProgramArgs = struct {
    const Self = @This();

    config_path: ?[]const u8,
    ifname: ?[]const u8,
    fwzone: ?[]const u8,
    prefixlen: ?[]const u8,
    really_do_the_fw_action: bool,

    pub fn parse(iter: *std.process.Args.Iterator) !ProgramArgs {
        var ifname: ?[]const u8 = null;
        var fwzone: ?[]const u8 = null;
        var prefixlen: ?[]const u8 = null;
        var config_path: ?[]const u8 = null;
        var really_do_the_fw_action: bool = false;

        // NOTE: Program name must be excluded BEFORE this call
        while (iter.next()) |arg| {
            if (std.mem.orderZ(u8, arg, "--really-do-the-firewall-action") == .eq) {
                really_do_the_fw_action = true;
            } else if (std.mem.orderZ(u8, arg, "-c") == .eq) {
                if (iter.next()) |path| {
                    config_path = path;
                } else {
                    log.err("-c requires filepath.", .{});
                    return error.InvalidUsage;
                }
            } else if (ifname == null) {
                ifname = arg;
            } else if (fwzone == null) {
                fwzone = arg;
            } else if (prefixlen == null) {
                prefixlen = arg;
            } else {
                log.err("Invalid argument '{s}'.", .{arg});
                return error.InvalidArgument;
            }
        }

        return Self{
            .ifname = ifname,
            .fwzone = fwzone,
            .prefixlen = prefixlen,
            .really_do_the_fw_action = really_do_the_fw_action,
            .config_path = config_path,
        };
    }
};

const Config = struct {
    ifname: []const u8,
    fwzone: []const u8,
    prefixlen: ?u7 = null,
    really_do_the_fw_action: bool = false,

    pub fn fromStrings(
        ifname: []const u8,
        fwzone: []const u8,
        prefixlen: ?[]const u8,
        really_do_the_fw_action: ?[]const u8,
    ) !@This() {
        var pfx_len: ?u7 = null;
        if (prefixlen) |pfx_str| {
            pfx_len = std.fmt.parseInt(u7, pfx_str, 10) catch |e| {
                const msg = switch (e) {
                    error.Overflow => "Invalid prefix length: " ++
                        "between 1 and 128 expected.",
                    error.InvalidCharacter => "Invalid character in prefix length. " ++
                        "Only digits from 0 to 9 are allowed.",
                };

                log.err("{s}", .{msg});
                return error.InvalidArgument;
            };

            if (pfx_len.? == 0) {
                log.err(
                    "Invalid prefix length ({d}): between 1 and 128 expected.",
                    .{pfx_len.?},
                );
                return error.InvalidArgument;
            }
        }

        var do_fw_action: bool = false;
        if (really_do_the_fw_action) |fwa| {
            if (std.mem.eql(u8, fwa, "yes")) {
                do_fw_action = true;
            } else if (std.mem.eql(u8, fwa, "no")) {
                do_fw_action = false;
            } else {
                log.err("Invalid value for 'really_do_the_firewall_action': " ++
                    "only 'yes' or 'no' are allowed.", .{});
                return error.InvalidArgument;
            }
        }

        return .{
            .ifname = ifname,
            .fwzone = fwzone,
            .prefixlen = pfx_len,
            .really_do_the_fw_action = do_fw_action,
        };
    }

    pub fn parse(
        alloc: std.mem.Allocator,
        arena: std.mem.Allocator,
        s: []const u8,
        filename: ?[]const u8,
    ) !@This() {
        const whitespace: []const u8 = " \n\t\r";

        var map: std.StringHashMap([]const u8) = .init(alloc);
        defer map.deinit();

        var line_n: u64 = 1;
        var lines = std.mem.splitScalar(u8, s, '\n');
        while (lines.next()) |line| : (line_n += 1) {
            const line_trim = std.mem.trim(u8, line, whitespace);

            if (line_trim.len == 0 or line_trim[0] == '#') continue;

            if (!std.mem.containsAtLeastScalar(u8, line_trim, '=', 1)) {
                log.err("{s}:{d}: A non-comment must be an assignment (must contain =)", .{
                    filename orelse "<>",
                    line_n,
                });
                return error.ParseError;
            }

            var split_eq = std.mem.splitScalar(u8, line_trim, '=');
            const lhs = std.mem.trim(u8, split_eq.first(), whitespace); // .next().?
            const rhs = std.mem.trim(u8, split_eq.rest(), whitespace);

            const old = try map.fetchPut(lhs, rhs);
            if (old != null) {
                log.err("{s}:{d}: Key '{s}' was redefined.", .{
                    filename orelse "<>",
                    line_n,
                    lhs,
                });
                return error.ParseError;
            }
        }

        const ifname_entry = map.fetchRemove("ifname");
        const fwzone_entry = map.fetchRemove("fwzone");
        const prefixlen_entry = map.fetchRemove("prefix_len");
        const really_do_the_fw_action = map.fetchRemove("really_do_the_firewall_action");

        var all_good = true;
        if (ifname_entry == null) {
            log.err("{s}: required field 'ifname' missing.", .{
                filename orelse "<>",
            });
            all_good = false;
        }

        if (fwzone_entry == null) {
            log.err("{s}: required field 'fwzone' missing.", .{
                filename orelse "<>",
            });
            all_good = false;
        }

        var entry_iter = map.iterator();
        while (entry_iter.next()) |entry| {
            log.err("{s}: unknown or invalid config key '{s}'", .{
                filename orelse "<>",
                entry.key_ptr.*,
            });
            all_good = false;
        }

        if (!all_good) {
            return error.ParseError;
        }

        const ifname_str = ifname_entry.?.value;
        const fwzone_str = fwzone_entry.?.value;
        const prefixlen_str = if (prefixlen_entry) |e| e.value else null;
        const do_fw_action_str = if (really_do_the_fw_action) |e| e.value else null;

        return try Config.fromStrings(
            try arena.dupe(u8, ifname_str),
            try arena.dupe(u8, fwzone_str),
            prefixlen_str,
            do_fw_action_str,
        );
    }
};

fn printUsageAndExit(io: std.Io, pname: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const stderr = try std.Io.lockStderr(
        io,
        &buffer,
        null,
    );
    defer {
        stderr.file_writer.flush() catch |e| log.err(
            "Flush error: {}",
            .{e},
        );
        std.Io.unlockStderr(io);
    }

    try stderr.file_writer.interface.print(
        "usage: {s} <ifname> <fwzone> [prefixlen] [--really-do-the-firewall-action]\n",
        .{pname},
    );
}

fn loadParseConfig(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) !Config {
    const data = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        gpa,
        .limited(1024 * 1024),
    );
    defer gpa.free(data);

    return try Config.parse(
        gpa,
        arena,
        data,
        std.fs.path.basename(path),
    );
}

pub fn main(init: Init) void {
    // better error messages. it's definitely not because I'm too lazy to handle
    // the error when it appears and just put "try", hehe.
    run(init) catch |e| {
        switch (e) {
            error.NoGUA,
            error.PrefixBitsTooHigh,
            error.NetlinkError,
            error.SendToError,
            error.UnknownInterface,
            error.BindError,
            error.DBusOpenFail,
            error.NoFirewalldRunning,
            error.FwCallError,
            error.SocketError,
            error.ArgumentError,
            error.ReceiveError,
            error.InvalidUsage,
            error.InvalidArgument,
            error.ParseError,
            => {}, // my errors
            else => {
                log.err("Error occured: {}", .{e});
            },
        }
        exit(1);
    };
}

pub fn run(init: Init) !void {
    if (builtin.target.os.tag != .linux) {
        @compileError("This is only supported on linux ATM.");
    }

    const arena_alloc = init.arena.allocator();

    var iter = init.minimal.args.iterate();
    const p_name = iter.next().?;
    const args = ProgramArgs.parse(&iter) catch |e| {
        switch (e) {
            error.InvalidUsage => try printUsageAndExit(init.io, p_name),
            error.InvalidArgument => {},
        }

        return error.ArgumentError;
    };

    const config: Config = if (args.config_path) |path| cnf: {
        break :cnf try loadParseConfig(init.gpa, arena_alloc, init.io, path);
    } else args: {
        // TODO: Make the arguments override config behavior instead of
        // defaulting to config file.
        if (args.ifname == null) {
            log.err("Missing argument: ifname", .{});
            return error.InvalidUsage;
        } else if (args.fwzone == null) {
            log.err("Missing argument: fwzone", .{});
            return error.InvalidUsage;
        }

        break :args try Config.fromStrings(
            args.ifname.?,
            args.fwzone.?,
            args.prefixlen,
            if (args.really_do_the_fw_action) "yes" else "no",
        );
    };

    const ifname_z = try arena_alloc.dupeSentinel(
        u8,
        config.ifname,
        0,
    );
    defer arena_alloc.free(ifname_z);

    const gua_addr = try findGUA(ifname_z);

    if (gua_addr == null) {
        log.err("No GUA address available on interface {s}.", .{config.ifname});
        return error.NoGUA;
    }

    log.info("Address for prefix used: {f}", .{gua_addr.?});

    if (config.prefixlen == null) {
        log.info("Setting prefix bits to GUA prefix bits ({d}) because " ++
            "it wasn't specified in the arguments.", .{gua_addr.?.bits});
    }

    const prefix = try gua_addr.?.maskPrefix(
        config.prefixlen orelse gua_addr.?.bits,
    );

    log.info("Prefix: {f}", .{prefix});

    var fwif = try FirewalldInterface.init();
    defer fwif.deinit();

    const fwzone_z = try arena_alloc.dupeSentinel(
        u8,
        config.fwzone,
        0,
    );
    defer arena_alloc.free(ifname_z);

    if (!config.really_do_the_fw_action) {
        log.warn(
            "Dry-run. Not doing the firewall modification. " ++
                "Checks on interfaces and zones will still run. Add " ++
                "'--really-do-the-firewall-action' to run the modifications.",
            .{},
        );
    }
    try fwif.syncZone(prefix, fwzone_z, !config.really_do_the_fw_action);
}
