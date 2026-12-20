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

    ifname: []const u8,
    fwzone: []const u8,
    prefixlen: ?u7,
    really_do_the_fw_action: bool,

    pub fn parse(iter: *std.process.Args.Iterator) !ProgramArgs {
        var ifname: ?[]const u8 = null;
        var fwzone: ?[]const u8 = null;
        var prefixlen: ?u7 = null;
        var really_do_the_fw_action: bool = false;

        // NOTE: Program name must be excluded BEFORE this call
        while (iter.next()) |arg| {
            if (std.mem.orderZ(u8, arg, "--really-do-the-firewall-action") == .eq) {
                really_do_the_fw_action = true;
            } else if (ifname == null) {
                ifname = arg;
            } else if (fwzone == null) {
                fwzone = arg;
            } else if (prefixlen == null) {
                prefixlen = std.fmt.parseInt(u7, arg, 10) catch |e| {
                    const msg = switch (e) {
                        error.Overflow => "Integer overflow in prefix length. " ++
                            "Only 32-bit unsigned integers are allowed.",
                        error.InvalidCharacter => "Invalid character in prefix length. " ++
                            "Only digits from 0 to 9 are allowed.",
                    };

                    log.err("{s}", .{msg});
                    return error.InvalidArgument;
                };

                if (prefixlen.? == 0) {
                    log.err(
                        "Invalid prefix length ({d}): between 1 and 128 expected.",
                        .{prefixlen.?},
                    );
                    return error.InvalidArgument;
                }
            } else {
                log.err("Invalid argument '{s}'.", .{arg});
                return error.InvalidArgument;
            }
        }

        if (ifname == null) {
            log.err("Missing argument: ifname", .{});
            return error.InvalidUsage;
        } else if (fwzone == null) {
            log.err("Missing argument: fwzone", .{});
            return error.InvalidUsage;
        }

        return Self{
            .ifname = ifname.?,
            .fwzone = fwzone.?,
            .prefixlen = prefixlen,
            .really_do_the_fw_action = really_do_the_fw_action,
        };
    }
};

pub fn printUsageAndExit(io: std.Io, pname: []const u8) !void {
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
            => {}, // my errors
            error.WriteFailed => log.err("Write failed!", .{}),
            error.Canceled => log.err("Cancelled.", .{}), // idk context broo
            error.OutOfMemory => log.err("Out of memory error!", .{}),
            error.ReadFailed => log.err("Failed to read.", .{}), // ... read what???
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

    const ifname_z = try arena_alloc.dupeSentinel(
        u8,
        args.ifname,
        0,
    );
    defer arena_alloc.free(ifname_z);

    const gua_addr = try findGUA(ifname_z);

    if (gua_addr == null) {
        log.err("No GUA address available on interface {s}.", .{args.ifname});
        return error.NoGUA;
    }

    log.info("Address for prefix used: {f}", .{gua_addr.?});

    if (args.prefixlen == null) {
        log.info("Setting prefix bits to GUA prefix bits ({d}) because " ++
            "it wasn't specified in the arguments.", .{gua_addr.?.bits});
    }

    const prefix = try gua_addr.?.maskPrefix(
        args.prefixlen orelse gua_addr.?.bits,
    );

    log.info("Prefix: {f}", .{prefix});

    var fwif = try FirewalldInterface.init();
    defer fwif.deinit();

    const fwzone_z = try arena_alloc.dupeSentinel(
        u8,
        args.fwzone,
        0,
    );
    defer arena_alloc.free(ifname_z);

    if (!args.really_do_the_fw_action) {
        log.warn(
            "Dry-run. Not doing the firewall modification. " ++
                "Checks on interfaces and zones will still run. Add " ++
                "'--really-do-the-firewall-action' to run the modifications.",
            .{},
        );
    }
    try fwif.syncZone(prefix, fwzone_z, !args.really_do_the_fw_action);
}
