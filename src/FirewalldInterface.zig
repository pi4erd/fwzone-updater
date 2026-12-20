const Self = @This();

const std = @import("std");
const log = std.log.scoped(.firewalld_if);
const c_headers = @import("c_headers");

const iptools = @import("iptools.zig");
const Ip6AddrPrefix = iptools.Ip6AddrPrefix;
const isGUA = iptools.isGUA;

const fwDest = "org.fedoraproject.FirewallD1";
const fwPath = "/org/fedoraproject/FirewallD1";
const fwZone = "org.fedoraproject.FirewallD1.zone";

bus: *c_headers.sd_bus,

/// Initializes the sd_bus interface for the firewall interface.
///
/// NOTE: Potentially might break if two or more connections to dbus are made
/// simultaneously.
pub fn init() !Self {
    var bus: ?*c_headers.sd_bus = null;
    const res = c_headers.sd_bus_open_system(&bus);
    errdefer c_headers.sd_bus_close(bus);
    if (res < 0) {
        log.err("sd_bus_open_system: {s}", .{c_headers.strerror(-res)});
        return error.DBusOpenFail;
    }

    if (!isFirewalldRunning(bus.?)) {
        log.err("Firewalld is not running on this system.", .{});
        return error.NoFirewalldRunning;
    }

    return .{
        .bus = bus.?,
    };
}

fn isFirewalldRunning(bus: *c_headers.sd_bus) bool {
    var err: c_headers.sd_bus_error = .{};
    var reply: ?*c_headers.sd_bus_message = null;
    defer c_headers.sd_bus_error_free(&err);
    defer _ = c_headers.sd_bus_message_unref(reply);

    var ret: c_int = undefined;

    ret = c_headers.sd_bus_call_method(
        bus,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        &err,
        &reply,
        "s",
        fwDest,
    );

    var has: c_int = undefined;

    if (ret >= 0) {
        ret = c_headers.sd_bus_message_read(reply, "b", &has);
    }

    if (ret < 0) {
        log.err("Failed to check for firewalld: {s}", .{
            err.message orelse c_headers.strerror(-ret),
        });
        return false; // let's not fail this function
    }

    return has != 0;
}

fn fwCallStr(
    self: *Self,
    method: [:0]const u8,
    zone: [:0]const u8,
    src: [:0]const u8,
) !u32 {
    var err: c_headers.sd_bus_error = .{};
    var reply: ?*c_headers.sd_bus_message = null;
    defer c_headers.sd_bus_error_free(&err);
    defer _ = c_headers.sd_bus_message_unref(reply);

    const r = c_headers.sd_bus_call_method(
        self.bus,
        fwDest,
        fwPath,
        fwZone,
        method,
        &err,
        &reply,
        "ss",
        @as([*c]const u8, @ptrCast(zone)),
        @as([*c]const u8, @ptrCast(src)),
    );

    if (r < 0) {
        log.err("{s}({s}, {s}) failed: {s}", .{
            method,
            zone,
            src,
            err.message orelse c_headers.strerror(-r),
        });
        return error.FwCallError;
    }

    // cast into u32 is ok because all negatives are handled above
    return @intCast(r);
}

/// Syncs the firewalld zone to use IPv6 prefix as a source
pub fn syncZone(self: *Self, prefix: Ip6AddrPrefix, zone: [:0]const u8, dry_run: bool) !void {
    if (!dry_run) log.info("Syncing to prefix {f}", .{prefix});

    var ret: c_int = undefined;

    var err: c_headers.sd_bus_error = .{};
    var reply: ?*c_headers.sd_bus_message = null;
    defer c_headers.sd_bus_error_free(&err);
    defer _ = c_headers.sd_bus_message_unref(reply);

    ret = c_headers.sd_bus_call_method(
        self.bus,
        fwDest,
        fwPath,
        fwZone,
        "getSources",
        &err,
        &reply,
        "s",
        @as([*c]const u8, @ptrCast(zone)),
    );
    if (ret < 0) {
        log.err("getSources failed: {s}", .{
            err.message orelse c_headers.strerror(-ret),
        });
        return error.FwCallError;
    }

    var sources: [*c][*c]u8 = null;
    ret = c_headers.sd_bus_message_read_strv(reply, &sources);

    if (ret < 0) {
        log.err("read_strv failed: {s}", .{c_headers.strerror(-ret)});
        return error.ReadFailed;
    }

    var has: bool = false;
    var i: usize = 0;
    while (sources != null and sources[i] != null) : (i += 1) {
        const source = std.mem.span(sources[i]);

        // TODO: This ain't quite right, the parse fails. First, check how
        // the source even looks like
        const addr = Ip6AddrPrefix.parse(source) catch |e| {
            if (e == error.Ip4Address) continue;

            std.debug.panic(
                "Unexpected error {} when parsing " ++
                    "ip address ({s}) from sources.",
                .{ e, source },
            );
        };

        if (std.mem.eql(u8, &addr.v6.bytes, &prefix.v6.bytes)) {
            has = true;
        } else if (std.mem.containsAtLeastScalar(u8, source, ':', 1)) {
            if (isGUA(addr.v6)) {
                if (!dry_run) {
                    _ = try self.fwCallStr(
                        "removeSource",
                        zone,
                        source,
                    );
                } else {
                    log.warn("Dry-run: {f} source will be removed from zone {s}.", .{
                        addr,
                        zone,
                    });
                }
            }
        }
    }

    var buf: [64]u8 = undefined;
    const prefix_str = std.mem.printSentinel(
        &buf,
        "{f}",
        .{prefix},
        0,
    ) catch unreachable;

    if (!has) {
        if (!dry_run) {
            const call_result = try self.fwCallStr(
                "addSource",
                zone,
                prefix_str,
            );
            if (call_result == 0) {
                log.info("zone {s}: source {s}", .{ zone, prefix_str });
            }
        } else {
            log.warn("Dry-run: {s} will be added to sources of zone {s}", .{
                prefix_str,
                zone,
            });
        }
    }
}

pub fn deinit(self: *Self) void {
    c_headers.sd_bus_close(self.bus);
}
