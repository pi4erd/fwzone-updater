const builtin = @import("builtin");
const c_headers = @import("c_headers");
const std = @import("std");
const log = std.log.scoped(.iptools);
const linux = std.os.linux;

pub const Ip6AddrPrefix = struct {
    /// Internal std.Io.net.Ip6Address, mainly for formatting and storage.
    v6: std.Io.net.Ip6Address, // NOTE: could've used raw bytes but using this is convenient
    /// Prefix bits
    bits: u7, // up until 128

    /// Does a rough parsing of CIDR-formatted IPv6 to determine the bytes of
    /// the ip and the number of bits of the prefix.
    pub fn parse(s: []const u8) !@This() {
        const slash = std.mem.indexOfScalar(
            u8,
            s,
            '/',
        ) orelse return error.NotCIDR;
        const prefix = try std.fmt.parseInt(u7, s[slash + 1 ..], 10);
        const addr = std.Io.net.Ip6Address.parse(s[0..slash], 0) catch |e| {
            // this just checks if you can parse the ipv4, to differentiate it.
            _ = std.Io.net.Ip4Address.parse(s[0..slash], 0) catch {
                return e;
            };

            return error.Ip4Address;
        };

        return .{ .v6 = addr, .bits = prefix };
    }

    /// Formats the IPv6 addr in a CIDR format, with prefix specified.
    ///
    /// For example, if the IP is `fe80::1` and the prefix is `64`, the IP will
    /// be printed as `"fe80::1/64"`.
    pub fn format(self: *const @This(), writer: *std.Io.Writer) !void {
        const u = std.Io.net.Ip6Address.Unresolved{
            .bytes = self.v6.bytes,
            .interface_name = null,
        };

        return writer.print("{f}/{d}", .{ u, self.bits });
    }

    pub fn maskPrefix(self: @This(), prefix_bits: u7) !@This() {
        if (prefix_bits > self.bits) {
            log.err(
                "Cannot mask prefix: bit length of IP ({f}) is lower than desired ({d})",
                .{ self, prefix_bits },
            );
            return error.PrefixBitsTooHigh;
        }

        const to_write_bytes = prefix_bits / 8;

        var mask: [16]u8 = std.mem.zeroes([16]u8);
        for (0..to_write_bytes) |i| {
            mask[i] = 0xFF;
        }

        const rem = prefix_bits - to_write_bytes * 8;
        for (0..rem) |i| {
            mask[to_write_bytes] |= @as(u8, 1) << @intCast(7 - i);
        }

        var result: Ip6AddrPrefix = .{
            .v6 = self.v6,
            .bits = prefix_bits,
        };

        for (0..mask.len) |i| {
            result.v6.bytes[i] &= mask[i];
        }

        return result;
    }
};

pub fn isGUA(addr: std.Io.net.Ip6Address) bool {
    return (addr.bytes[0] & 0xe0) == 0x20;
}

// iterator instead of macros, because NLMSG_NEXT has compile error with translate-c
const NlMsgIterator = struct {

    // NLMSG_ALIGN
    const nlmsg_align_to = 4;
    const hdr_len = std.mem.alignForward(
        usize,
        @sizeOf(linux.nlmsghdr),
        nlmsg_align_to,
    );

    buf: []align(4) const u8,

    pub const Msg = struct {
        hdr: *const linux.nlmsghdr,
        payload: []const u8,
    };

    pub fn next(self: *@This()) ?Msg {
        // NLMSG_OK
        if (self.buf.len < @sizeOf(linux.nlmsghdr)) return null;
        const hdr: *const linux.nlmsghdr = @ptrCast(self.buf.ptr);
        if (hdr.len < @sizeOf(linux.nlmsghdr) or hdr.len > self.buf.len) return null;

        const payload = self.buf[hdr_len..hdr.len];

        // NLMSG_NEXT
        const adv = std.mem.alignForward(
            usize,
            hdr.len,
            nlmsg_align_to,
        );
        self.buf = @alignCast(self.buf[@min(adv, self.buf.len)..]);

        return .{ .hdr = hdr, .payload = payload };
    }
};

const RTAIterator = struct {
    buf: []const u8,

    const Attr = struct {
        type: u16,
        data: []const u8,
    };

    pub fn next(self: *@This()) ?Attr {
        const rta_hdr = @sizeOf(linux.rtattr);
        if (self.buf.len < rta_hdr) return null;

        const len = std.mem.readInt(
            u16,
            self.buf[0..2],
            .little,
        );
        const typ = std.mem.readInt(
            u16,
            self.buf[2..4],
            .little,
        );
        if (len < rta_hdr or len > self.buf.len) return null;

        const data = self.buf[rta_hdr..len];

        const adv = std.mem.alignForward(usize, len, 4);
        self.buf = self.buf[@min(adv, self.buf.len)..];

        return .{ .type = typ, .data = data };
    }
};

fn tryGetAddr(m: NlMsgIterator.Msg, desired_idx: u32) ?Ip6AddrPrefix {
    if (m.payload.len < @sizeOf(c_headers.ifaddrmsg)) return null;
    const ifa: *const c_headers.ifaddrmsg = @ptrCast(@alignCast(m.payload.ptr));
    var flags: u32 = ifa.ifa_flags;

    if (ifa.ifa_family != linux.AF.INET6 or ifa.ifa_scope != c_headers.RT_SCOPE_UNIVERSE) {
        return null;
    }

    if (ifa.ifa_index != desired_idx) {
        return null;
    }

    const attrs_off = std.mem.alignForward(
        usize,
        @sizeOf(c_headers.ifaddrmsg),
        4,
    );
    if (m.payload.len < attrs_off) return null;

    var addr_bytes: ?[]const u8 = null;
    var it: RTAIterator = .{ .buf = m.payload[attrs_off..] };
    while (it.next()) |rta| {
        if (rta.type == c_headers.IFA_ADDRESS and rta.data.len == 16) {
            addr_bytes = rta.data;
        } else if (rta.type == c_headers.IFA_FLAGS and rta.data.len == @sizeOf(u32)) {
            flags = std.mem.readInt(
                u32,
                rta.data[0..4],
                builtin.cpu.arch.endian(),
            );
        }
    }

    // use only stable addresses
    const are_flags_invalid = (flags &
        (c_headers.IFA_F_TEMPORARY |
            c_headers.IFA_F_DEPRECATED |
            c_headers.IFA_F_TENTATIVE)) != 0;

    if (addr_bytes == null or are_flags_invalid) {
        return null;
    }

    var bytes_slice: [16]u8 = undefined;
    @memcpy(&bytes_slice, addr_bytes.?);
    const addr = std.Io.net.Ip6Address{
        .bytes = bytes_slice,
        .port = 0,
        .interface = .{ .index = desired_idx },
    };

    return .{
        .v6 = addr,
        .bits = @intCast(ifa.ifa_prefixlen),
    };
}

pub fn findGUA(ifname: [:0]const u8) !?Ip6AddrPrefix {
    const idx = c_headers.if_nametoindex(ifname);
    if (idx == 0) {
        log.err("Unknown interface: {s}", .{ifname});
        return error.UnknownInterface;
    }

    const seq = 1;
    const ReqType = extern struct {
        nh: linux.nlmsghdr,
        ifa: c_headers.ifaddrmsg,
    };
    var ret: usize = undefined;

    ret = linux.socket(
        linux.AF.NETLINK,
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC,
        linux.NETLINK.ROUTE,
    );
    if (linux.errno(ret) != .SUCCESS) return error.SocketError;

    const fd: i32 = @intCast(ret);
    defer _ = linux.close(fd);

    var local: linux.sockaddr.nl = .{
        .family = linux.AF.NETLINK,
        .groups = 0,
        .pid = 0,
    };
    ret = linux.bind(
        fd,
        @ptrCast(&local),
        @sizeOf(linux.sockaddr.nl),
    );
    if (linux.errno(ret) != .SUCCESS) return error.BindError;

    var req = std.mem.zeroes(ReqType);
    var kernel: linux.sockaddr.nl = .{
        .family = linux.AF.NETLINK,
        .groups = 0,
        .pid = 0,
    };

    req.nh.len = c_headers.NLMSG_LENGTH(@sizeOf(c_headers.ifaddrmsg));
    req.nh.type = .RTM_GETADDR;
    req.nh.flags = linux.NLM_F_REQUEST | linux.NLM_F_DUMP;
    req.nh.seq = seq;
    req.ifa.ifa_family = linux.AF.INET6;

    const bytes: []u8 = std.mem.asBytes(&req);
    ret = linux.sendto(
        fd,
        bytes.ptr,
        req.nh.len,
        0,
        @ptrCast(&kernel),
        @sizeOf(linux.sockaddr.nl),
    );

    if (linux.errno(ret) != .SUCCESS) {
        const errmsg = c_headers.strerror(@backingInt(linux.errno(ret)));
        log.err("sendto error: {s}", .{errmsg});
        return error.SendToError;
    }

    // alignment is important for NmMsgIterator.buf
    var buffer: [8192]u8 align(4) = undefined;

    while (true) {
        var iov: std.posix.iovec = .{
            .base = &buffer,
            .len = buffer.len,
        };
        var msg: linux.msghdr = .{
            .iov = @ptrCast(&iov),
            .iovlen = 1,
            .control = null,
            .controllen = 0,
            .flags = 0,
            .name = null,
            .namelen = 0,
        };

        ret = linux.recvmsg(fd, &msg, 0);
        switch (linux.errno(ret)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |e| {
                const errmsg = c_headers.strerror(@backingInt(e));
                log.err("Receive error: {s}", .{errmsg});
                return error.ReceiveError;
            },
        }

        if (msg.flags & linux.MSG.TRUNC != 0) {
            log.err("netlink message truncated", .{});
            return error.ReceiveError;
        }

        const len = ret;
        var it: NlMsgIterator = .{ .buf = buffer[0..len] };
        while (it.next()) |m| {
            if (m.hdr.seq != seq) continue;
            switch (m.hdr.type) {
                .DONE => return null,
                .ERROR => {
                    const e: *const c_headers.nlmsgerr = @ptrCast(@alignCast(m.payload.ptr));
                    log.err(
                        "netlink error: {s}",
                        .{c_headers.strerror(-e.@"error")},
                    );
                    return error.NetlinkError;
                },
                .RTM_NEWADDR => {
                    const res = tryGetAddr(m, idx);

                    if (res) |addr| {
                        if (!isGUA(addr.v6)) continue;

                        // NOTE: We return first fitting address for now. Better
                        // alternative might be collecting and sorting addresses
                        // by their remaining lifetime.
                        return addr;
                    }
                },
                else => {},
            }
        }
    }

    return null;
}
