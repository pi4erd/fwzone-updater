const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const target = b.standardTargetOptions(.{});

    const c_headers = b.addTranslateC(.{
        .root_source_file = b.path("c/headers.h"),
        .optimize = optimize,
        .target = target,
        .link_libc = true,
    }).createModule();
    c_headers.linkSystemLibrary("libsystemd", .{});

    const main = b.addModule("main", .{
        .optimize = optimize,
        .target = target,
        .root_source_file = b.path("src/fwzone_updater.zig"),
    });
    main.addImport("c_headers", c_headers);

    const exec = b.addExecutable(.{
        .name = "fwzone-updater",
        .root_module = main,
    });

    // Run
    const run_exec = b.addRunArtifact(exec);
    const run_step = b.step("run", "Runs the main executable");

    run_step.dependOn(&run_exec.step);

    run_exec.addPassthruArgs();

    // Install
    b.installArtifact(exec);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(
        b.path("systemd/fwzone-updater.service"),
        .prefix,
        "lib/systemd/system/fwzone-updater.service",
    ).step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(
        b.path("systemd/fwzone-updater.timer"),
        .prefix,
        "lib/systemd/system/fwzone-updater.timer",
    ).step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(
        b.path("default.conf"),
        .prefix,
        "etc/fwzone-updater.conf",
    ).step);
}
