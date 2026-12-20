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

    b.installArtifact(exec);

    const run_exec = b.addRunArtifact(exec);
    const run_step = b.step("run", "Runs the main executable");

    run_step.dependOn(&run_exec.step);

    run_exec.addPassthruArgs();
}
