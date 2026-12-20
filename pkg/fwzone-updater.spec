%global debug_package %{nil}

Name:           fwzone-updater
Version:        0.0.1
Release:        1%{?dist}
Summary:        Sync a firewalld zone source with the IPv6 GUA prefix
License:        MIT
Source0:        https://github.com/pi4erd/fwzone-updater/archive/refs/tags/v0.0.1.tar.gz
BuildRequires:  zig, pkgconfig(libsystemd), systemd-rpm-macros
Requires:       firewalld

%description
Sync a firewalld zone source with the IPv6 GUA prefix

%prep
%autosetup

%build
export ZIG_GLOBAL_CACHE_DIR=%{_builddir}/zig-cache
zig build -Doptimize=ReleaseSafe -Dcpu=baseline

%install
install -Dm755 zig-out/bin/fwzone-updater       %{buildroot}%{_bindir}/fwzone-updater
install -Dm644 systemd/fwzone-updater.service   %{buildroot}%{_unitdir}/fwzone-updater.service
install -Dm644 systemd/fwzone-updater.timer     %{buildroot}%{_unitdir}/fwzone-updater.timer
install -Dm644 default.conf                     %{buildroot}%{_sysconfdir}/fwzone-updater.conf

%post
%systemd_post fwzone-updater.timer
%preun
%systemd_preun fwzone-updater.timer
%postun
%systemd_postun_with_restart fwzone-updater.timer

%files
%{_bindir}/fwzone-updater
%{_unitdir}/fwzone-updater.service
%{_unitdir}/fwzone-updater.timer
%config(noreplace) %{_sysconfdir}/fwzone-updater.conf
