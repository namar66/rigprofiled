Name:           rigprofiled
Version:        0.1.0
Release:        1%{?dist}
Summary:        Safe, declarative system profile manager for Linux

License:        MIT OR Apache-2.0
URL:            https://github.com/namar66/rigprofiled
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.85
BuildRequires:  make
BuildRequires:  rustc >= 1.85

Recommends:     polkit
Recommends:     systemd

%description
rigprofiled is a lightweight, modular, and strictly declarative system profile
manager for Linux written in Rust. It manages sysctl, sysfs (tmpfiles.d),
pam_limits, systemd-resolved, and kernel boot arguments (grubby / rpm-ostree)
with atomic baseline snapshots and transactional LIFO rollback.

%prep
%autosetup -n %{name}-%{version}

%build
cargo build --workspace --release

%check
cargo test --workspace

%install
make install \
    DESTDIR="%{buildroot}" \
    PREFIX="%{_prefix}" \
    SYSCONFDIR="%{_sysconfdir}" \
    LOCALSTATEDIR="%{_localstatedir}"

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md CHANGELOG.md
%{_bindir}/rigprofilectl
%dir %{_datadir}/rigprofiled
%dir %{_datadir}/rigprofiled/catalog
%{_datadir}/rigprofiled/catalog/*.toml
%dir %{_datadir}/rigprofiled/profiles
%{_datadir}/rigprofiled/profiles/*.toml
%{_datadir}/polkit-1/actions/io.github.namar66.rigprofiled.policy
%dir %{_sysconfdir}/rigprofiled
%dir %{_sysconfdir}/rigprofiled/profiles
%dir %{_sharedstatedir}/rigprofiled

%changelog
* Wed Dec 30 2026 Martin <namar66@users.noreply.github.com> - 0.1.0-1
- Initial v0.1.0 release with rigprofilectl CLI, 5 MVP backends, declarative
  profile switching, baseline snapshots, LIFO rollback, and Polkit policy.
