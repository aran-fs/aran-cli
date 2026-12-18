%global debug_package %{nil}

Name:           aran-cli
Version:        0.7.3
Release:        1%{?dist}
Summary:        Local cache client for Aran MetaServer (WebDAV, SMB2, NFSv3, P2P)

License:        MIT
URL:            https://aran.ivjn.us
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.26

%description
Cross-platform CLI and local caching gateway for Aran MetaServer (aran-client),
powered by aran-core.

Features include offline FIPS 203 ML-KEM key generation and AES-GCM-DET archive
encryption/verification, MetaServer upload/download/warm-up and small-file
packing/compaction, built-in WebDAV/SMB2/NFSv3 servers, and P2P UDP block swarm
acceleration.

%prep
%autosetup -n %{name}-%{version}

%build
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOCACHE="$PWD/.gocache"
export GOPATH="$PWD/.gopath"
go build -mod=vendor -trimpath \
  -ldflags="-s -w -X main.version=%{version}" \
  -o aran-cli ./cmd/aran-cli

%install
install -Dm0755 aran-cli %{buildroot}%{_bindir}/aran-cli
ln -sf aran-cli %{buildroot}%{_bindir}/aran-client

%check
%{buildroot}%{_bindir}/aran-cli --version
%{buildroot}%{_bindir}/aran-client --version

%files
%license LICENSE
%doc README.md
%{_bindir}/aran-cli
%{_bindir}/aran-client

%changelog
* Fri Dec 18 2026 Aran Maintainers <maintainers@aran.ivjn.us> - 0.7.3-1
- Comprehensive security, concurrency, SMB2/3, NFSv3, WebDAV, WinFsp, autonomy, cache, diagnostics, and packaging hardening

* Sat Dec 12 2026 Aran Maintainers <maintainers@aran.ivjn.us> - 0.7.2-1
- Harden block/manifest retries, integrity logging, singleflight cancellation isolation, and NFS/WinFsp write-open safety; add offline decrypt, remote fs commands, and opt-in debug/Sentry diagnostics

* Thu Dec 10 2026 Aran Maintainers <maintainers@aran.ivjn.us> - 0.7.1-1
- Default 4-thread parallel concurrency across fetch, download, upload, warm, cache fill, autonomy, compact/unpack, and verify

* Thu Dec 10 2026 Aran Maintainers <maintainers@aran.ivjn.us> - 0.7.0-1
- Add best-effort cache, regional autonomy (mTLS), domain acceleration & collaboration, single-share SMB2/3 with mDNS, and default cdn.ivjn.cn/meta

* Wed Dec 09 2026 Aran Maintainers <maintainers@aran.ivjn.us> - 0.6.3-1
- Initial RPM package for aran-cli
