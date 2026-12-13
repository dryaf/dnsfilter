# Linux releases and compatibility

## Try a package

Use `linux-amd64` for x86-64 or `linux-arm64` for AArch64. Each archive contains
a static executable, a loopback-only YAML example, startup instructions, a
Podman build context, Go build metadata, the [Apache 2.0 license](../LICENSE) and third-party notices. The standalone
binary uses the host CA certificates for encrypted upstreams.

Get the SHA-256 digest through a trusted channel. Checksums detect corruption.
Someone able to replace both the archive and its checksum can change both.
With the two archives and a trusted checksum file in the same directory, run

```sh
sha256sum -c SHA256SUMS
tar xzf dnsfilter-v1.0.0-linux-amd64.tar.gz
cd dnsfilter-v1.0.0-linux-amd64
./dns-filter -version -json
./dns-filter -configFile config.example.yml -checkConfig
```

Substitute `arm64` on AArch64. Follow [INSTALL.md](../packaging/INSTALL.md) to
start unprivileged on port 5300. The sample forwards queries to Cloudflare
over HTTPS. For managed installations, follow the [operator guide](operations.md)
to set up port 53, network access, service permissions and recovery.

## Compatibility in 1.x

The compatibility targets are the operator-facing interfaces below. Additions
can introduce new optional keys, flags and JSON fields. Readers should ignore
unknown response fields and check report versions. Record any required operator
action in [CHANGES](../CHANGES) before shipping a change.

| Interface | Behavior |
| --- | --- |
| YAML | Existing named resolvers without `protocol` use HTTPS with a URL and TLS otherwise. Plain DNS needs an explicit protocol. Empty or absent `allowed_clients` permits loopback only. Storage, reporting, profiles and the dashboard remain opt-in. |
| Commands | Documented flags, including `-configFile`, `-checkConfig`, `-checkPolicy` and `-admin`, retain their roles. Put flags before admin operands. Unexpected positional arguments outside admin commands now fail. |
| Version | `-version -json` returns `version`, `os`, `arch`, `go_version` and `schema_version`. Go may also record `revision` and `modified`. Missing VCS metadata means the source state is unknown. A modified build can differ from its reported commit. |
| Health | `/health` returns HTTP 200 and `OK` when the service is listening. Use `-checkDNS ADDRESS` to test actual UDP and TCP answers. `/metrics` keeps the integer counters `requests_total`, `blocked_total`, `errors_total` and `cache_hits`. |
| Diagnosis | Loopback `/diagnostics` and `-doctor -json` use report version 1 with a `findings` array. Use finding codes and severity for automation. Display text can change. |
| SQLite | v1.0.0 creates schema 7 and upgrades schemas 1 through 6. Schema 7 from v0.13 requires no migration. Newer or inconsistent schemas are refused. |

### Upgrade and rollback

1. Save the current binary or image, service configuration and YAML. Check the
   candidate with `-configFile /etc/dnsfilter.yml -checkConfig` and
   `-configFile /etc/dnsfilter.yml -checkPolicy` as the service user. The policy
   check rehearses migrations on a private copy.
2. With storage enabled, also run `-checkDatabase`. Stop the writer and take a
   [verified backup](../README.md#database-checks-and-recovery) with the installed
   version. Keep sufficient free space for the startup snapshot and migration.
3. Start the new version and check `-version`, `-checkDNS`, `-doctor -json` and
   the enabled features. Check a real peer separately. Startup preserves a
   verified pre-migration snapshot when upgrading an existing schema.
4. To roll back, stop the candidate and restore the previous release, YAML and
   matching database snapshot together. An older binary can reject a newer
   database. Follow the [restore procedure](../README.md#database-checks-and-recovery)
   for any remaining journal files. Check both DNS transports again.

## Build and verify locally

Use Linux amd64 or arm64, Go 1.27.5 or later, Python 3.9 or later and Make.
For the full suite, install the [development tools](../README.md#development)
and [Ansible prerequisites](operations.md#first-dns-installation). Put the Go
tool installation directory on `PATH`.

```sh
make dist
make verify-dist
```

`make dist` reads [service/VERSION](../service/VERSION) and writes two archives
and `SHA256SUMS` under `build/dist/v1.0.0/`. Only the explicit package files are
included. Keep that directory dedicated to the build. Go builds with a read-only
module graph, disabled cgo, baseline CPU targets and trimmed paths. Tar member
order, permissions, ownership and timestamps are fixed.

`make verify-dist` rebuilds in a private directory and compares both archives
and the checksum file byte for byte. Use the same source, Git revision, tags,
working tree status, Go toolchain, Python and zlib versions. It exercises the
reproduced native archive with temporary databases, local DNS fixtures and
loopback sockets. When v0.x tags are available locally, it also validates each
tagged sample configuration. The checks cover legacy YAML, rejection of newer databases,
occupied ports, probes, monitoring, SIGTERM and restart. The other architecture
is cross-compiled. Run the same check on its native host for runtime coverage.

`make release-check` runs module verification, vet, lint, uncached race tests,
the simulated deployment and recovery suites, packaging and verification.
These targets do not publish artifacts or connect to a gateway.

## Rehearse a WireGuard upgrade and rollback

On Linux with a running systemd user manager, kernel WireGuard support and
permission to create user and network namespaces, run the following in a
checkout with the `v0.9.1` tag. The test uses Git, tar, Go, Python, iproute2,
wireguard-tools, util-linux and `dig` from dnsutils.

```sh
make dist
make test-wireguard
```

The test verifies the archives, builds the previous version from its tag and
starts a temporary systemd user service. Two private network namespaces isolate
the gateway and peer. WireGuard generates ephemeral keys and carries the peer's
DNS requests to port 53. A local upstream supplies predictable test answers.
No SSH credentials, existing VPN, external DNS or host resolver changes are needed.

1. Start v0.9.1 with a fresh schema 6 database and add a deny rule. Run the
   candidate's gateway and policy checks while the old service is live.
2. Stop the old service and take a verified backup. Start the native package,
   verify schema 7 and add another deny rule. Confirm the pre-upgrade snapshot
   still holds schema 6 and the old binary rejects schema 7.
3. Restore the backup using v0.9.1, verify the displaced schema 7 database and
   restart v0.9.1. The original rule must still apply and the newer rule must
   have left active use.

Each phase checks health, the WireGuard handshake, bidirectional traffic,
allowed answers and blocked responses from the peer over UDP and TCP.
The test removes its temporary state on exit. This exercises the manual
backup and restore commands. The separate staging checks below cover actual
deployment automation, firewalls, external routing and container mounts.

## Before publishing

- Use a clean checkout with a release tag matching `service/VERSION`. Rebuild
  after tagging so Go records the intended revision and module version.
  Inspect `BUILD.txt`, `-version -json` and the checksum file.
- Verify the packaged Apache 2.0 license and review dependency notices in
  `THIRD-PARTY.txt` for both targets.
- Exercise native packages on both architectures and rehearse a fresh install,
  upgrade and rollback on staging with systemd, rootless Podman and a WireGuard
  peer. Follow the [rollout checklist](wireguard-dashboard-plan.md#verification-and-rollout).
- Distribute the verified archives and authenticate the checksum file through
  the release channel. Keep the matching rollback artifacts available.
