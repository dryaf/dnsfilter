# DNS Filter & Proxy

A high-performance, production-ready DNS proxy written in Go. This service acts as a middleware that filters traffic based on categories (Malware, Porn, Ads), caches responses for performance, and forwards legitimate requests to specific upstream resolvers (supporting DNS-over-HTTPS).

It runs as a system service or a rootless Podman container on Linux servers, protecting VPN gateways (WireGuard) or local networks.

## v1.0 Linux packages

Run `make dist` and `make verify-dist` to build and check static Linux amd64 and arm64 archives under `build/dist/v1.0.0/`. Each includes a loopback-only example for port 5300. Run `./dns-filter -version -json` inside the unpacked directory to identify the build and supported database schema. See [packages, compatibility and upgrades](docs/releases.md) and the [WireGuard rollback rehearsal](docs/releases.md#rehearse-a-wireguard-upgrade-and-rollback).

## WireGuard quickstart

On a Debian or Ubuntu controller with Go 1.27.5 or later and verified SSH access to your existing wg0 gateway, run

```bash
sudo apt install make
sudo apt install python3 python3-yaml ansible openssh-client
make setup SSH_HOST=operator@gateway
```

Replace the example target with your SSH account and gateway. Review the proposed changes before confirming. See [installation and operational reliability](docs/operations.md) for upgrades, `make doctor`, `make recover` and rootless Podman instructions. **v1.0.0 keeps schema 7 from v0.13.0 and upgrades older databases on startup.** [Back up the current database](#database-checks-and-recovery) with the matching binary before upgrading. Existing service YAML still works.

## Features

*   **Category Blocking:** Toggleable filters for Malware, Adult Content, and Advertisements.
*   **[Local filtering](docs/local-filtering.md)** with opt-in HaGeZi, hosts and domain-only Adblock feeds, automatic refresh and [scheduled allow and block rules](docs/local-filtering.md#schedule-a-rule).
*   **Split-Horizon Resolution:** Routes traffic to different upstream resolvers based on the type of content being filtered.
*   **Protocol Support:**
    *   **Downstream:** Listens on both **UDP** and **TCP** (RFC compliant).
    *   **Upstream:** Supports UDP DNS with TCP fallback, TCP DNS, **DNS-over-TLS (DoT)** and **DNS-over-HTTPS (DoH)**.
*   **Client Access:** Loopback plus explicitly allowed client networks; unauthorized requests receive REFUSED before any cache or upstream access.
*   **Performance:**
    *   The in-memory TTL cache evicts the least recently used entry at capacity.
    *   Concurrent requests for the same cache key share one upstream lookup. Profiles, rule changes and DNSSEC flags stay isolated.
    *   A confirmed primary block can return while the ad resolver is still pending. Positive answers require all configured checks to succeed.
    *   DNS TTLs account for both local cache time and HTTP `Age` on DoH responses.
    *   Combined filter decisions expire with the shortest resolver lifetime, including time spent waiting for another resolver. The same limit is sent to clients.
    *   NXDOMAIN and NODATA responses with a SOA use the smaller of its TTL and MINIMUM for negative caching; responses without a usable lifetime are not cached.
*   **[WireGuard setup and upgrades](docs/wireguard-setup.md)** with a private configuration generator, per-peer access checks and a gateway preflight before activation.
*   **[Network profiles](docs/profiles.md)** with guided editing, single-device exceptions, IPv4 and IPv6 assignments, and side-by-side testing before you apply changes.
*   **[Private WireGuard dashboard](docs/dashboard.md)** with per-address activity charts, searchable blocks and optional authenticated HTTPS administration. Both web listeners default to off.
*   **Observability:** Built-in HTTP server for **JSON metrics** (`/metrics`) and Health Checks (`/health`).
*   **Resilience:**
    *   Panic recovery middleware.
    *   Self-healing deployment (bootstraps DNS if broken).
    *   Staged configuration validation, atomic binary replacement, UDP/TCP readiness checks, and rollback of the previous deployment on failure.
    *   Startup errors terminate the service; SIGINT/SIGTERM stop DNS and HTTP listeners together.

## Prerequisites

### Local Development
*   **Go:** Version 1.27.5 or higher, including the `crypto/x509` security fix for GO-2026-6809. The version requirement in `go.mod` also applies to deployment builds.
*   **Make:** For build automation.
*   **Development tools:** `make deps` installs the versions pinned in the Makefile: golangci-lint v2.15.0, lefthook v2.2.2 and govulncheck v1.9.0. The linter configuration uses the v2 schema.

### Ansible Deployment Target
*   **OS:** Ubuntu/Debian (systemd based).
*   **Access:** SSH with sudo privileges.
*   **Ansible:** Install Ansible with the `community.general` collection on the controller. The playbook builds for Linux amd64 or arm64 according to the gateway architecture.

## Configuration

### 1. Environment Variables (`.env`)
Create a `.env` file in the root directory to define your deployment target:

```bash
cp -n .env-sample .env
```

**Content:**
```ini
SSH_HOST=root@your-server-ip
SSH_PORT=22
```

### 2. Service Configuration (`config.yml`)
The shipped `config.yml` accepts DNS from loopback only and has no whitelist exceptions. **Before deploying to WireGuard**, set `allowed_clients` to your actual tunnel network. For example, use `allowed_clients: [10.99.0.0/24]` if that is the network assigned to your peers. The `WG=yes` flag configures the firewall and service dependencies. It does not grant DNS access.

**New WireGuard gateway** — For a gateway at `10.99.0.1` with peers in `10.99.0.0/24`, run these commands from the repository root. Substitute your actual peer subnet and a real peer IP. Setup creates a private `config.local.yml` and refuses to replace an existing file. The personal dashboard and admin listener remain disabled.

```bash
make setup-wg WG_NETWORK=10.99.0.0/24
make check WG=yes PEER=10.99.0.2
make preflight WG=yes
```

**Existing gateway** — Skip `setup-wg`. Keep your current YAML and set `DNSFILTER_CONFIG=/absolute/path/to/your.yml` in `.env`. Run the check and preflight commands above. After reviewing the output, use `make deploy WG=yes` to install or upgrade. See the [WireGuard guide](docs/wireguard-setup.md) for troubleshooting and recovery.

Make uses `DNSFILTER_CONFIG` when specified. With `WG=yes` it otherwise selects `config.local.yml` if present, falling back to `config.yml`. Without WireGuard, the default is `config.yml`. The commands print the selected path. If invoking Ansible directly, export `DNSFILTER_CONFIG` to select a private file.

The shipped defaults include the following settings.

```yaml
listen_addr: 0.0.0.0:53
metrics_addr: 127.0.0.1:8080 # JSON metrics and health check
request_timeout: 4s
cache_size: 10000           # In-memory cache capacity

allowed_clients: []

filter_malware: true
filter_porn: true
filter_ads: true

whitelist: []

# Upstream Resolvers
resolver_unfiltered:
  name: cloudflare
  addr: 1.1.1.1:443
  url: https://1.1.1.1/dns-query # Uses DoH

resolver_anti_malware:
  name: cloudflare-malware
  addr: 1.1.1.2:443
  url: https://1.1.1.2/dns-query

resolver_anti_porn:
  name: cloudflare-family
  addr: 1.1.1.3:443
  url: https://1.1.1.3/dns-query

resolver_anti_ads:
  name: adguard
  addr: 94.140.14.14:443
  url: https://dns.adguard-dns.com/dns-query
```

DNS always permits loopback clients. Omitting `allowed_clients`, or setting it to an empty list, permits only loopback. This restriction applies to UDP and TCP independently of the host firewall. Use one YAML document and explicit lists. A blank or null access list is invalid. Use a network address such as `10.99.0.0/24` or a single address with `/32` or `/128`. The service rejects host bits in access networks such as `10.99.0.2/24`. Metrics bind to loopback by default.

Startup rejects missing required resolvers, null resolver entries, invalid addresses or client networks, negative timeouts/cache sizes, and non-HTTPS DoH URLs. The selected primary resolver is `resolver_anti_porn` when `filter_porn` is enabled, otherwise `resolver_anti_malware` when `filter_malware` is enabled, otherwise `resolver_unfiltered`. With ads filtering enabled, upstream and hybrid modes require `resolver_anti_ads`. Local mode can omit it. Any whitelist requires `resolver_unfiltered`.

Filtering recognizes NXDOMAIN, unspecified IP addresses, and policy-related Extended DNS Errors, including AdGuard's `Filtered` response for TXT/MX/HTTPS records. Failed filter checks produce SERVFAIL instead of allowing or caching an unchecked positive answer. Confirmed blocks take precedence over another upstream's failure. Whitelist matching is case-insensitive and uses only the unfiltered resolver; an outage does not remove the exception.

The optional resolver `protocol` selects the upstream transport:

| `protocol` | Transport | Additional configuration |
| --- | --- | --- |
| `udp` | Plain DNS, with TCP retry for truncated responses | `addr` |
| `tcp` | Plain DNS over TCP | `addr` |
| `tls` | DNS over TLS | `addr`, optionally `tls_server_name` for the certificate hostname |
| `https` | DNS over HTTPS | `addr` and an absolute HTTPS `url` |

Without `protocol`, a resolver with `url` uses HTTPS; otherwise it keeps the existing TLS default. Plain DNS must be selected explicitly, for example:

```yaml
resolver_unfiltered:
  protocol: udp
  addr: 1.1.1.1:53
```

Upstream `addr` must contain a literal IP and a nonzero port. HTTPS connections use this address directly, avoiding a bootstrap dependency on the system resolver.

The proxy checks each upstream reply against the original question, opcode and transaction ID before using it for filtering or caching. DNS names match case-insensitively. DoH replies may use a zero transaction ID.

DNS server cookies are specific to an upstream. Each upstream exchange starts with the client-cookie portion only and can answer one `BADCOOKIE` challenge with that upstream's server cookie. Retries share the original request deadline. DoH response bodies are limited to 65,535 bytes, including streamed responses without a `Content-Length`.

The proxy removes upstream EDNS padding and limits UDP replies to the client's advertised size, with a 512-byte minimum and a 1,232-byte maximum. Clients can retry truncated replies over TCP. If a compressed TCP reply still exceeds 65,535 bytes, the proxy returns SERVFAIL.

### WireGuard dashboard

See [dashboard setup and access controls](docs/dashboard.md) to enable the personal page at `http://10.99.0.1/`. It keeps recent blocks and counters in memory for each eligible tunnel address. Expand a [block explanation](docs/dashboard.md#understand-a-block) to see the evidence recorded at the time of the request. With administration enabled, a peer can send one blocked domain to the administrator for review.

The separate HTTPS dashboard includes a visual policy check, resolver timings, change history and one-click undo for the latest eligible edit. Test recurring rules at a chosen UTC time in Rules, Diagnostics or a profile draft. Admin access requires SQLite, an explicit admin CIDR, a certificate and a password hash. Configure host ingress on wg0 before enabling either listener.

### Optional SQLite storage

Storage is disabled by default. Existing configurations create no database directory or files. Enable it with this section in `config.yml`.

```yaml
database:
  enabled: true
  path: /var/lib/dnsfilter/dnsfilter.db
  cleanup_interval: 1h
```

Only `enabled` is needed to use the defaults shown. Use a clean absolute file path and a positive Go duration. Unknown fields in the database and resolver sections fail validation. **[Schema 7](internal/storage/migrations/007_filtering.sql)** adds recurring rule schedules and feed formats. It includes profiles, network assignments, independent default and profile list selections and scoped rules alongside the shared admin revision and display preference. It retains optional anonymous hourly statistics and upstream observations alongside list revisions, memberships, rules and update history. Both collection options default to off. DNS answers stay in memory and requests never wait for SQLite. See [statistics and privacy](docs/statistics.md) before enabling storage of blocked hostnames.

Use a dedicated local directory owned by the service account (mode `0700`) with private files (`0600`). Keep the configuration and executable outside this directory. Each gateway needs its own database. The service holds an exclusive lock on `<path>.lock` while running. Leave the lock file in place after shutdown.

Startup checks integrity, schema history and available space before serving. It applies embedded migrations in a transaction and saves a verified `.before-v<version>-<timestamp>` snapshot before upgrading an existing schema. Incompatible, corrupt, busy or unwritable required state can prevent startup. Each connection enables foreign keys and waits up to one second for a SQLite lock. The service serializes writes and periodically checkpoints the write-ahead log (WAL). A maintenance failure is logged and retried on the next interval. Cache cleanup and database maintenance stop with the service.

### Filtering profiles by network

Use [network profiles](docs/profiles.md) to apply policies to WireGuard ranges or individual devices. Enable SQLite and `profiles.enabled`, then open **Administration → Profiles**. Create a profile, assign a device or network and choose **Preview changes**. Compare a test IP and optional domain before choosing **Apply changes**. Advanced YAML and the CLI remain available. The gateway policy remains the default. Profile selection never grants access.

### Local filtering and public lists

Start with `blocklists.mode: upstream` and storage enabled. To opt in to HaGeZi Multi Normal, merge this section into the existing configuration.

```yaml
blocklists:
  mode: upstream
  seed_presets: [hagezi-normal]
```

Check the first import with `sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -admin list`. Once the revision is ready, switch to `hybrid` for local checks followed by both resolvers on misses, or `local` for primary-only misses. Keep `filter_ads: true` to apply public lists. See the [operator guide](docs/local-filtering.md) for rule precedence, file imports, refresh controls, offline use and rollback.

### Database checks and recovery

`-checkConfig` validates YAML without accessing the database. Its JSON includes `database_path` when enabled. `-checkDatabase` checks compatibility and space without migrating. A missing database is valid on a first install. Allow at least 1 MiB free plus space for snapshots, migration work and WAL growth.

Before restarting with a changed configuration, run `sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -checkPolicy` on the gateway with the candidate binary and YAML. With storage enabled, this checks migrations, presets, lists and profiles on a private temporary copy of SQLite, including committed changes in the WAL. It uses an empty database for a first install. Provide enough space in the service user's temporary directory (`TMPDIR`) for the copy and migration work. It leaves the original policy intact and opens no listeners. Live startup still checks TLS files and port availability. See [offline list recovery](docs/local-filtering.md#recover-a-missing-default-list) if local or hybrid filtering has no active default list.

For a manual snapshot on an Ansible host, keep the matching executable and YAML and use a new backup filename each time. Run database commands as the service account. Substitute the configured DNS address for the final probe.

```bash
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -checkDatabase
sudo systemctl stop dns-filter
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml \
  -backupDatabase /var/lib/dnsfilter/pre-upgrade.db
sudo systemctl start dns-filter
/usr/local/bin/dns_filter -checkDNS 127.0.0.1:53
```

Backup uses [SQLite VACUUM INTO](https://sqlite.org/lang_vacuum.html#vacuuminto) and verifies the result before publishing it. Copy the completed snapshot to protected storage. Copying a live main file alone can lose committed WAL data.

To roll back, stop the service and run the following command using a binary that understands the backup schema. Restore the matching executable and YAML before restarting.

```bash
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml \
  -restoreDatabase /var/lib/dnsfilter/pre-upgrade.db
```

Restore verifies a temporary copy, preserves any existing main file as `.previous-<timestamp>` and atomically installs the verified copy. If journals remain after a crash, restore refuses to mix them with a snapshot. Preserve the entire old directory, prepare a clean service-owned directory, then restore from a verified backup outside it. Check ownership, start the service and repeat the UDP and TCP probe. Retain recovery files until verification succeeds.

## Development

The project uses a `Makefile` to standardize development tasks.

YAML parsing uses the maintained `go.yaml.in/yaml/v3` package; duplicate configuration keys are rejected. Logging uses Go's standard `log/slog` package. Dependency versions are recorded in `go.mod` and `go.sum`.

```bash
# Install linter and tools
make deps

# Run tests with race detection and coverage
make test

# Measure DNS and million-entry blocklist performance locally
make bench
make bench-lists

# Test deployment recovery using temporary files and simulated service management
make test-deploy

# Lint the code
make lint

# Format code and imports using the configured v2 formatter
make format

# Build binary locally (to verify compilation)
make build

# Run the complete local release checks, including both Linux packages
make release-check

# Exercise a real isolated WireGuard peer and systemd service after packaging
make test-wireguard
```

## Deployment

Deployment is handled via **Ansible**, wrapped by Make commands for convenience. The playbook handles dependencies (`ufw`, `libcap`), optional WireGuard firewall rules, and systemd configuration. DNS client access is enforced by the service's `allowed_clients` setting even if UFW is inactive.

Full deployments and config-only updates run the [gateway preflight](docs/wireguard-setup.md) before changing files, firewall rules, the running service or system DNS. To preview a full deployment independently, use `make preflight` with the same `WG` value. After activation, the playbook probes actual DNS responses over UDP and TCP. Selecting local system DNS additionally requires a successful probe of `127.0.0.1:53`. A failure triggers rollback of the binary, configuration, unit, resolver file (including symlinks), and service state.

On a failed first install, rollback verifies that the service is stopped and disabled before removing its unit. If rollback fails, the error identifies the failed task and the staging directory containing the files for manual recovery.

The checks are also available directly:

```bash
./service/dns_filter_linux -checkConfig -configFile "${DNSFILTER_CONFIG:-config.yml}"
./service/dns_filter_linux -checkDNS 127.0.0.1:53
```

`-checkConfig` validates without opening listeners and prints the configured listen address as JSON. `-checkDNS` checks both transports by querying the root NS records. The local deployment tests simulate the service manager and readiness outcomes while exercising real Ansible file operations and the binary's configuration validator.

With storage enabled, Ansible checks compatibility and space and rehearses migration and policy loading on a private SQLite copy before live changes. It provisions the default state directory for the service user. For a custom location, set `target_state_dir` to the dedicated parent or provision it yourself. A binary upgrade stops the writer and takes a temporary snapshot of existing state. Failed activation restores the snapshot before restarting the old service. An incomplete rollback reports the retained recovery paths. Config-only updates preserve the database.

### Full Deployment
Builds the binary, uploads it, installs system dependencies, and restarts the service.

```bash
make deploy
```

### WireGuard Support
If you are running this on a WireGuard VPN server, enable the `WG` flag to automatically allow DNS over both UDP and TCP on port 53 of the `wg0` interface. TCP is required when an answer exceeds the client's UDP limit.

```bash
make deploy WG=yes
```

Full deployments update existing systemd units from `templates/dns-filter.service.j2`. `WG=yes` adds a dependency on `wg-quick@wg0.service`; a subsequent full deployment with `WG=no` removes it. The [private dashboard](docs/dashboard.md) requires `WG=yes` and active UFW for Ansible deployments. Use `make deploy-config WG=yes` for its config-only updates.

### Fast Config Update
If you only changed your configuration (e.g., added a whitelist domain), use this to upload the config and reload the service without rebuilding the binary.

```bash
make deploy-config
```

Use a full deployment when upgrading the binary/configuration schema or changing the WireGuard service dependency. Config-only updates preserve the installed unit.

When upgrading an older installation, run `make deploy` once before `make deploy-config`. Use `WG=yes` on both commands for WireGuard. The installed binary must support `-checkGateway` for config-only updates, introduced in v0.7.0.

## Container Deployment with dryaf/deploy

[`dryaf/deploy`](https://github.com/dryaf/deploy) can manage dnsfilter as a rootless Podman Quadlet service. The supplied `deploy.yaml.example` uses its **binary** mode: Go builds `./service` locally, then the target builds `Containerfile` with the executable. The runtime image contains the static binary and CA certificates for HTTPS/TLS upstreams. Its Distroless base is pinned by digest, and it runs as UID/GID 65532 with a read-only root filesystem.

Copy and configure the deployment template:

```bash
cp deploy.yaml.example deploy.yaml
```

Set the SSH host/user, `target_dir`, and `build.arch` (`amd64` or `arm64`) in `deploy.yaml`. Configure the actual client networks and resolvers in the YAML artifact. To use `config.local.yml`, update both the artifact name and the mount source in `deploy.yaml`. Podman does not use `DNSFILTER_CONFIG`. The local `deploy.yaml` is ignored by Git. `deploy` transfers `config.yml` as a separate artifact and mounts it read-only at `/etc/dnsfilter.yml`; `.dockerignore` excludes configuration from the image build context. The user namespace mapping lets the container read a configuration owned by the deployment user even with mode `0600`.

### Host Setup

Prepare rootless Podman, Quadlet, SSH access, and the systemd user manager with lingering according to the [deploy setup instructions](https://github.com/dryaf/deploy). The service uses **host networking**, preserving source IPs for `allowed_clients`. DNS binds directly to the configured host address over UDP and TCP; the template disables HTTP routing. With the default configuration, metrics are available on the host's `127.0.0.1:8080`.

Rootless processes can bind port 53 only if the host's `net.ipv4.ip_unprivileged_port_start` is at most 53. Check it first:

```bash
sysctl net.ipv4.ip_unprivileged_port_start
```

If its value is greater than 53, an administrator can persist the required setting on the target:

```bash
printf '%s\n' 'net.ipv4.ip_unprivileged_port_start=53' | sudo tee /etc/sysctl.d/90-dnsfilter-rootless.conf
sudo sysctl -p /etc/sysctl.d/90-dnsfilter-rootless.conf
```

This permits **all local unprivileged users** to bind ports 53 and above. Keep an existing lower value. Ensure the configured DNS and metrics ports are free and allow inbound UDP/TCP 53 only from the intended VPN/LAN networks in the host firewall. For testing without changing this setting, choose a high port such as `1053` in both `config.yml` and `quadlet.health_cmd`.

### Persistent storage with Podman

When enabling SQLite, create the state directory as the deployment user on the target and uncomment the matching volume in `deploy.yaml`. Keep it outside the release and build directories. The existing user namespace maps the deployment account to UID/GID 65532.

```bash
install -d -m 0700 "$HOME/.local/share/dnsfilter"
```

For the local run command below, add `-v "$HOME/.local/share/dnsfilter:/var/lib/dnsfilter:rw,Z"` before the image. Mount the whole directory so the WAL and shared-memory files stay together. The root filesystem and YAML remain read-only.

Before replacing a container, retain the previous image and YAML. Stop the service and take a snapshot with the current image. This example uses the local image and config.

```bash
podman run --rm --network none --read-only \
  --userns=keep-id:uid=65532,gid=65532 \
  --cap-drop=all --security-opt=no-new-privileges \
  -v "$PWD/config.yml:/etc/dnsfilter.yml:ro,Z" \
  -v "$HOME/.local/share/dnsfilter:/var/lib/dnsfilter:rw,Z" \
  localhost/dnsfilter:local /dns-filter -configFile /etc/dnsfilter.yml \
  -backupDatabase /var/lib/dnsfilter/pre-upgrade.db
```

Image rollback leaves the persistent mount in place. If the schema changed, keep the candidate stopped, repeat this command with `-restoreDatabase` using the saved image and YAML, then start the previous release and run its health check. Follow the [recovery steps](#database-checks-and-recovery) if journals remain.

### Release and Operation

```bash
deploy validate production
deploy --dry-run release v0.1.1 production
deploy release v0.1.1 production
deploy status production
deploy logs production
```

Replace `v0.1.1` with a release tag at the current commit and use a clean, committed checkout. The dry run validates and prints the plan; the actual release may push the Git tag and changes the remote service. The Quadlet health command uses Podman's explicit `CMD` prefix to run `/dns-filter -checkDNS` without a shell and check both DNS transports. Keep its address aligned with `listen_addr` when changing the DNS binding. Process failures trigger a systemd restart; failed releases use deploy's rollback handling.

When replacing an existing Ansible installation, prepare the host first and pull the exact `FROM` image from `Containerfile` on the target as the deployment user while the old DNS service is still running. Stop the old **system** service (`sudo systemctl stop dns-filter`) for the cutover, then release the container. If the release fails, restart that old service. After a successful release, disable the old system service to avoid port conflicts after reboot. Container deployments manage their own user service; they do not perform the Ansible playbook's firewall or `/etc/resolv.conf` setup.

### Local Image

```bash
make container-build
# Optional: CONTAINER_ENGINE=docker or CONTAINER_ARCH=arm64

podman run -d --name dns-filter --network host --read-only \
  --userns=keep-id:uid=65532,gid=65532 \
  --cap-drop=all --security-opt=no-new-privileges \
  -v "$PWD/config.yml:/etc/dnsfilter.yml:ro,Z" \
  --health-cmd='CMD /dns-filter -checkDNS 0.0.0.0:53' \
  --health-interval=60s --health-timeout=5s --health-retries=3 \
  localhost/dnsfilter:local

podman healthcheck run dns-filter
podman logs dns-filter
podman stop dns-filter
```

These commands use the same host-network and port requirements as the deployment template. `make container-build` assembles a minimal context under `build/container`; `CONTAINER_IMAGE` overrides the image tag.

The base version is **Debian 13** (`static-debian13`); `nonroot` selects the variant, and the SHA-256 digest fixes its exact multi-architecture image index. A changed tag cannot silently replace the pinned image. For a base update, resolve the new digest, verify the [official Distroless signing identity](https://github.com/GoogleContainerTools/distroless#how-do-i-verify-distroless-images), review the change, then rebuild and test. With Cosign installed, verify the reference currently in `Containerfile` using:

```bash
base_image=$(awk '$1 == "FROM" { print $2 }' Containerfile)
cosign verify "$base_image" \
  --certificate-oidc-issuer https://accounts.google.com \
  --certificate-identity keyless@distroless.iam.gserviceaccount.com
```

Digest pinning fixes the selected content; signature verification checks its publisher. Neither guarantees that the publisher or the application dependencies are uncompromised.

## Observability

The sample configuration exposes `/health` and `/metrics` on `127.0.0.1:8080`. Health reports listener readiness. Use `-checkDNS` to test upstream connectivity over both DNS transports. Loopback root NS probes bypass the local answer cache.

The [statistics guide](docs/statistics.md) explains confirmed blocks, inferred blocks, failures and the four legacy metrics. `confirmed_block_percentage` uses admitted requests, including cache hits. Ordinary NXDOMAIN answers count as ordinary lookups. The following example enables anonymous hourly storage with SQLite while leaving named observations off.

```yaml
database:
  enabled: true
statistics:
  hourly: true
  upstream_observations: false
```

Use `-admin statistics` to read hourly totals. Enabling `upstream_observations` records blocked hostnames only for fresh policy EDE responses from filtering resolvers. See [retention, purge and backup handling](docs/statistics.md#read-and-purge).

With SQLite enabled, `/metrics` also includes a `database` object with `schema_version`, `size_bytes`, `wal_bytes`, `free_bytes`, `write_failures`, `maintenance_failures` and `last_maintenance_unix`. File and space measurements are sampled at startup and on each maintenance tick. The last successful maintenance time is zero until the first success. Counters reset on restart.

## Project Structure

*   `internal/policy/`: Rule matching, list updates, atomic publication and local administration.
*   `internal/storage/`: SQLite lifecycle, migrations, recovery and metrics.
*   `lib/`: Core logic (Filtering, Caching, DoH client, Metrics).
*   `service/`: Service wrapper (kardianos/service) and CLI entry point.
*   `build_and_deploy.yml`: Ansible playbook.
*   `templates/dns-filter.service.j2`: Managed systemd unit.
*   `config.yml`: Runtime configuration.
*   `Containerfile`: Runtime image for the static Linux executable.
*   `deploy.yaml.example`: Podman/Quadlet deployment template for dryaf/deploy.

## License

DNS Filter is licensed under the [Apache License, Version 2.0](LICENSE).
Release archives include dependency licenses and notices in `THIRD-PARTY.txt`.
