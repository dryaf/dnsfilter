# Installing and operating a WireGuard gateway

## First DNS installation

On a Debian or Ubuntu controller in the repository checkout, start with

```bash
sudo apt install make
sudo apt install python3 python3-yaml openssh-client ansible
ansible-galaxy collection install community.general
go version
ssh -p 22 operator@gateway
```

Use Go 1.27.5 or later and Python 3.9 or later. Verify the SSH host key through a trusted channel and check key-based login. On the gateway, verify `sudo -n true` for the deployment account or use an authorized root login. Check `ip address show wg0` and `systemctl status wg-quick@wg0`. Keep an SSH session open during changes. The guided path targets Debian or Ubuntu systemd gateways on Linux amd64 and arm64 with Python 3, iproute2 and an existing wg0. It never needs a WireGuard private key.

On your controller run

```bash
make setup SSH_HOST=operator@gateway SSH_PORT=22
```

You can save the SSH settings in [.env](../README.md#1-environment-variables-env). Select **New installation**. Use **Review or upgrade** if the gateway already has dnsfilter. The controller reads the unit, resolver, wg0 addresses, service status, UFW status and installed configuration over SSH. A first installation expects no existing managed files or database.

1. Choose the gateway address, for example `10.99.0.1`. Give the actual **peer networks** separately, for example `10.99.0.0/24` or `10.99.0.2/32,10.99.0.4/32`. The interface mask never grants access. A test peer IP such as `10.99.0.2` checks configured access only.
2. Accept the defaults for upstream filtering without persistent storage or web listeners. Setup saves a private, Git-ignored candidate. It never replaces an existing local file. Reuse an alternate candidate with the printed `DNSFILTER_CONFIG` command.
3. Review the network grants and listener addresses. With the default wildcard, DNS listens on every IPv4 interface. Restrict both UDP and TCP port 53 to trusted networks in the host or provider firewall. Setup installs packages and adds wg0 DNS rules. It never enables UFW or changes SSH rules. Web listeners require active UFW and managed wg0 restrictions. Confirm SSH is allowed before independently enabling a firewall.
4. During activation the playbook bootstraps package DNS via 1.1.1.1, stops systemd-resolved and selects 127.0.0.1 after testing it. The preflight uses disposable staging and checks policy on a copy. Enter the displayed target and digest only after review. Enter alone cancels. Deployment repeats preflight and compares the build, staged YAML, unit, helpers and gateway state. An unchanged running deployment skips activation. You can still request live verification.
5. The gateway checks service state, UDP and TCP DNS, loopback and enabled web sockets. On a **real peer**, set `DNS = 10.99.0.1` and run both commands below. Gateway checks alone cannot confirm routing or a peer's DNS settings.

```bash
dig @10.99.0.1 example.org
dig +tcp @10.99.0.1 example.org
```

### Upgrade or enable optional features

Use `make setup` again. The selected file is `DNSFILTER_CONFIG`, then `config.local.yml`, then the installed YAML if present. A conflict shows changed sections with private values withheld. Choose the intended source explicitly. Review private values directly on the trusted machine. Guided SQLite upgrades use `/var/lib/dnsfilter/dnsfilter.db` and require `sudo apt install python3-yaml` on older gateways for recovery checks. Keep the existing database enabled and at its current path. Use the [individual deployment commands](wireguard-setup.md) for custom layouts and arrange a separate matching backup.

- **Personal dashboard** serves recent, in-memory activity to each permitted peer over HTTP inside WireGuard. Check the printed link from a peer.
- **Local lists** opt into SQLite, an external HTTPS feed and automatic refresh. First preload HaGeZi Normal in upstream mode. Check `-admin list` for enabled default sources with nonzero revisions and entries. On a later review select hybrid or local. Gateway preflight rejects missing required lists. See [local filtering](local-filtering.md) for manual refresh, source removal and recovery.
- **Profiles** persist network assignments and policy in SQLite. Follow [profile setup](profiles.md) to create and test assignments.
- **HTTPS administration** requires the dashboard, SQLite, an administrator peer address and [separately provisioned credentials](dashboard.md#enable-optional-administration). Install once with administration off, provision the files, then rerun setup. Persistent statistics and named observations remain independent opt-ins.

Without a terminal, setup requires an explicit mode and stops at review. For example, with SSH settings in `.env` run

```bash
make setup SETUP_MODE=install WG_NETWORK=10.99.0.0/24 PEER=10.99.0.2 </dev/null
make setup SETUP_MODE=upgrade CONFIG_SOURCE=gateway WG_ADDRESS=10.99.0.1 </dev/null
```

Use `CONFIG_SOURCE=local` to review the local version. Use `WG_ADDRESS` when wg0 has several addresses. Existing `make check`, `make preflight`, `make deploy` and `make deploy-config` remain available for automation. The guided retention policy applies only to `make setup` upgrades.

## Health checks

```bash
make doctor
make doctor JSON=yes
make doctor PROBE=yes
```

From SSH, use the service identity to check actual file permissions.

```bash
dnsadmin() { sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml "$@"; }
dnsadmin -doctor -wg
dnsadmin -doctor -wg -json -probe
```

The command checks the systemd unit where available, configuration, selected tunnel, credentials and saved policy. It never starts the service, seeds live state or runs a DNS probe by default. It can read a runtime sample from the existing numeric loopback metrics listener at `/diagnostics`. This path is restricted to loopback listeners and clients. Local users can see operational findings including source IDs. Disable metrics if that is inappropriate for the host. A missing runtime sample leaves live checks unknown. `/health` and `/metrics` retain their existing formats. Explicit probes send root NS queries over UDP and TCP with a five-second total deadline. Both transports bypass the local DNS cache on loopback. Each probe follows the configured filtering policy and can contact upstream servers. Doctor collects runtime findings after the probes so the report includes their results. The HTTP `/health` endpoint checks listener readiness only.

Version 1 JSON contains `version` and a severity-ordered `findings` array. Findings carry `code`, `severity`, `observed_unix`, `capability`, `consequence`, `action` and `verify`. TLS results can include the public leaf certificate's `certificate_sha256`. Exit status is nonzero for critical findings or command errors. Check for **Warning** and **Unknown** even on success. **Disabled** indicates an explicitly inactive feature.

| Evidence | Interpretation |
| --- | --- |
| Service and DNS | A stopped unit, unusable wg0 or failed requested probe is critical. Skipped probes and unavailable systemd status are unknown. |
| Resolver | Two consecutive failures within five minutes trigger a warning. A single failure is unknown. Transport errors, incomplete replies and DNS errors such as a plain REFUSED count as failures. A complete answer, including NXDOMAIN, NODATA or an explicit policy block from a filtering resolver, clears the warning. Idle resolvers and future timestamps give insufficient evidence. |
| Lists | Failed refresh or staleness after two update intervals warns even if an older revision remains usable. A required missing default blocks startup. Success and retry times are UTC. |
| SQLite | Less than 1 MiB free is critical. Less than twice the database and WAL size plus 1 MiB can block migration. The runtime sample updates during maintenance. Policy checks use a temporary copy. Check permissions, schema and disk space before repair. |
| Recent failures | Write, maintenance and reporting failures age out after five minutes without another event. Lifetime counters remain available. Dropped optional statistics do not stop DNS. |
| Admin TLS | Renew externally at 30 days. Seven days or less, expiry, invalid credentials or a hostname mismatch are critical. Validate with `-checkGateway`, restart and compare the loaded certificate with the file using `-doctor`. |

**Administration → Overview** shows the most important runtime action. **Diagnostics** expands all runtime checks. Viewing retained domains requires a separate authenticated action when collection is enabled. Personal pages contain no infrastructure findings.

## Recovery over SSH

Run `make recover` from the controller. It starts with diagnosis and prints local commands, staging paths and retained sets. Choose the smallest repair that addresses the problem.

- For a rule, use session **Undo** if available. For profiles, [preview a saved export](profiles.md) before applying it. For one list, use **Restore revision** or `dnsadmin -admin rollback LIST_ID`.
- For missing required lists while stopped, follow [restricted offline repair](local-filtering.md#recover-a-missing-default-list). Check `dnsadmin -checkPolicy` before restarting. Offline refresh of a remote source still needs network access.
- If deployment reports incomplete rollback, preserve the printed staging directory, SQLite snapshot and all sidecars. Inspect the previous binary, YAML, unit and resolver before retrying. Avoid starting a second writer or deleting journals. Interrupted preparations stay under `pending-*` and displaced files under `displaced-*`.

### Full restore

Guided upgrades check space and preserve the previous binary, YAML, systemd unit and recovery helpers privately under `/var/backups/dnsfilter`. After stopping an existing writer, the installer reuses the verified pre-migration SQLite snapshot. The manifest binds UTC time, build identifiers (Go VCS revision or binary SHA-256), schema and checksums. The previous binary validates policy on a private copy. Only a verified deployment publishes the set and rotates older verified sets. The newest two are retained. Failed or incomplete attempts stay separate. Protect this directory and external backups as sensitive data. It does not contain copies of TLS keys, password hashes or WireGuard keys. Reprovision external credentials at the paths configured in the saved YAML.

Select a timestamp to verify the checksums and matching release before stopping the writer. `make recover RECOVERY_SET=TIMESTAMP </dev/null` only prints a plan. The guided restore expects managed loopback DNS and a WireGuard unit. Restore replaces the active policy and observations with the snapshot, so newer edits leave active use. It stops DNS, preserves displaced files, uses the database's exclusive restore operation, installs the matching release and starts DNS even when previously stopped. Approve only if that is the intended state.

If the saved release had SQLite disabled, recovery stops the writer and moves the current database to `/var/lib/dnsfilter/dnsfilter.db.previous-<timestamp>` under the exclusive database lock. A failed guided activation that first created SQLite also preserves the new database this way during rollback. Check the printed path and protect this copy separately. Recovery set rotation leaves it in place. You can run `make setup` again. Enabling storage creates an empty database unless you [restore the saved copy](../README.md#database-checks-and-recovery) with the matching SQLite-enabled YAML and a compatible binary while the service is stopped.

If a previous restore left SQLite disabled with a database still at the live path, setup stops for review. After confirming the file's origin, run `make recover` from the updated checkout, review the matching storage-disabled set and confirm the restore. If the file is unexplained, preserve the state directory and investigate before proceeding.

Without the controller, SSH to the gateway. Use a completed timestamp from the first command and the full token returned by the plan. Run the final command only after reviewing the selected set and outage.

```bash
sudo ls -l /var/backups/dnsfilter
SET=REPLACE_WITH_TIMESTAMP
sudo python3 /var/backups/dnsfilter/$SET/gateway.py plan "$SET"
sudo python3 /var/backups/dnsfilter/$SET/gateway.py restore "$SET" REPLACE_WITH_REVIEW_TOKEN
```

If verification fails, inspect the paths printed by the helper. The displaced SQLite file stays beside the original with a `.previous-*` suffix. Stop on journal conflicts, a busy writer or insufficient space. Keep the entire state directory intact. The helper does not retry a restore. Check `dnsadmin -checkGateway -wg -localDNS`, `dnsadmin -checkPolicy`, `dnsadmin -checkDNS 127.0.0.1:53`, web access and both peer tests. Older binaries may lack `-doctor`.

### Rootless Podman

Keep the previous image digest, YAML and private external volume. Use `podman exec dns-filter /dns-filter -configFile /etc/dnsfilter.yml -doctor -probe` while running. Add `-wg` only if wg0 is visible inside the container. Inspect the user unit with `systemctl --user status dns-filter`. A container may report unknown systemd status.

For a stopped container use the [rootless backup invocation](../README.md#persistent-storage-with-podman) with the matching image, user mapping, YAML and state mount. Substitute `-doctor` for the backup flag to diagnose offline. After confirming the backup on a private copy, keep the writer stopped and substitute `-restoreDatabase /var/lib/dnsfilter/pre-upgrade.db`. Run `-checkPolicy` with that same release, start the intended user unit, verify DNS over both transports and check the dashboard from a peer. The systemd installer and its rotation policy do not manage Podman volumes.
