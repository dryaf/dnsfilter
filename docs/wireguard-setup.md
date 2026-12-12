# WireGuard setup and upgrades

These examples use gateway `10.99.0.1`, peer network `10.99.0.0/24` and peer `10.99.0.2`. Substitute your own values. The gateway must already have an active `wg0` interface managed by `wg-quick@wg0`. dnsfilter does not read WireGuard keys, create peers or infer peer permissions from an interface mask.

For a guided installation or upgrade with retained recovery sets, start with [make setup](operations.md). The commands below are the individual steps for operators managing deployment and backups separately.

## First install

1. On your computer, configure the [SSH target](../README.md#1-environment-variables-env) in `.env`. Install Go, Make and Ansible with the `community.general` collection.
2. Run `make setup-wg WG_NETWORK=10.99.0.0/24` in the repository. This creates a Git-ignored `config.local.yml` with owner-only permissions. It copies the sample settings, permits that network and loopback for DNS and leaves both web listeners and storage off. It refuses to overwrite an existing file. Use `/32` or `/128` for a single peer. To allow several networks, edit `allowed_clients` afterwards.
3. Run `make check WG=yes PEER=10.99.0.2`. Check the selected file, filter settings and DNS access. The optional peer is a source IP. For a permitted peer, the report also checks dashboard and admin network rules when enabled. An admin network match still requires a successful sign-in.
4. Run `make preflight WG=yes`. This contacts the SSH target and stages a candidate privately. It stops before installing packages, activating files, changing UFW rules, editing system DNS or restarting services.
5. After reviewing the results, run `make deploy WG=yes`. Set the peer's WireGuard DNS server to the tunnel address, here `10.99.0.1`. Verify UDP and TCP from the connected peer using `dig @10.99.0.1 example.org` and `dig +tcp @10.99.0.1 example.org`. Confirm that DNS is reachable only from intended networks. To add the personal page later, see the [dashboard guide](dashboard.md).

Make prints the selected configuration path. An explicit `DNSFILTER_CONFIG` takes priority. Otherwise `WG=yes` selects `config.local.yml` when present. The fallback is `config.yml`, which ships with loopback-only access and will fail the WireGuard check until configured. The private file selection applies to Make. Direct Ansible invocations and Podman use their [own configuration selection](../README.md#2-service-configuration-configyml).

## Upgrade an existing gateway

Start with your current YAML. Set `DNSFILTER_CONFIG` in `.env` to its absolute path on the controller. Retain the matching binary and a [verified database backup](../README.md#database-checks-and-recovery) if storage is enabled. v0.7.0 keeps schema 6. Run the local check and gateway preflight, then do a full `make deploy WG=yes` for the first upgrade. Later YAML changes can use `make deploy-config WG=yes`. Run a full deployment to change systemd dependencies.

The preview builds the candidate for the gateway CPU in a temporary controller directory. Both deployment paths repeat the checks. Config-only deployments use the **installed** binary. Older versions do not recognize `-checkGateway`.

| Check | What it covers |
| --- | --- |
| `make check WG=yes` | Local YAML, resolver requirements, DNS listener and access lists. Add `PEER` for one source address. No SSH, credentials, SQLite or DNS traffic. |
| `make preflight WG=yes` | Gateway address assignment, active wg0, policy loading on a private SQLite copy, admin hash, TLS key and certificate when enabled, and dashboard UFW requirements. |
| Deployment after activation | Live DNS over UDP and TCP, required loopback DNS, web sockets and running service state. A failed activation triggers rollback. |

The gateway check cannot predict port conflicts at activation, prove a client route works or establish that a browser trusts the certificate chain. Test from an actual peer. The system DNS setting uses `127.0.0.1:53` by default, so the sample listens on a wildcard address. Restrict system ingress to the intended interfaces and keep the client list narrow.

## Troubleshooting

| Message or symptom | What to do |
| --- | --- |
| No WireGuard peers can use DNS | Verify the selected file and configured network. Use the actual peer network, such as `10.99.0.0/24`. A gateway-only `10.99.0.1/32` does not grant peer access. |
| Peer refused | Check the IP assigned inside the tunnel. Keep the narrowest appropriate CIDR. Avoid `/0`. |
| wg0 down or unavailable address | Check `ip address show wg0` on the gateway. Start the interface or correct the listener. Both web listeners must use an address assigned to wg0. |
| Missing admin files or account | Provision the service account and [credentials](dashboard.md#enable-optional-administration). On a fresh host, install with admin disabled first. |
| Inactive UFW or conflicting web rules | Preserve SSH access, inspect UFW rules and resolve the conflict before retrying. Preflight never enables UFW. |
| Missing default list | Stay in upstream mode while loading and enabling a list. For a stopped service, use [offline list recovery](local-filtering.md#recover-a-missing-default-list). |
| SQLite copy fails | Check database permissions and free space in both the state directory and the service user's temporary directory. Resolve migration or compatibility errors before retrying. |
| Rejected before live changes | Correct the named check and rerun the preview. If activation failed later and rollback was incomplete, retain all reported recovery files. |

For a manually managed gateway, run the candidate as the service user with `-configFile /etc/dnsfilter.yml -checkGateway -wg`. Add `-localDNS` to check system DNS compatibility. The standalone command leaves firewall and systemd checks to the operator. Use `-checkSetup` on the controller for a local review, or `-checkConfig` for the original JSON validation output.
