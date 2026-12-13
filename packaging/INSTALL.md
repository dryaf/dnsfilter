# DNS Filter for Linux

Compare the archive SHA-256 with a digest from a trusted source before extraction.
From the unpacked directory, run as an ordinary user with a system CA bundle.

```sh
./dns-filter -version -json
./dns-filter -configFile config.example.yml -checkConfig
./dns-filter -configFile config.example.yml
```

The example binds only to loopback. DNS uses UDP and TCP port 5300 and forwards
queries to Cloudflare over HTTPS with malware filtering. Metrics use port 8080.
Storage, web administration and profile management are off. In another terminal
in this directory, check the listeners and upstream.

```sh
curl -fsS http://127.0.0.1:8080/health
./dns-filter -checkDNS 127.0.0.1:5300
```

Stop with Ctrl+C. For a local image, run `podman build -t localhost/dnsfilter:local -f Containerfile .`
here. Mount your own YAML read-only at `/etc/dnsfilter.yml`. Container loopback
is private to its network namespace. See the [operator guide](https://github.com/dryaf/dnsfilter/blob/main/docs/operations.md)
for network, firewall, systemd and persistent volume setup.

## Existing installations

Keep your current config, executable, unit or image and state together for rollback.
Run the candidate with `-configFile /etc/dnsfilter.yml -checkPolicy` as the service user.
If using SQLite, check with `-checkDatabase`, then stop the service and use the
installed version's `-backupDatabase /absolute/new/path.db` before upgrading.
Keep that backup outside the release directory. Startup migrates through schema 7.
To revert, stop the candidate and restore the matching database, YAML and binary
before restarting. Check both DNS transports after any change. Follow the
[recovery guide](https://github.com/dryaf/dnsfilter/blob/main/README.md#database-checks-and-recovery)
for restore commands and journal handling.
