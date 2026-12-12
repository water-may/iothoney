# VPS deployment

The local stack stays on a Docker bridge with loopback bindings. The VPS
deployment swaps the network layer for macvlan and publishes the honeypot
ports on the public interface - the honeypots themselves are unchanged.

## 0. Prerequisites

* Docker Engine + Compose v2, root or a user in the `docker` group.
* A provider-assigned "external" or "additional" IP block (`/29` is enough) or
  permission to use macvlan on the main interface.
* Ports 22, 23, 80, 1883, 8123 free on the host. Docker's own SSH must move if
  Cowrie takes port 22 (see the warning below).

## 1. Set the deployment variables

Create `.env` next to `docker-compose.yml`:

```dotenv
# Host interface that carries the public IPs (check with `ip -br addr`)
HONEYPOT_MACVLAN_PARENT=eth0
# Provider IP block and its gateway
HONEYPOT_MACVLAN_SUBNET=203.0.113.0/24
HONEYPOT_MACVLAN_GATEWAY=203.0.113.1
# Fixed address for the Layer 3 downloader (must be inside the subnet)
HONEYPOT_QUARANTINE_WATCHER_IP=203.0.113.20
# Host path that becomes the quarantine (noexec) volume
HONEYPOT_QUARANTINE_PATH=/srv/iothoney/quarantine
```

The `192.0.2.0/24` values in `docker-compose.vps.yml` are reserved
documentation addresses; the stack will not be reachable until real values are
set. Validate the merged configuration before starting anything:

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml config -q
```

## 2. Prepare the host directories

```bash
sudo mkdir -p /srv/iothoney/{quarantine,logs,pcaps}
sudo chown -R 1000:1000 /srv/iothoney/quarantine
sudo chmod 2770 /srv/iothoney/quarantine
```

`logs/` and `pcaps/` are written by the containers; `quarantine/` is shared by
Cowrie (uid 999 / group 1000) and the watcher (uid 1000).

## 3. Mount the quarantine noexec

This is the step that actually makes dropped binaries non-executable. Docker's
local volume driver ignores a `noexec` bind option, so the kernel flag must come
from the host mount:

```bash
# Dedicated filesystem (recommended)
sudo mkfs.ext4 /dev/vdb1
sudo mount -o noexec,nosuid,nodev /dev/vdb1 /srv/iothoney/quarantine

# Persist it
echo '/dev/vdb1 /srv/iothoney/quarantine ext4 noexec,nosuid,nodev 0 2' | sudo tee -a /etc/fstab
```

Verify from inside the container after startup:

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml exec quarantine-watcher \
  grep ' /quarantine ' /proc/mounts
# expect: ... noexec ...
```

If the host filesystem cannot be remounted, the fallback is the code-level
protection already in place: every sample is written mode 0600 and the volume is
mounted read-only in Logstash.

## 4. Start the stack

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.vps.yml ps
```

Expected public surface:

| Port | Service |
|------|---------|
| 22 | Cowrie SSH (container port 2222) |
| 23 | Cowrie Telnet (container port 2223) |
| 80 | Nginx -> Home Assistant mock / `/_dionaea/` |
| 1883 | MQTT broker |
| 8123 | Home Assistant mock |

Elasticsearch (9200) and Kibana (5601) stay private. Reach Kibana through an SSH
tunnel rather than publishing it:

```bash
ssh -L 5601:127.0.0.1:5601 admin@vps
# then open http://127.0.0.1:5601
```

> **Warning:** binding Cowrie to port 22 on the public interface means Docker's
> own SSH daemon must listen elsewhere (for example `Port 2222` in
> `/etc/ssh/sshd_config`) before you start the honeypot, otherwise you lose
> administrative access.

## 5. Apply the egress block

The honeypot subnet must not be usable as a pivot. After the network exists:

```bash
sudo QUARANTINE_WATCHER_IP=203.0.113.20 \
     HONEYPOT_SUBNET=203.0.113.0/24 \
     MANAGEMENT_CIDRS=198.51.100.10/32 \
     MANAGEMENT_TCP_PORTS=22,443 \
     bash layer1_perimeter/iptables/egress_block.sh
```

What the script allows:

* established/related traffic (so replies reach the honeypot),
* DNS over UDP/TCP 53,
* the quarantine watcher address to TCP 80/443 and UDP 69 only,
* allow-listed management CIDRs on the configured TCP ports.

Everything else from the honeypot subnet is dropped. The script owns only the
`HONEYPOT-EGRESS` chain plus one jump rule in `FORWARD`; it never flushes
Docker's chains, so it is safe to re-run. Inspect it with:

```bash
sudo iptables -S HONEYPOT-EGRESS
```

Persist it across reboots with a systemd unit that runs the same command after
`docker.service`, or add the chain to your existing firewall manager.

## 6. Verify the deployment

```bash
# Public surface
curl -sSI http://<vps-ip>/api/states          # HTTP/1.1 200, Server: nginx
ssh-keyscan -p 22 <vps-ip> | head -3          # Cowrie host key
nc -vz <vps-ip> 1883                          # MQTT reachable

# Raw capture is running
ls -l ./pcaps/                                # honeypot.pcap0 .. honeypot.pcap4

# Pipeline is receiving
curl -s 'http://127.0.0.1:9200/_cat/indices/honeypot-*?v'

# Noise filter classifies a known scanner
python -m layer1_perimeter.noise_filter.noise_filter 71.6.135.131
```

## 7. Operational notes

* **Disk:** `pcaps/` is a 5 x 10 MB ring buffer (50 MB). `logs/` and `quarantine/`
  grow without bound - rotate them or move them to the noexec volume's
  filesystem.
* **Reset loop:** the orchestrator reset script is manual/opt-in
  (`python layer2_honeypots/orchestrator/reset_loop.py --config ... --once`). It
  needs the Docker socket and restarts honeypots, so do not enable it before the
  deployment is stable.
* **Logstash restarts:** sincedb offsets live on the `logstash-data` volume, so
  restarting Logstash does not re-ingest the whole log directory.
* **Noise filter mode:** keep `tag` while collecting measurement data; switch to
  `drop` only when you also block the scanner ranges at the proxy/firewall, since
  the module itself does not drop packets.
* **Updates:** the pinned scanner CIDR snapshot
  (`layer1_perimeter/noise_filter/scanner_cidrs.json`) is intentionally static.
  Refresh it from the MISP warning lists on a schedule you control.
