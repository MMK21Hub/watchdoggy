# Watchdoggy detailed description

> [!WARNING]
> AI-generated documentation page

Active/standby ingress failover for a two-site homelab. One Python daemon runs
at each site (`surrey` and `lboro`). The **PRIMARY** node keeps the managed
Cloudflare A/AAAA records pointing at its own public IPv4/IPv6 addresses and
performs DDNS when they change. Each node declares which address families it
has; records for a family the active node lacks are removed and later recreated
when a capable node takes over. The **STANDBY** node watches the primary and
takes over only when it can confirm, in several independent ways, that the
primary is really gone.

Version 1 works with nothing else running at either site: no shared database,
no monitoring service, no application health checks. Tailscale is used only for
heartbeats and coordinated operator actions. Public monitoring and Cloudflare
access go over the ordinary internet.

## What it does

- **One global role.** `PRIMARY` or `STANDBY` for the whole ingress, not per
  service. Failover moves every managed record together.
- **Strict, best-effort takeover.** The standby must see all four remote check
  classes fail continuously for the full failure window, and the conditions must
  still hold on an immediate final check, before it takes over:
  1. ICMP to the primary's advertised public IPv4/IPv6,
  2. the dedicated public Caddy health URL,
  3. an authenticated inbound heartbeat from the primary,
  4. an authenticated outbound heartbeat to the primary.
- **Multiple local guards before any ownership change**: local Caddy admin
  health, outbound internet, freshly validated public addresses for every
  family the node declares, and Cloudflare token/record preflight. Storage must
  be healthy too.
- **DDNS even without failover.** The primary discovers its public addresses
  from two echo services per declared family, rejects
  private/loopback/link-local/unspecified addresses, requires agreement, and
  makes no API writes when records already match.
- **Manual control.** `bootstrap`, `takeover`, `takeover --force`, `failback`.
  There is no automatic failback.
- **Durable and crash-safe.** Local SQLite state with WAL/FULL sync. On write
  failure it degrades to memory (the primary can keep doing safe DDNS) and
  blocks all ownership changes until storage recovers. A corrupt/unreadable DB
  makes the daemon start inert rather than guessing it is primary.
- **Structured logs** to stderr/journald, UTC timestamps, credentials redacted.

## Requirements

- Python 3.12+ on Linux (ARM and x86).
- Each site: dynamic public IPv4 and/or IPv6 (declared per node), router
  forwarding to local Caddy, a DNS-only public Caddy health URL, outbound
  access to Tailscale, the echo services, and Cloudflare.
- A Cloudflare API token limited to DNS read/edit on the configured zones.
- A shared peer secret (>= 16 characters) used to HMAC-sign peer requests.

## Install

```sh
uv sync --all-groups          # or: pip install .
```

## Configure

One file describes **both** sites. Copy the example to each host and select the
node at runtime:

```sh
cp config.example.yaml /etc/watchdoggy/config.yaml
install -m 600 secrets.example.yaml /etc/watchdoggy/secrets.yaml   # optional
```

Each host picks which node it is with `--node <id>`, `$WATCHDOGGY_NODE`, or (if
neither is set) auto-detection: the host's FQDN (`hostname -f`) must equal
exactly one node's `fqdn`; otherwise the daemon refuses to start. Because both
hosts read the _same bytes_, the common config is identical by construction.

Adding a domain is one line under `ddns.domains`:

```yaml
ddns:
  domains:
    - ingress.example.com
    - www.example.com
cloudflare:
  zone_id: <zone id> # every domain above is in this one zone
  proxied: false # global default for all records
```

Each domain gets an `A` and `AAAA` record by default; set `ddns.a: false` or
`ddns.aaaa: false` to skip a family entirely. Separately, each node declares
which public address families it actually has under `nodes.<id>` (both default
to `true`):

```yaml
nodes:
  rpi:
    ipv4: true
    ipv6: false # IPv4-only node; at least one family must be true
```

A node with `ipv6: false` does not require IPv6 discovery or echo services.
While it is primary, managed `AAAA` records are deleted (or left absent); when
a dual-stack node takes over they are created and verified again. The same
behaviour applies symmetrically to `ipv4: false` on an IPv6-only node. A
transient discovery failure for a family the node **does** declare still fails
closed and touches no records.

A domain may instead be an object to override the record defaults and/or
restrict which nodes may serve it with `valid_nodes`:

```yaml
ddns:
  domains:
    - { domain: lboro-app.example.com, valid_nodes: [lboro] } # pinned to Lboro
    - { domain: api.example.com, proxied: true, aaaa: false }
```

`valid_nodes` limits which nodes the name may resolve to. Listing a single node
pins it there (it keeps that node's address — the last one advertised via its
heartbeat — even while that node is down). Omitting it — or listing every node —
is ordinary active/standby failover. TTL, proxied status and the zone are global
under `cloudflare`.

The **common-config fingerprint** covers managed domains (including
`valid_nodes`), per-node address-family capabilities, health policy, timing,
and failover behaviour; it deliberately excludes per-node endpoints (`api`,
`advertise`, `peer_url`, Caddy URL, echo services) and credentials. A
fingerprint mismatch blocks automatic takeover, and manual takeover requires
`--acknowledge-fingerprint` to proceed.

Secrets are never written to config, logs, or SQLite. Prefer environment
variables (for systemd, an `EnvironmentFile`):

```sh
CF_API_TOKEN=...                # or the env var named by cloudflare.token_env
WATCHDOGGY_PEER_SECRET=...      # >= 16 characters
WATCHDOGGY_NODE=surrey          # which node this host is (optional)
WATCHDOGGY_CONFIG=/etc/watchdoggy/config.yaml     # optional config path
WATCHDOGGY_SECRETS=/etc/watchdoggy/secrets.yaml   # optional secrets path
```

`--config` and `--secrets` take precedence over their corresponding environment
variables.

Each node's peer API should bind only to its Tailscale interface address
(`api.bind`), so it is not reachable from the public internet.

## Operate

All commands take `--node <id>` (or `$WATCHDOGGY_NODE`):

```sh
watchdoggy -c config.yaml --node surrey status        # role, IPs, checks, DNS state
watchdoggy -c config.yaml --node surrey preflight     # local readiness only
watchdoggy -c config.yaml --node surrey bootstrap --primary   # establish the FIRST primary
watchdoggy -c config.yaml --node lboro bootstrap --standby    # designate the other node standby
watchdoggy -c config.yaml --node lboro takeover       # coordinated transfer to this node
watchdoggy -c config.yaml --node lboro takeover --force
watchdoggy -c config.yaml --node lboro failback       # coordinated transfer back
watchdoggy -c config.yaml --node surrey run           # the daemon (systemd)
```

Bootstrapping is explicit. A fresh node starts `UNINITIALISED` and never writes
DNS. Run `bootstrap --primary` on the intended primary and `bootstrap --standby`
on the other node; either may be run first, and an `UNINITIALISED` node never
takes over or writes DNS. `bootstrap --standby` runs the same preflight as the
primary (local Caddy, internet, public addresses, Cloudflare read) and only
then moves the node to `STANDBY`. Bare `bootstrap` is an error.

If a `bootstrap --primary` stops part-way (for example Cloudflare rejects a record because
a CNAME already exists on that name), the node stays `TAKING_OVER` with the
remaining records persisted. Fix the cause and rerun `bootstrap --primary`: it applies
only the pending records rather than rewriting everything. The daemon also
retries the pending records on its own while it runs.

### Manual takeover / failback flow

`takeover` runs on the node that should become primary:

1. destination preflight (local Caddy, internet, required-family IPs, Cloudflare),
2. ask the current primary to demote and stop DDNS, and verify acknowledgment,
3. move to `TAKING_OVER`, apply and read back every managed record (updates,
   creates, and deletes for families the destination lacks),
4. become `PRIMARY` only after Cloudflare confirms all records.

`--force` skips only the remote failure window and old-primary demotion. It does
**not** skip storage health, local Caddy/internet checks, fresh required-family
IP validation, or Cloudflare preflight. When the common config does not match the
peer, forced takeover also needs `--acknowledge-fingerprint <local fingerprint>`
(shown by `status`).

`failback` is just a coordinated transfer to the original site; it has no special
automatic restoration behaviour.

## Docker Compose

`deploy/compose.yaml` runs the daemon as a locked-down, host-networked container.
Images support `linux/amd64` and `linux/arm64`; GitHub Actions tests the
application and smoke-tests a native image before publishing multi-architecture
images to GHCR.

### Docker prerequisites

- Linux, Docker with Compose, and a **host-level** `tailscaled`. A Tailscale
  process in another container does not give the host its Tailscale interface.
- The actual host Tailscale address in this node's `api.bind`. Host networking
  lets watchdoggy bind it directly and preserves the host's IPv4/IPv6 routes.
- Caddy's admin API metrics enabled globally and reachable from the host at
  `http://127.0.0.1:2019/metrics`. Do not expose this on a public interface.
- The public, DNS-only `monitoring.health_url` is a separate Caddy endpoint. Its
  hostname must follow the active site, normally by including it in
  `ddns.domains`. It is a Caddy liveness probe, not a backend healthcheck.

For Caddy running directly on the host, add the global [`metrics`
option](https://caddyserver.com/docs/caddyfile/options#metrics):

```caddyfile
{
    metrics
}
```

**Containerised Caddy needs extra routing:** its `localhost` is not the Docker
host's `localhost`. One pattern that keeps the mutation-capable admin API on
Caddy's loopback is to expose only a metrics reverse proxy. Keep the global
`metrics` setting above, add this listener to that Caddyfile, and publish only
its HTTP listener to host loopback:

```caddyfile
http://:2018 {
    handle /metrics {
        reverse_proxy 127.0.0.1:2019
    }
    handle {
        respond "Not found" 404
    }
}
```

```yaml
# In that Caddy container's Compose service, not deploy/compose.yaml:
ports:
  - "127.0.0.1:2019:2018"
```

This does **not** require setting Caddy's admin listen address to `0.0.0.0`.
Check `curl --fail http://127.0.0.1:2019/metrics` from each watchdoggy host
before deployment. Adapt the listener if the port is already in use, and
preserve normal filesystem/network controls around the Caddy admin socket/API.

### Configure and start

From `deploy/`, make host-specific copies of the examples. The common config
must later remain **byte-identical** on both hosts:

```sh
cd deploy
cp ../config.example.yaml config.yaml
cp ../secrets.example.yaml secrets.yaml
$EDITOR config.yaml
$EDITOR secrets.yaml
```

In `config.yaml`, leave `state.db_path` as `/var/lib/watchdoggy/state.db` and
`nodes.*.local.caddy_health_url` as `http://127.0.0.1:2019/metrics` for this
Compose layout. Set all other example addresses and domains to real values.
The two `secrets.yaml` files need not be identical, but each must contain valid
credentials for its node.

The image runs as UID/GID `10001`. Make the mounted state directory writable by
that identity, and let only that group read the secret file:

```sh
sudo install -d -m 0750 -o 10001 -g 10001 ./data
sudo chown root:10001 ./secrets.yaml
sudo chmod 0640 ./secrets.yaml
```

Edit `deploy/compose.yaml` on each host:

- Set `WATCHDOGGY_NODE` to `surrey` on one and `lboro` on the other. Explicit
  selection is required because a container's hostname is not the host FQDN.
- Replace `./data` with a persistent absolute host path if desired, such as
  `/mnt/data/watchdoggy`. Give that path the same ownership as above. Keep each
  node's SQLite state separate and local; never share it through NFS.
- For a controlled deployment, replace `latest` with an immutable `sha-...` or
  semver tag. `latest` follows `main`, not necessarily the newest release.

The Compose configuration deliberately has no `ports`, `caddy_network`, `.env`,
or healthcheck. Secrets are mounted read-only through `secrets.yaml`. Only
`NET_RAW` is granted for ICMP, the root filesystem is read-only, and other
capabilities are dropped. `no-new-privileges` is deliberately unset so that
`ping` can acquire its file-scoped `NET_RAW` capability when the non-root daemon
executes it. There is no healthcheck because preflight failures or normal
standby/conflict states must not cause restart loops.

If GHCR requires authentication for the package, run `docker login ghcr.io`
first. Then validate and start:

```sh
# Optional: Run a pre-flight check (on both hosts) to ensure Caddy, Cloudflare, etc are set up
docker compose run --rm watchdoggy preflight --log-level DEBUG

# Bootstrap each node
# Writes DNS records (if --primary) and initialises the databases and nodes' states
docker compose run --rm watchdoggy bootstrap --primary # on the initial PRIMARY node only
docker compose run --rm watchdoggy bootstrap --standby # on the other node

# Start it for real
docker compose up -d
```

Do not bootstrap an existing stateful pair again; a new daemon starts inert
until explicitly bootstrapped.

The image sets the config and secret paths through environment variables, so
operator commands are short:

```sh
docker compose exec watchdoggy watchdoggy status
docker compose exec watchdoggy watchdoggy preflight
```

For a local image instead of the registry image:

```sh
docker compose build
docker compose up -d --no-build
```

Publishing runs on `main` and `vX.Y.Z` tags. Main produces `latest` and
`sha-<short-commit>`; version tags produce `X.Y.Z`, `X.Y`, and `X`. Pull requests
run tests and the native image smoke test without publishing. No workflow
changes production containers automatically.

## systemd

See `deploy/watchdoggy.service`. Put it at
`/etc/systemd/system/watchdoggy.service`, put the token/secret and this host's
`WATCHDOGGY_NODE` in `/etc/watchdoggy/watchdoggy.env` (mode 600), then:

```sh
systemctl enable --now watchdoggy
journalctl -u watchdoggy -f
```

`journalctl` is the v1 incident-history interface.

## How it stays safe

- Only the primary writes DNS during normal operation.
- No API mutation when records already match; each mutation is read back and
  verified.
- If a family the node declares cannot be validated, no records are touched and
  no cached address is substituted. Families a node declares unavailable are
  never probed; records using them are removed while that node is primary and
  recreated by a capable node.
- Partial transfers stay in `TAKING_OVER` and converge forward with bounded,
  jittered retries and `Retry-After` handling — never rolling back.
- Two nodes cannot distinguish every site failure from a partition, so
  best-effort takeover can produce dual primaries. On detecting a dual primary
  the node reconciles against current Cloudflare records: if one peer clearly
  owns the records it demotes itself, otherwise both enter `CONFLICT` and stop
  writing DNS for operator resolution.

See `REQUIREMENTS.md` for the full specification and the acceptance tests it
maps to.

## Development

```sh
uv run pytest                 # unit tests + two-node loopback integration harness
```

The tests mock Cloudflare, the IP echo services, HTTP/ICMP probes, the clocks,
and storage faults; production DNS is never contacted. The integration harness
in `tests/cluster.py` runs two real engines with real peer servers on loopback.
