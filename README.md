# Watchdoggy

Active/standby ingress failover for a two-site homelab. One Python daemon runs
at each site (`surrey` and `lboro`). The **PRIMARY** node keeps the managed
Cloudflare A/AAAA records pointing at its own public IPv4/IPv6 addresses and
performs DDNS when they change. The **STANDBY** node watches the primary and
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
  health, outbound internet, freshly validated dual-stack public addresses, and
  Cloudflare token/record preflight. Storage must be healthy too.
- **DDNS even without failover.** The primary discovers its public addresses
  from two echo services per family, rejects private/loopback/link-local/unspecified
  addresses, requires agreement, and makes no API writes when records already
  match.
- **Manual control.** `bootstrap`, `takeover`, `takeover --force`, `failback`.
  There is no automatic failback.
- **Durable and crash-safe.** Local SQLite state with WAL/FULL sync. On write
  failure it degrades to memory (the primary can keep doing safe DDNS) and
  blocks all ownership changes until storage recovers. A corrupt/unreadable DB
  makes the daemon start inert rather than guessing it is primary.
- **Structured logs** to stderr/journald, UTC timestamps, credentials redacted.

## Requirements

- Python 3.12+ on Linux (ARM and x86).
- Each site: dynamic public IPv4 and IPv6, router forwarding to local Caddy, a
  DNS-only public Caddy health URL, outbound access to Tailscale, the echo
  services, and Cloudflare.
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
hosts read the *same bytes*, the common config is identical by construction.

Adding a domain is one line under `ddns.domains`:

```yaml
ddns:
  domains:
    - ingress.example.com
    - www.example.com
cloudflare:
  zone_id: <zone id>    # every domain above is in this one zone
  proxied: false        # global default for all records
```

Each domain gets an `A` and `AAAA` record by default; set `ddns.a: false` or
`ddns.aaaa: false` to skip a family. A domain may instead be an object to
override the defaults and/or restrict which nodes may serve it with
`valid_nodes`:

```yaml
ddns:
  domains:
    - {domain: lboro-app.example.com, valid_nodes: [lboro]}  # pinned to Lboro
    - {domain: api.example.com, proxied: true, aaaa: false}
```

`valid_nodes` limits which nodes the name may resolve to. Listing a single node
pins it there (it keeps that node's address — the last one advertised via its
heartbeat — even while that node is down). Omitting it — or listing every node —
is ordinary active/standby failover. TTL, proxied status and the zone are global
under `cloudflare`.

The **common-config fingerprint** covers managed domains (including
`valid_nodes`), health
policy, timing, and failover behaviour; it deliberately excludes per-node
endpoints (`api`, `advertise`, `peer_url`, Caddy URL, echo services) and
credentials. A fingerprint mismatch blocks automatic takeover, and manual
takeover requires `--acknowledge-fingerprint` to proceed.

Secrets are never written to config, logs, or SQLite. Prefer environment
variables (for systemd, an `EnvironmentFile`):

```sh
CF_API_TOKEN=...                # or the env var named by cloudflare.token_env
WATCHDOGGY_PEER_SECRET=...      # >= 16 characters
WATCHDOGGY_NODE=surrey          # which node this host is (optional)
```

Each node's peer API should bind only to its Tailscale interface address
(`api.bind`), so it is not reachable from the public internet.

## Operate

All commands take `--node <id>` (or `$WATCHDOGGY_NODE`):

```sh
watchdoggy -c config.yaml --node surrey status        # role, IPs, checks, DNS state
watchdoggy -c config.yaml --node surrey preflight     # local readiness only
watchdoggy -c config.yaml --node surrey bootstrap     # establish the FIRST primary
watchdoggy -c config.yaml --node lboro takeover       # coordinated transfer to this node
watchdoggy -c config.yaml --node lboro takeover --force
watchdoggy -c config.yaml --node lboro failback       # coordinated transfer back
watchdoggy -c config.yaml --node surrey run           # the daemon (systemd)
```

Bootstrapping is explicit. A fresh node starts `UNINITIALISED` and never writes
DNS. Designate the standby by running `bootstrap` on the intended primary; the
other node stays standby.

### Manual takeover / failback flow

`takeover` runs on the node that should become primary:

1. destination preflight (local Caddy, internet, dual-stack IPs, Cloudflare),
2. ask the current primary to demote and stop DDNS, and verify acknowledgment,
3. move to `TAKING_OVER`, update and read back every managed record,
4. become `PRIMARY` only after Cloudflare confirms all records.

`--force` skips only the remote failure window and old-primary demotion. It does
**not** skip storage health, local Caddy/internet checks, fresh dual-stack IP
validation, or Cloudflare preflight. When the common config does not match the
peer, forced takeover also needs `--acknowledge-fingerprint <local fingerprint>`
(shown by `status`).

`failback` is just a coordinated transfer to the original site; it has no special
automatic restoration behaviour.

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
- If addresses cannot be validated, neither family's records are touched and no
  cached address is substituted.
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
