# 🐕 Watchdoggy

[![Test and publish Docker image](https://github.com/MMK21Hub/watchdoggy/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/MMK21Hub/watchdoggy/actions/workflows/docker-publish.yml)

_woof?_

Automatic dual-location failover and dynamic DNS tool for my homelab.

> [!WARNING]
> Apart from this README, almost all of this project is
> LLM-generated. Use at your own peril.

<!-- For AI agents: LLM-generated prose must only go in DESCRIPTION.md -->

## What it does

If you've got two physical servers (e.g. at different locations) running
redundant copies of a service (e.g. a web server) Watchdoggy will monitor them and, if one server explodes, automatically move traffic to the alive server by updating DNS records.

Watchdoggy does not require a third server: instead, it runs on _both_ of your servers and notices if the other one stops responding. This approach has some limitations (distinguishing a peer being dead vs my connection being dead), but I try to counter this with health checks and heuristics, so it should work well in almost all cases.

Watchdoggy performs failover at the DNS level, so it'll only work for clients that use DNS, unlike the IP re-routing shenanigans you might do in a data center. Nor is it datacenter-grade in other ways, e.g. failing over takes a few minutes (healthcheck period) + DNS TTL, and already-open connections cannot be saved.

Its goal is not to provide perfect redundancy, but to be 100x better than my homelab going entirely offline due to one power cut.

## Requirements

Watchdoggy is very tailored to my requirements, but it _should™_ work with your homelab if it fits certain prerequisites.

- You have two nodes you want to switch traffic between. More nodes are not currently supported.
- The application that receives said traffic can be run simultaneously on both nodes (i.e. an active + hot standby situation)
  - Watchdoggy does _not_ handle syncing config or state of this application for you!
  - Personally, I use Caddy with synced config and DNS-01 HTTPS certificates, since reverse proxies are (mostly) stateless
- You have a Tailscale connection between those two nodes
  - Or similar VPN connection, or a LAN connection
- Your DNS records must be managed by Cloudflare DNS
- Your servers must be Linux, and able to either run Python, or a Docker container

## Usage

_you seriously want to deploy this thing?_

Watchdoggy can be deployed using Docker Compose, or as a systemd service.

For full details on how to do this, (AI-written) documentation is available in
[DESCRIPTION.md](DESCRIPTION.md#configure).

## Contributing

### Publishing a new version

Use `bump.sh`! Commands do what they say on the tin.

```bash
# increment minor version, e.g. 0.2.1 => 0.3.0
./scripts/bump.sh minor
# commit it (either on main or on a branch)
./scripts/bump.sh commit
# tag and push to GitHub, which triggers Docker image publish
./scripts/bump.sh tag --push
```

And then commit

## Credits

Designed and specified by Mish and coded mostly by DeepSeek v4.1 and Kimi K3.1 Pro, using Command Code and Vercel's [fx](https://github.com/vercel-labs/fx).

Available under CC-0: do what you like. No warranty.
