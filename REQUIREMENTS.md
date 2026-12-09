# Watchdoggy requirements

## 1. Purpose

Run one Python daemon at each site (`surrey` and `lboro`) to provide best-effort, global active/standby failover for public Caddy ingress. The active node updates all explicitly managed Cloudflare A/AAAA records to its own public addresses and performs DDNS when those addresses change.

Version 1 must work without any application, database, or monitoring service at either site being available. Tailscale is required only for peer heartbeats and coordinated operator actions; public monitoring and Cloudflare access do not use Tailscale.

## 2. Scope and operating model

- There is one global `PRIMARY` and one `STANDBY`, not per-service ownership.
- Failover and failback affect every managed record. Partial transfers are a transition state, not a supported final state.
- Every managed hostname must be configured to run at both sites.
- Both nodes require dynamic public IPv4 and IPv6 addresses.
- Python 3.12+ on Linux, including ARM and x86 architectures. Run as an unprivileged long-lived service, normally under systemd.
- Only explicitly configured Cloudflare A and AAAA records are managed. Wildcards, CNAMEs, record discovery, and other record types are out of scope.
- DNS-only records are the normal case. Proxied records may be managed, but their proxy setting must be preserved. The public Caddy health URL must be DNS-only so its probe reaches Caddy rather than only Cloudflare's edge.
- Caddy configuration/certificate synchronisation, backend replication, application health checking, third-party arbitration, alerting integrations, Grafana integration, and a web UI are out of scope.

## 3. Roles and startup

Supported operational states are `UNINITIALISED`, `STANDBY`, `PRIMARY`, `TAKING_OVER`, `DEGRADED`, and `CONFLICT`.

- Fresh nodes start `UNINITIALISED` and must not write DNS.
- An operator explicitly bootstraps the intended primary after validating both configurations and current DNS. Bootstrap runs the same local preflight as takeover.
- The other node must remain standby. Initial primary selection must not be inferred from a startup race.
- The primary performs routine DDNS. The standby monitors its own addresses but never writes managed records until a transfer begins.
- There is no automatic failback. A returning former primary must not move traffic back merely because it was previously primary.
- If reconnecting peers both claim primary, inspect current Cloudflare records and exchanged node addresses:
  - If all managed records consistently identify one peer, that peer stays primary and the other demotes itself without changing DNS.
  - Otherwise both enter `CONFLICT`, suspend DNS writes, and require operator resolution.
- Only one role transition may run at a time. Role transitions must survive restart; an incomplete transfer resumes forward reconciliation rather than rolling back.

## 4. Monitoring and automatic takeover

Default check interval: 30 seconds. Default continuous failure window: 180 seconds. Both are configurable.

The standby evaluates four remote check classes against the primary:

1. **ICMP:** ping the primary's current public IPv4 and IPv6 addresses. The class is alive if either responds.
2. **Public Caddy HTTP:** request a configured dedicated public health URL with normal TLS verification and an expected HTTP status. This tests public ingress and Caddy, not application upstreams.
3. **Inbound heartbeat:** verify that an authenticated heartbeat has been received from the primary within the allowed interval.
4. **Outbound heartbeat:** send an authenticated heartbeat/request to the primary and require a valid response.

Automatic takeover is allowed only when:

- all four classes have failed continuously for the full configured window;
- at least one sample of every class occurred within that window;
- any successful check resets the full failure window;
- the failure conditions still hold on an immediate final check;
- the local takeover preflight passes;
- durable storage is healthy; and
- the peers' common managed configuration matches.

A Tailscale outage alone, a successful heartbeat, a ping response, or a successful public health response must prevent automatic takeover. Consequently, partial connectivity failures may require manual forced takeover.

Local monitoring runs periodically at both sites and immediately before takeover:

- configured Caddy admin/local health endpoint is healthy;
- outbound internet access works;
- both public IP addresses are freshly validated; and
- Cloudflare authentication and zone/record reads work.

Local readiness does not include application upstream checks or an external test of the standby's inbound NAT path.

There is no queued takeover after an abort. A later attempt is allowed only while all automatic conditions still hold, and is abandoned as soon as any remote check recovers.

## 5. Heartbeats and peer API

- Heartbeats and peer control use an authenticated HTTPS API reachable only over Tailscale in v1.
- Heartbeats occur in both directions and carry node ID, current role, current validated public addresses, common-config fingerprint, timestamp, and a sequence/nonce.
- Peer credentials must be authenticated for every request; mutation requests require replay protection and explicit authorisation.
- Requests have bounded timeouts and never block unrelated monitoring.
- The common-config fingerprint covers managed records, public health policy, timing policy, and failover behaviour, excluding site-specific credentials and endpoints.
- A common-config mismatch blocks automatic takeover. A manual transfer requires visible acknowledgment via forced mode.
- Caddy configuration synchronisation remains external; the watchdog fingerprint is not a Caddy configuration hash.

## 6. DDNS and Cloudflare behaviour

- Discover public IPv4 and IPv6 independently through at least two configurable HTTPS echo services per family.
- Reject invalid, private, loopback, link-local, or unspecified addresses. Responses for a family must agree.
- If an address family cannot be validated, do not alter either address family's records. Never substitute a cached address during takeover.
- Only the primary writes during ordinary DDNS. It compares desired state first and makes no API mutation when records already match.
- Managed records must exist exactly once and match their configured zone, name, type, and expected proxied state. Do not create, delete, or modify unrelated records.
- TTL is configurable and defaults to 60 seconds for DNS-only records. Log any effective TTL imposed differently by Cloudflare.
- Before a transfer begins, Cloudflare API access and all configured record lookups must succeed. Credentials are read at runtime and never written to logs or SQLite.
- After each mutation, read the record back through the Cloudflare API to verify its content. This is not proof of resolver/client propagation.
- If only some records update, enter `TAKING_OVER` and converge the remaining records forward using bounded retries with exponential backoff, jitter, and `Retry-After` handling. Do not automatically restore the old addresses.
- If Cloudflare is unreachable before any mutation, abort and remain standby. If it fails during a partial transfer, remain in the transition and retry.
- Respect API rate limits. All operations must be idempotent and safe to repeat after restart.
- DNS TTL is only a cache hint; requirements must not promise immediate client failover.

## 7. Manual operations

Provide a local CLI with at least:

- `status`: role, transition/degraded state, current IP observations, recent check state, peer/config status, and last DNS verification;
- `preflight`: run local readiness checks without changing state or DNS;
- `bootstrap`: explicitly establish the first primary;
- `takeover`: perform a coordinated transfer on the node intended to become primary;
- `takeover --force`: transfer when the old primary is unreachable, or explicitly acknowledge a config mismatch;
- `failback`: a manual coordinated transfer to the original site, with no special automatic restoration behaviour.

A coordinated transfer:

1. runs the destination preflight;
2. asks the current primary to demote and stop DDNS, and verifies acknowledgment;
3. assigns the destination `TAKING_OVER` and updates/verifies all records;
4. marks it `PRIMARY` only after Cloudflare confirms every record.

Forced mode bypasses the remote failure window and old-primary demotion only. It must not bypass storage health, local Caddy/internet checks, fresh dual-stack IP validation, or Cloudflare preflight. Storage degradation blocks every manual or automatic ownership change, including forced takeover.

## 8. Persistence, degraded mode, and logs

Use local SQLite for durable operational state, not a shared database. Persist node identity, role, transition state, last known addresses, config fingerprint, and sufficient progress to resume a transfer.

- Use transactions and crash-safe SQLite settings. Restarting during monitoring resets the current continuous failure window.
- On SQLite write/open failure after startup, copy essential state into memory, continue monitoring, and emit a critical degraded signal.
- An established primary may continue safe DDNS in memory. No manual or automatic ownership change is permitted until durable storage recovers.
- After storage recovery, require a fresh full failure window before automatic takeover.
- If role/transition state cannot be loaded at startup because the DB is missing or corrupt, start inert and require operator recovery; never guess that the node is primary.

Version 1 records incidents in structured logs, not a queryable event table. Log to stderr/journald with UTC timestamps and include:

- individual failures and transitions in check state;
- start and end of each sustained failure window;
- takeover reason and triggering evidence;
- source/destination addresses and each Cloudflare mutation/verification;
- manual/forced action and result;
- retries, errors, storage degradation, and dual-primary conflicts.

Routine successful probes may be sampled to avoid log flooding. Logs must redact credentials and must not crash the daemon when a logging sink fails. `journalctl` is the v1 incident-history interface.

## 9. Robustness and security

- All network calls have finite connect/request timeouts; expected network, HTTP, DNS, SQLite, and parsing errors must not terminate the daemon.
- Use monotonic time for intervals and failure windows; use UTC only for timestamps.
- Separate Cloudflare and peer credentials. Cloudflare tokens need only DNS read/edit access for the configured zones. Keep secrets out of the repository, command arguments, logs, and heartbeats.
- Health endpoints must not expose sensitive details publicly.
- Cloudflare updates affect only configured records and may be tested against a dedicated test zone, never production by default.

## 10. External prerequisites

The deployment, not the watchdog, must ensure:

- both routers forward the required public IPv4/IPv6 traffic to their local Caddy;
- both Caddy instances can serve every managed hostname;
- each Caddy independently obtains and renews certificates using Cloudflare DNS-01;
- the dedicated public Caddy health URL works at both sites and is DNS-only;
- outbound access to Tailscale, public-IP echo services, and Cloudflare is available;
- watchdog common configuration is kept identical by the operator.

The watchdog does not prove backend availability, redundant application data, or correct standby NAT/certificate configuration beyond the explicitly defined local checks.

## 11. Known limitations

- Two nodes cannot distinguish every site failure from a network partition. Best-effort takeover can produce dual primaries and competing DDNS writes while partitioned. No strict single-writer or consensus guarantee is claimed.
- Strict all-check failure favours avoiding false takeover over availability; operators may need forced takeover.
- Cloudflare, public echo services, and local outbound internet are failover dependencies.
- DNS caching and existing connections can extend an outage after records change.
- Failing over Caddy does not make an unhealthy or non-redundant upstream service available.
- A simultaneous public-path failure and Tailscale failure can satisfy the quorum even when the primary host is alive. This false-takeover risk is part of the accepted best-effort model.

## 12. Acceptance tests

Automated tests must mock Cloudflare, HTTP/ICMP checks, IP discovery, peer APIs, clocks, and storage faults; production DNS must never be required.

At minimum, verify:

1. Fresh nodes never write DNS until explicit bootstrap.
2. Only the primary performs routine dual-stack DDNS, with no writes when records already match.
3. Any one successful remote check class resets the 180-second failure window and prevents takeover.
4. Four continuously failing classes trigger takeover only after every local guard passes.
5. Tailscale-only failure and public-Caddy-only failure do not satisfy strict quorum.
6. Unavailable/disagreeing IP echoes, Cloudflare preflight failure, mismatched config, or degraded storage block the specified actions without guessing addresses.
7. Partial Cloudflare updates resume and converge forward, including after process restart.
8. Coordinated manual swap demotes the old primary first; forced mode handles an unreachable peer without bypassing local guards.
9. Recovery never automatically fails back, and dual-primary reconciliation never silently switches DNS ownership.
10. Disk-full/corrupt-DB behaviour, network timeouts, malformed peer responses, rate limits, and logging failures leave the daemon running or inert as specified.
11. CLI status and logs make role, degraded state, failure evidence, DNS progress, and errors diagnosable without another internal service.
