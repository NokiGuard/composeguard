# Changelog

## 0.6.0 (2026-12-25)

No rule changes: the same file gives the same findings as in 0.5.0, unless you
add a `.composeguard.yml`.

### Added

- Ignore a rule for one service: `--ignore CG020:portainer`.
- `.composeguard.yml` in the current directory lists accepted findings, each
  with a reason. See `docs/ignoring-findings.md`. `--config` picks another file
  and `--no-config` turns it off.
- `--explain CG020` says what a rule means and how to fix it, and
  `--list-rules` lists them all.
- Folders can be checked: `composeguard ~/docker` finds the Compose files in it.
- `-` reads standard input, so the combined result of `include:`, `extends:`
  and override files can be checked with
  `docker compose config --no-interpolate | composeguard -`.

## 0.5.0 (2026-12-24)

39 rules, up from 28.

**Before upgrading in CI:** some files that used to exit `0` now exit `2`, and
the new high and critical rules can fail a build that used to pass. Use
`--ignore` for the ones you accept.

### Changed: exit codes

- **Files with nothing to check now exit `2` instead of `0`.** This covers
  empty files, a missing or misspelled `services:`, `services:` that is empty
  or not a mapping, services that aren't mappings, and files that only
  `include:` others. They were reported as clean without being checked.
- Files with duplicate keys now exit `2`. Compose rejects them too.
- Malformed tagged values, and unexpected errors inside a rule, exit `2`
  instead of crashing with `1`. The remaining files are still checked.

### Fixed: insecure settings that were missed

- `${VAR:-default}` is now read as its default, in every rule.
- Quoted booleans such as `privileged: "true"` are recognised.
- Named volumes whose `driver_opts` bind a sensitive host path (CG020, CG021).
- `use_api_socket: true` (CG020).
- `pre_start` init containers are now checked.
- Passing through all of `/dev` is critical, device paths are normalised, and
  SD cards, `/dev/disk/*` and other raw disks are high (CG022).
- Secret names such as `DB_PASS`, `MYSQL_PWD`, `TS_AUTHKEY` and
  `ENCRYPTION_KEY`; tokens inside a longer value (`Bearer …`); and passwords
  starting with an escaped `$$` (CG030, CG031).
- `/run/systemd`, `/run/dbus`, `/var/spool/cron`, other container engines'
  data directories, and bare `~` (CG021).
- Device rules for raw memory are critical and for disks high (CG023).
- `systempaths=unconfined` (CG060), `label=type:spc_t` (CG061), joining another
  container's IPC namespace (CG072), IP forwarding on all interfaces (CG073),
  `AUDIT_READ` (CG004), and limits of `0` (CG050).

### Fixed: false alarms

- Read-only mounts of `/etc/localtime`, `/etc/timezone`, `/etc/ssl/certs` and
  `/usr/share/zoneinfo` (CG021).
- Anonymous volumes such as `/run` are no longer treated as host mounts.
- Names like `sk-learn-model-server` are no longer reported as API keys (CG031).
- `read_only: "true"` no longer triggers CG007.
- Settings that only describe a secret, such as `MAX_TOKENS` or
  `PASSWORD_MIN_LENGTH`, and values under `/run/secrets/` (CG030).
- Services that `extends:` another in the same file inherit its hardening.
- `ip_unprivileged_port_start=0`, which is Docker's default (CG073).
- Published ports under `network_mode: host`, where they have no effect (CG040).
- `no-new-privileges` without a value (CG006), and image names that come
  entirely from a variable (CG010).

### Changed: severities

- Capabilities that Docker grants by default (`SETUID`, `SETGID`,
  `DAC_OVERRIDE`, `NET_RAW`, `SYS_CHROOT`, `AUDIT_WRITE`) are low instead of
  medium, so `cap_drop: [ALL]` plus the few you need no longer scores worse
  than keeping them all (CG004).

### Added

- **CG024** (high): credentials such as `~/.ssh`, `~/.aws` and `~/.kube`
  mounted into a container.
- **CG033** (high/medium): secrets in commands, health checks, lifecycle hooks,
  inline configs and network-share mount options.
- **CG034** (medium): default and well-known passwords, including
  `${DB_PASSWORD:-changeme}`.
- **CG041** (high/medium): authentication switched off.
- **CG042** (critical/high/medium): the Docker API served over TCP.
- **CG012** (medium): builds from a remote source that isn't pinned.
- **CG013** (medium/low): `include:` or `extends:` from a remote source.
- **CG014** (high/medium): `provider:` programs, which run on the host.
- **CG025** (medium): shared mount propagation.
- **CG062** (high/medium): builds that run privileged or on the host network.
- **CG074** (high): privileged lifecycle hooks.
- Top-level `jobs:` (Compose 5.8) are checked like services.
- `!reset`, `!override` and multi-document files are supported.
- A warning when a file uses `include:`, or `extends:` from another file,
  because those files aren't checked. The exit code doesn't change.

### Security

- Service names, paths and messages are escaped before printing, so a file
  can't forge output lines or send terminal escape codes.
- `<<` merge expansion is bounded, and a slow URL pattern was fixed. Small
  files could previously use excessive memory or time.
