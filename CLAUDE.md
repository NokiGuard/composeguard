# CLAUDE.md — composeguard

Static analyzer for `docker-compose.yml` that flags insecure configurations. Python 3.12 CLI built secure-by-default. `BRIEF.md` is the original (frozen) spec; the shipped rule set has since grown well beyond it — this file's rule table is the authoritative list.

## Severity scheme

Four levels: `low`, `medium`, `high`, `critical`. Compare via `Severity.rank` (LOW=0, MEDIUM=1, HIGH=2, CRITICAL=3), not by name. Grading principle: severity = criticality × exploitability — `critical` is reserved for configurations that hand over the host outright (privileged mode, engine sockets, SYS_ADMIN, raw memory devices, all-device cgroup rules).

The CLI's `--fail-on` defaults to `high`; CRITICAL outranks HIGH, so the default CI gate fails on both. LOW and MEDIUM findings are surfaced but do not fail CI by default.

## Implemented rules

| ID | Severity | What it flags |
|---|---|---|
| CG001 | critical | `privileged: true` |
| CG002 | high | `network_mode: host` |
| CG003 | high | `pid: host` |
| CG004 | critical / high / medium / low | dangerous Linux capabilities in `cap_add`. critical: SYS_ADMIN, ALL, SYS_MODULE; high: NET_ADMIN, SYS_PTRACE, SYS_RAWIO, SYS_BOOT, MAC_*, DAC_READ_SEARCH ("shocker" escape), BPF; medium: SYS_TIME, AUDIT_CONTROL, AUDIT_READ, PERFMON, CHECKPOINT_RESTORE; low: SYSLOG, and the ones Docker grants by default (DAC_OVERRIDE, AUDIT_WRITE, SYS_CHROOT, SETUID, SETGID, NET_RAW), so that adding them back after `cap_drop: [ALL]` doesn't score worse than doing nothing |
| CG005 | high | `ipc: host` |
| CG006 | low | missing `security_opt: no-new-privileges:true` |
| CG007 | low | missing `read_only: true` |
| CG008 | high | explicit `user: root` / `user: "0"` / `user: "0:0"` |
| CG009 | high | `userns_mode: host` |
| CG010 | medium | unpinned image (`:latest` or no tag; digests always pass). Skipped when `build:` is set — `image:` then just names the built result — and when the name or tag comes from a variable without a default |
| CG012 | medium | build from a remote context (`build`, `build.context`, `additional_contexts`) that isn't pinned to a full commit, `?commit=` or `?checksum=` |
| CG013 | medium / low | `include:` or `extends.file` loaded from a remote source (`oci://`, `https://`, git); low when pinned, since composeguard still can't see its contents |
| CG014 | high / medium | `provider:` service — Compose runs the named program on the host. High when `type` is a path, else medium; `model` is exempt |
| CG011 | low | `cap_add` is set without `cap_drop: [ALL]` (defense-in-depth) |
| CG020 | critical | container-engine socket exposure: docker.sock (`/var/run` and `/run` forms), containerd, podman, CRI-O, balena sockets, and parent-dir mounts (`/run`, `/var/run`, `/run/containerd`, …) that contain them. Socket filenames also match under any prefix, so rootless/per-user engines (`/run/user/1000/docker.sock`, `${XDG_RUNTIME_DIR}/…`, `~/.docker/run/docker.sock`) are caught. Also `use_api_socket: true`, and named volumes whose `driver_opts` bind one of these paths. Fires on read-only mounts too — ro does not block socket API calls |
| CG021 | critical / high / medium / low | mount of sensitive host path. `/` = critical writable / high ro; `/etc`, `/root`, `/var/lib/{docker,containerd,containers,kubelet}` = high (rw or ro); `/run/systemd` = high writable / medium ro; `/run/dbus` = medium; `/var/spool/cron` = high writable / low ro; kernel/system paths (`/sys`, `/proc`, `/dev`, `/usr`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/sbin`, `/bin`, `/boot`) = high writable / medium read-only; `/var`, `/home` (also bare `~` / `$HOME`, but not their subdirectories) = medium writable / low read-only. Paths are lexically normalized first (`..`, `//`), and short-form mode is parsed as a comma list (`ro,z` is read-only). Named volumes with bind `driver_opts` are graded by their `device`; anonymous volumes (container path only) are not host mounts. Read-only mounts of `/etc/localtime`, `/etc/timezone`, `/etc/ssl/certs` and `/usr/share/zoneinfo` are not flagged |
| CG022 | critical / high / medium / low | host device passed via `devices:`, tiered: all of `/dev`, `/dev/mem`, `/dev/kmem`, `/dev/port` = critical; raw disks (`/dev/sd*`, `/dev/hd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`, `/dev/mapper/*`, `/dev/dm-*`, `/dev/loop*`, `/dev/md*`, `/dev/mmcblk*`, `/dev/disk/*`, `/dev/sg*`, `/dev/nbd*`, `/dev/zd*`, `/dev/bcache*`) = high; `/dev/kvm`, `/dev/net/tun`, `/dev/fuse` = medium; peripherals (`/dev/dri*`, `/dev/snd*`, `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/video*`, `/dev/usb*`, `/dev/bus/usb*`, `/dev/input*`, `/dev/hidraw*`, `/dev/nvidia*`, `/dev/serial/*`, `/dev/ttyS*`, `/dev/ttyAMA*`, `/dev/gpiomem`, `/dev/apex_*`) = low; anything else under `/dev/` = medium |
| CG023 | critical / high / medium | `device_cgroup_rules`: type `a` or `*:*` major:minor = critical (all-device access with default CAP_MKNOD), or the raw memory devices (`c 1:1`, `1:2`, `1:4`, `1:*`) = critical; readable or writable block devices = high; any other rule = medium |
| CG024 | high | credentials in a home directory mounted (read-only too): `.ssh`, `.aws`, `.kube`, `.gnupg`, `.config/gcloud`, `.docker` / `.docker/config.json` under `~`, `$HOME`, `/root`, `/home/*` or `/Users/*`. Reported instead of CG021. Not flagged: an app's own `.ssh` elsewhere, `known_hosts`, `*.pub`, read-only `authorized_keys` |
| CG025 | medium | `shared` / `rshared` mount propagation (short-form mode or `bind.propagation`) |
| CG030 | medium | secret-looking env var key (PASSWORD/SECRET/TOKEN/API_KEY/etc.) with an inline value, or any env value embedding a password in a URL (`postgres://u:pw@db`). Keys that point at or describe a secret (`_FILE`, `_URL`, `_NAME`, `_LENGTH`, `_EXPIRE…`, `MAX_TOKENS`, …), values under `/run/secrets/` and flag values (`true`, `0`, `enabled`, …) are not flagged. The default in `${VAR:-default}` is a committed literal, so it is checked. Other values starting with `$` (`${VAR}` or `$VAR` interpolation) are placeholders, not flagged — `$$` is Compose's escape for a literal `$`, so `$$ecret` is flagged, but escaped hashes (`$$2b$$…`) are not. Suppressed when CG031 fires on the same var |
| CG031 | high | env value matching a known token shape regardless of key name: GitHub (`gh[pousr]_`, `github_pat_`), AWS key IDs (`AKIA`/`ASIA`), `sk-…` API keys (vendor-prefixed or an unbroken run with a digit, so `sk-learn-…` is not one), Slack `xox*`, GitLab `glpat-`, JWTs, PEM private-key blocks. Matched anywhere in the value (`Bearer …`, `https://token@host`) |
| CG032 | high / medium | same secret detection applied to `build.args` (token shape = high, key-name or URL-password match = medium) — build args are baked into image layers |
| CG033 | high / medium | secrets outside `environment`: `command`, `entrypoint`, `healthcheck.test`, `post_start`/`pre_stop` commands, top-level `configs.*.content` and `volumes.*.driver_opts.o`. Token shape = high; an option whose name *ends* in a secret word (`--db-password x`, `--token=x`) or a URL password = medium. Any value containing `$` or starting with `/` is skipped. Hook `environment:` gets the normal CG030/CG031/CG034 checks |
| CG034 | medium | a secret-looking env var whose value is a `${VAR:-default}` default, or a well-known password (`changeme`, `admin`, …). Reported instead of CG030; token shapes stay CG031 |
| CG040 | medium | port published to all interfaces: no `host_ip`, `0.0.0.0`, or IPv6 `::` (short form `":::8080:80"` included; bracketed hosts like `[::1]` parse correctly). Skipped under `network_mode: host`, where Docker discards published ports |
| CG041 | high / medium | authentication switched off: `POSTGRES_HOST_AUTH_METHOD=trust`, `MYSQL_ALLOW_EMPTY_PASSWORD` / `MARIADB_ALLOW_EMPTY_ROOT_PASSWORD` (any value), `xpack.security.enabled=false`, Traefik `--api.insecure` / `TRAEFIK_API_INSECURE`, `--auth none`. High when that service's port is published beyond loopback or the host network is used, else medium |
| CG042 | critical / high / medium | Docker API over TCP: container port 2375 published beyond loopback = critical (high for a `socket-proxy` image); a daemon told to listen without TLS (`DOCKER_TLS_CERTDIR=""`, `-H tcp://0.0.0.0:2375`) = medium. Clients using `DOCKER_HOST=tcp://…` are not flagged |
| CG050 | low | no memory or CPU limit set (a limit of `0` means unlimited) |
| CG051 | low | `oom_kill_disable: true` |
| CG052 | low | `logging: { driver: none }` (audit-trail loss) |
| CG060 | high | `security_opt` disables AppArmor (`apparmor=unconfined`) or seccomp (`seccomp=unconfined`), or unmasks `/proc` and `/sys` (`systempaths=unconfined`) |
| CG061 | high | `security_opt` disables SELinux label confinement (`label:disable` / `label=disable`, or the unconfined type `label=type:spc_t`) |
| CG062 | high / medium | build sandbox disabled: `build.privileged` or the `security.insecure` entitlement = high; `build.network: host` or `network.host` = medium |
| CG070 | high | `cgroup: host` |
| CG071 | medium | `uts: host` |
| CG072 | medium | `network_mode:`, `pid:` or `ipc:` joined to another container (`container:…` / `service:…`) |
| CG073 | low | dangerous-but-namespaced sysctls: `net.ipv4.ip_forward=1`, `net.ipv4.conf.all.forwarding=1`, `net.ipv6.conf.all.forwarding=1`. `ip_unprivileged_port_start=0` is Docker's own default, so it isn't flagged. Deliberately tiny set — Docker rejects non-namespaced sysctls, so `kernel.*` escape vectors can't appear in a working compose file |
| CG074 | high | `post_start` / `pre_stop` hook with `privileged: true`. `user: root` on a hook is documented, intended use and isn't flagged |

Top-level `jobs:` are checked exactly like services and reported as `jobs.NAME` (a file with only `jobs:` must have `triggers`, or it is a CI workflow rather than a Compose file). `provider:` services have no container, so CG006/CG007/CG050 are skipped for them. `pre_start` steps are checked like services, reported as `service.pre_start[N]`, except for CG006/CG007/CG008/CG011/CG050: steps inherit whatever they don't declare, and running as root is the usual reason to have one.

Note: CG011 lives in the capability logic (privilege band) despite its ID — a pre-existing ID/band mismatch, kept for stability.

## Git workflow

This folder is its own git repository — pushes go to `NokiGuard/composeguard`. Commit and push after every meaningful unit of work (new rule, bug fix, doc change, dep bump). Do not run `git` from the workspace root for this project.

## How to run things

`uv` is the package manager. Everything else runs through it.

```bash
uv sync --all-extras --dev          # install deps incl. dev tools
uv run pytest                        # tests + coverage gate (80%)
uv run pytest tests/test_analyzer.py::test_flags_privileged   # single test
uv run ruff check .                  # lint
uv run ruff format .                 # format
uv run mypy                          # strict type check
uv run bandit -r src -c pyproject.toml   # SAST on our code
uv run composeguard <file.yml>       # invoke the CLI from source
```

For pip-audit, audit only locked runtime deps (the dev tooling pulls in
`pip` transitively, which would contaminate the audit set):

```bash
uv export --frozen --format requirements-txt --no-emit-project --no-default-groups --no-hashes -o runtime-reqs.txt
uv run pip-audit --strict -r runtime-reqs.txt
```

CI (`.github/workflows/ci.yml`) runs lint → typecheck → test → bandit → pip-audit on Python 3.12–3.14, for PRs, `main`, `v*` tags and weekly; CodeQL runs separately. Pre-commit (`.pre-commit-config.yaml`) runs ruff, mypy and bandit from the project environment (so versions match `uv.lock`), plus gitleaks. It does not run the tests or pip-audit.

## Architecture

Single-purpose CLI; the core is small.

```
src/composeguard/
├── cli.py        # argparse, exit-code logic, --fail-on threshold, --explain, ANSI coloring
├── models.py     # Severity, Finding, CheckFn type alias
├── loader.py     # Compose-aware safe YAML: !reset/!override, duplicate keys, multi-doc merge, same-file extends, ${VAR:-default}
├── rules.py      # RULES: title, severities, why and fix for each rule (--list-rules, --explain)
├── ignores.py    # --ignore CG###:SERVICE and .composeguard.yml
├── discovery.py  # finding Compose files in a folder
├── analyzer.py   # file reading + orchestration loop (services, pre_start steps, project checks); re-exports Severity/Finding
└── checks/       # one module per rule band, each exposing a CHECKS tuple
    ├── __init__.py   # ALL_CHECKS (per service) and ALL_PROJECT_CHECKS (whole document)
    ├── _values.py    # scalar_str, is_true, resolve_defaults: reading untrusted YAML values
    ├── privilege.py  # CG001-CG009, CG011, CG070-CG074
    ├── image.py      # CG010, CG012-CG014
    ├── mounts.py     # CG020-CG025
    ├── secrets.py    # CG030-CG034
    ├── network.py    # CG040-CG042
    ├── resources.py  # CG050-CG052
    └── sandbox.py    # CG060-CG062
```

`analyzer.analyze(path)` is the entry point used by `cli.main`. It returns an `Analysis`: the findings, plus notes about config that wasn't checked (`include:`, and `extends:` from another file), which the CLI prints as warnings without changing the exit code. `analyze_stream` does the same for an open file (standard input). `analyze_file(path)` returns just the `list[Finding]`; each `Finding` has a stable `rule_id` (`CG###`), a `Severity`, a `message`, and a service name. Import `Severity`/`Finding` from `composeguard.analyzer` (backwards-compatible re-export) or `composeguard.models`. The CLI exits 1 when any finding meets or exceeds `--fail-on` (default `high`), and 2 when any input file could not be analyzed (missing, unreadable, invalid YAML, no services) — this is the contract callers (CI users) depend on, so don't break it without bumping the major version.

## Security invariants (do not violate)

This tool parses YAML from untrusted sources (random GitHub repos, forum posts). The following hold across every change and are reflected in `SECURITY.md`:

- **`SafeLoader` only** — all parsing goes through `loader.load_compose`, a `yaml.SafeLoader` subclass. Never `yaml.load`/`unsafe_load`, and never a constructor that builds anything but plain data. The only custom tags are Compose's `!reset` and `!override`.
- **Merges are budgeted** (`MAX_MERGED_ENTRIES` in `loader.py`). `<<` and multi-document merges copy entries, so nested aliases can explode without any stringification. New code that copies containers must spend from the budget or visit each container once.
- **1 MiB input cap** (`MAX_FILE_BYTES` in `analyzer.py`). Reject larger files before parsing.
- **Never `str()`/`repr()`/f-string a non-scalar YAML value.** YAML aliases let a ~500-byte file describe a 10⁹-element structure; `safe_load` builds it cheaply by sharing references, and stringifying is what expands it (billion laughs). Use `checks._values.scalar_str`, which returns `None` for containers. `test_alias_bomb_does_not_expand` guards this.
- **Parse failures are `ValueError`s, not crashes.** `load_compose` and `read_yaml` convert YAML, UTF-8 and nesting-depth errors; the CLI reports them on stderr, keeps going, and exits 2. An unexpected exception in a rule is also exit 2, never 1.
- **Nothing to check is an error, not clean.** No `services:` or `jobs:`, an empty one, or a non-mapping entry raises `ValueError` (exit 2).
- **Escape untrusted text at output.** Everything from the file (names, paths, messages) goes through `cli._safe` before printing.
- **No network calls.** No `requests`, `httpx`, `urllib.request` etc.
- **No subprocess execution.** No `subprocess`, `os.system`, shell-outs.
- **A checked project can't hide its own findings.** `.composeguard.yml` is only read from the current directory (or `--config`), never from the folder being checked, and the ignored count is always printed.
- **Read-only file access** to user-supplied paths, plus `.composeguard.yml` in the current directory. No writes outside `tmp_path` in tests.

If a feature seems to need any of these, stop and discuss with the user first.

## Adding a new rule

1. Write a `_check_*(name, svc) -> list[Finding]` function in the right `checks/` module and add it to that module's `CHECKS` tuple. A rule that needs top-level sections (`volumes:`, `secrets:`) takes the whole document instead and goes in `PROJECT_CHECKS`. Values arrive with `${VAR:-default}` already resolved; use `is_true` for booleans, since Compose accepts `"true"`. Severity-graded rules use a module-level lookup table (see `_CAP_SEVERITY`, `_SENSITIVE_PATHS`, `_DEVICE_SEVERITY`, `_TOKEN_PATTERNS`).
2. Pick the next free `CG###` id. Convention:
   - `CG001–CG009`: process-privilege / namespace flags (`privileged`, host namespaces, `user:root`, `userns_mode`, hardening flags) — **full**; overflow goes to CG070+
   - `CG010–CG019`: image / supply-chain (unpinned tags, missing digest, `:latest`)
   - `CG020–CG029`: dangerous mounts and device passthrough (engine sockets, sensitive host paths, `devices:`, `device_cgroup_rules`)
   - `CG030–CG039`: secrets in configuration (env vars, build args)
   - `CG040–CG049`: network exposure (ports, host_ip)
   - `CG050–CG059`: resource limits / availability / operational hygiene (limits, OOM, logging)
   - `CG060–CG069`: MAC / sandbox bypass (AppArmor, seccomp, SELinux)
   - `CG070–CG079`: namespace / cgroup / kernel-tunable sharing (overflow of the full CG001–009 band)
3. Assign severity by criticality × exploitability: `critical` = hands over the host outright; `high` = strong escape/takeover surface; `medium` = meaningful weakening; `low` = hygiene/defense-in-depth. Rules that fire on the *absence* of hardening (like CG006/CG007/CG050) must be low, or the tool becomes too noisy to gate CI.
4. Add a positive test (rule fires, with the expected severity) and a negative test (rule does not fire on a clean config) in `tests/test_checks.py`. The `HARDENED_SERVICE` constant in `tests/helpers.py` is the negative-baseline (graded tables have their expected values spelled out in `tests/test_severities.py`); the new rule must not fire on it — prefer rules that only fire on explicitly-present misconfiguration. If you add a new missing-X rule, update `HARDENED_SERVICE` in the same commit.
5. Add the rule to `RULES` in `rules.py`. `tests/test_rules.py` fails until the checks, `RULES` and the table here agree, and runs any YAML in `fix` through the rule.
6. If the rule changes CLI behavior or output, update `tests/test_cli.py`, the rule table here, the rule list in `README.md`, and the bad/good fixtures in `examples/` (regenerate `examples/README.md` output by actually running the CLI — don't hand-edit).

## Distribution

Two install paths, both pinned to a tag:

- `pipx install "git+https://github.com/NokiGuard/composeguard.git@vX.Y.Z"`
- `curl -fsSL https://raw.githubusercontent.com/NokiGuard/composeguard/vX.Y.Z/scripts/install.sh | sh` (script tries `uv tool install`, falls back to `pipx`)

When cutting a release, these must agree on the version (`tests/test_release.py` checks 1–4), then push the tag:

1. `[project].version` in `pyproject.toml`
2. `__version__` in `src/composeguard/__init__.py`
3. default `VERSION` in `scripts/install.sh`
4. the documented install URLs in `README.md` (the `@vX.Y.Z` and `/vX.Y.Z/` parts)
5. run `uv lock` so `uv.lock` reflects the new project version

Then `git tag -a vX.Y.Z -m "..."` and `git push origin vX.Y.Z`. CI runs on the tag and checks that it matches the package version; once it is green, create a release with `gh release create vX.Y.Z --generate-notes`.
