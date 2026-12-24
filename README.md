# composeguard

Static analyzer for `docker-compose.yml` that flags insecure configurations
before deployment. Built for homelabbers who copy-paste Compose files from
GitHub and forums and rarely audit them.

## What it catches

39 rules across the most common docker-compose security issues:

- `privileged: true`, dangerous capabilities (tiered SYS_ADMIN → SYSLOG), and `cap_add` without `cap_drop: [ALL]`
- Container-engine socket exposure — docker.sock in both `/var/run` and `/run` forms, rootless/per-user sockets, containerd/podman/CRI-O/balena sockets, and parent-dir mounts that contain them (read-only doesn't help)
- Host network / PID / IPC / UTS / cgroup namespaces, `userns_mode: host`, and joining another container's namespace (`container:` / `service:`)
- Explicit `user: root` / `user: "0"`
- Host devices passed into containers, tiered by risk — `/dev/mem` is critical, raw disks are high, GPU/USB peripherals are low
- Permissive `device_cgroup_rules` (`a *:* rwm`)
- AppArmor, seccomp, or SELinux disabled via `security_opt`, privileged builds, and privileged lifecycle hooks
- Missing `read_only`, missing `no-new-privileges:true`
- Unpinned images (`:latest` or no tag), builds from a moving git branch, remote `include:` files, and `provider` programs that run on the host
- Secrets pasted inline in environment variables or `build.args` — including token-shape detection (GitHub/AWS/Slack/GitLab tokens, JWTs, PEM keys) regardless of the variable name, and passwords embedded in URLs (`postgres://user:pass@db`)
- Default or guessable passwords (`${DB_PASSWORD:-changeme}`), and secrets in commands, health checks, inline configs, or mount options
- Logins switched off (`POSTGRES_HOST_AUTH_METHOD=trust`, Traefik `--api.insecure`), and the Docker API served over TCP
- Ports published on all interfaces (IPv4 `0.0.0.0` and IPv6 `::`)
- Missing CPU/memory limits, OOM killer disabled, logging driver `none`
- Dangerous mounts of sensitive host paths (`/`, `/etc`, `/root`, `/var/lib/docker`, kernel/system surfaces), and of your credentials (`~/.ssh`, `~/.aws`, `~/.kube`)
- Relaxed network sysctls (`net.ipv4.ip_forward=1`)

Four severity levels (`critical`, `high`, `medium`, `low`), graded by how
directly the issue converts to host compromise; see [`CLAUDE.md`](CLAUDE.md)
for the rule-by-rule severity table.

## Install

### Prerequisites

You need either [`uv`](https://docs.astral.sh/uv/) (recommended) or
[`pipx`](https://pipx.pypa.io/) on your machine. Both will set up
`composeguard` in an isolated environment so it doesn't pollute your
system Python.

**Install `uv` on Linux / macOS:**

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

`uv` will also fetch Python 3.12 on demand if your system Python is
older — no separate Python install needed.

### Install composeguard

Pick **one** of these:

```bash
# A. Curl install script (review first, then run):
curl -fsSL https://raw.githubusercontent.com/NokiGuard/composeguard/v0.5.0/scripts/install.sh -o install.sh
less install.sh
sh install.sh

# B. Direct via uv:
uv tool install "git+https://github.com/NokiGuard/composeguard.git@v0.5.0"

# C. Direct via pipx:
pipx install "git+https://github.com/NokiGuard/composeguard.git@v0.5.0"
```

All three install the same thing. The script just picks `uv` if
available, otherwise `pipx`.

### Verify the install

`composeguard` is installed onto your `PATH` (typically `~/.local/bin`),
so you call it by name from **any** directory — no `./composeguard` and
no need to be inside the repo:

```bash
composeguard --version
composeguard /path/to/docker-compose.yml
```

If `composeguard --version` reports "command not found" right after
install, your tool bin dir isn't on `PATH` yet. Fix it once with:

```bash
uv tool update-shell    # if you used uv
pipx ensurepath         # if you used pipx
```

…then open a new shell.

## Usage

```bash
composeguard docker-compose.yml
composeguard --fail-on medium service-a/compose.yml service-b/compose.yml
composeguard --color never compose.yml > findings.txt    # plain output
composeguard ~/docker                                    # every Compose file in a folder
composeguard --ignore CG020:portainer compose.yml        # accept a finding for one service
composeguard --explain CG020                             # what a rule means and how to fix it
composeguard --list-rules
```

To check the final result of `include:`, `extends:` and override files, let
Compose combine them first. Keep `--no-interpolate`, or the secrets from your
`.env` file are filled in and reported:

```bash
docker compose config --no-interpolate | composeguard -
```

More detail:

| Topic | |
|---|---|
| [Ignoring findings](docs/ignoring-findings.md) | Accept a finding for one service or file, with a reason |

Exit codes, for CI gates:

| Code | Meaning |
|---|---|
| `0` | no finding at or above `--fail-on` |
| `1` | at least one finding at or above `--fail-on` (default: `high`, which also fails on `critical`) |
| `2` | a file could not be analyzed (missing, unreadable, invalid YAML, or no services to check) — other files are still checked. Also a folder with no Compose files, or a mistake in `.composeguard.yml` |

Severity is colored when stdout is a TTY (override with
`--color always|never`; honors `NO_COLOR`).

See [`examples/`](examples/) for a side-by-side bad/good homelab stack
and an annotated walk-through of what the tool flags.

## Security

This tool parses untrusted YAML. See [SECURITY.md](SECURITY.md) for the
threat model and how to report vulnerabilities.
