"""What each rule means and how to fix it, for --list-rules and --explain.

The checks themselves live in `checks/`. tests/test_rules.py keeps this list,
the checks and the table in CLAUDE.md in step.
"""

from __future__ import annotations

from dataclasses import dataclass

from composeguard.models import Severity

_LOW = (Severity.LOW,)
_MEDIUM = (Severity.MEDIUM,)
_HIGH = (Severity.HIGH,)
_CRITICAL = (Severity.CRITICAL,)


@dataclass(frozen=True, slots=True)
class Rule:
    title: str
    severities: tuple[Severity, ...]  # every level it can report, worst first
    why: str
    fix: str


RULES: dict[str, Rule] = {
    "CG001": Rule(
        "privileged container",
        _CRITICAL,
        "`privileged: true` turns off nearly all isolation. Anyone who gets into the container "
        "can take over the host.",
        "Remove it. Add only the device or capability the app needs:\n"
        "  devices: [/dev/dri:/dev/dri]\n"
        "  cap_add: [NET_ADMIN]",
    ),
    "CG002": Rule(
        "host network",
        _HIGH,
        "The container shares the host's network, so it can reach services that only listen on "
        "localhost, and every port it opens is open on the host.",
        "Remove `network_mode: host` and publish the ports you need:\n"
        '  ports: ["127.0.0.1:8080:8080"]',
    ),
    "CG003": Rule(
        "host processes visible",
        _HIGH,
        "`pid: host` lets the container see every process on the host, and signal or inspect "
        "them when it runs as root.",
        "Remove `pid: host`. Only monitoring and debugging tools need it.",
    ),
    "CG004": Rule(
        "dangerous Linux capability",
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW),
        "Capabilities are pieces of root's power. SYS_ADMIN and SYS_MODULE are enough to take "
        "over the host; others weaken it less, so the severity depends on which one is added.",
        "Drop everything, then add back only what the app fails without:\n"
        "  cap_drop: [ALL]\n"
        "  cap_add: [NET_BIND_SERVICE]",
    ),
    "CG005": Rule(
        "host shared memory",
        _HIGH,
        "`ipc: host` lets the container read and change shared memory used by programs on the "
        "host.",
        "Remove `ipc: host`. If the app only needs more shared memory, use `shm_size: 1gb`.",
    ),
    "CG006": Rule(
        "no-new-privileges not set",
        _LOW,
        "Without it, a process in the container can gain more rights through setuid programs "
        "such as `su`.",
        "Add:\n  security_opt: [no-new-privileges:true]",
    ),
    "CG007": Rule(
        "writable container filesystem",
        _LOW,
        "An attacker who gets in can change the app's files or drop tools into the container.",
        "Make it read-only and give the app writable folders where it needs them:\n"
        "  read_only: true\n"
        "  tmpfs: [/tmp]",
    ),
    "CG008": Rule(
        "runs as root",
        _HIGH,
        "`user: root` overrides the image's own user. Root in the container is root on the host "
        "if it escapes, and for any host folder that is mounted.",
        'Use an ordinary user that owns the app\'s files:\n  user: "1000:1000"',
    ),
    "CG009": Rule(
        "user namespace turned off",
        _HIGH,
        "`userns_mode: host` opts out of user remapping, so root in this container is the real "
        "root user of the host.",
        "Remove `userns_mode: host`.",
    ),
    "CG010": Rule(
        "unpinned image",
        _MEDIUM,
        "`:latest`, or no tag, can point to a different image tomorrow, including a broken or "
        "malicious one.",
        "Use a version, or a digest that can't change:\n"
        "  image: nginx:1.27.3\n"
        "  image: nginx@sha256:<digest>",
    ),
    "CG011": Rule(
        "capabilities added but none dropped",
        _LOW,
        "The service adds capabilities on top of Docker's defaults, most of which it probably "
        "doesn't need.",
        "Add:\n  cap_drop: [ALL]",
    ),
    "CG012": Rule(
        "build from an unpinned remote source",
        _MEDIUM,
        "The build uses whatever is in that repository at the time, so somebody else can change "
        "what you run.",
        "Pin the full commit:\n  build: https://github.com/OWNER/REPO.git#<40-character commit>",
    ),
    "CG013": Rule(
        "Compose config loaded from a remote source",
        (Severity.MEDIUM, Severity.LOW),
        "Whoever controls the remote file controls this deployment. It is low once pinned, "
        "because composeguard still can't see what is in it.",
        "Copy the file into your project, or pin it to a commit or digest. To check its "
        "contents too:\n"
        "  docker compose config --no-interpolate | composeguard -",
    ),
    "CG014": Rule(
        "provider runs a program on the host",
        (Severity.HIGH, Severity.MEDIUM),
        "Compose starts a `provider` program directly on your machine as your user, not in a "
        "container.",
        "Use a normal service if you can. Otherwise read the program before you run it.",
    ),
    "CG020": Rule(
        "container engine socket exposed",
        _CRITICAL,
        "Anything that can talk to the Docker socket can start a privileged container and take "
        "over the host. Mounting it read-only doesn't help.",
        "Remove the mount. If the app only reads container information, put a filtering proxy "
        "such as tecnativa/docker-socket-proxy in between. A tool that manages Docker, such as "
        "Portainer, does need it: accept the finding for that service only.",
    ),
    "CG021": Rule(
        "sensitive host path mounted",
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW),
        "The container can read, and maybe change, files that control the host. The severity "
        "depends on the path and on whether the mount is writable.",
        "Mount only the folder or file the app needs, read-only if possible:\n"
        "  volumes: [./config:/config:ro]",
    ),
    "CG022": Rule(
        "host device passed in",
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW),
        "The container gets direct access to hardware. Raw memory and disks bypass file "
        "permissions; a GPU or USB stick is a much smaller risk.",
        "Pass only the one device the app needs, never all of /dev or a whole disk.",
    ),
    "CG023": Rule(
        "broad device access rule",
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM),
        "`device_cgroup_rules` can allow every device of a kind, including disks and raw memory.",
        "List the exact device under `devices:` instead. If you do need a rule, allow only one "
        "kind of device, such as `c 188:* rw` for USB serial adapters. That is still reported, "
        "but as medium.",
    ),
    "CG024": Rule(
        "your credentials mounted",
        _HIGH,
        "The container can read your SSH keys, cloud logins or cluster access, and use them "
        "elsewhere.",
        "Give the app its own key with limited access, passed as a Compose secret.",
    ),
    "CG025": Rule(
        "shared mount propagation",
        _MEDIUM,
        "With `shared` or `rshared`, anything mounted inside the container also appears on the "
        "host.",
        "Use `rslave` if the container only needs to see drives mounted on the host:\n"
        "  volumes: [/mnt/media:/media:rslave]",
    ),
    "CG030": Rule(
        "password or secret written in the file",
        _MEDIUM,
        "Anyone who can read the file can read the secret, and it stays in git history.",
        "Move the value to a .env file that isn't in git, and change the password if it was "
        "ever shared:\n"
        "  environment:\n"
        "    DB_PASSWORD: ${DB_PASSWORD}",
    ),
    "CG031": Rule(
        "real-looking token in the file",
        _HIGH,
        "The value has the exact form of a GitHub, AWS, Slack or similar token, or a private key.",
        "Revoke the token now, since it may already have leaked. Put the new one in a .env file "
        "that isn't in git.",
    ),
    "CG032": Rule(
        "secret in build arguments",
        (Severity.HIGH, Severity.MEDIUM),
        "Build arguments are saved in the image, so anyone who has the image can read them.",
        "Use a build secret, and read it in the Dockerfile with `RUN --mount=type=secret`:\n"
        "  build:\n"
        "    context: .\n"
        "    secrets: [npm_token]",
    ),
    "CG033": Rule(
        "secret in a command, health check or inline config",
        (Severity.HIGH, Severity.MEDIUM),
        "Commands show up in `docker inspect` and process lists, as well as in this file.",
        "Read the value from an environment variable or a secret file instead. `$$` makes the "
        "container, not Compose, fill it in:\n"
        "  command: sh -c 'exec redis-server --requirepass \"$$REDIS_PASSWORD\"'",
    ),
    "CG034": Rule(
        "default or guessable password",
        _MEDIUM,
        "A fallback such as `${DB_PASSWORD:-changeme}` is used whenever the variable is missing, "
        "and attackers try well-known passwords first.",
        "Make Compose stop when the variable is missing:\n"
        "  DB_PASSWORD: ${DB_PASSWORD:?set this in .env}",
    ),
    "CG040": Rule(
        "port open to the network",
        _MEDIUM,
        "The port is reachable from every network the host is on. Docker's own firewall rules "
        "usually let it past ufw or firewalld.",
        "Publish it on this machine only, and use a reverse proxy or VPN for the rest:\n"
        '  ports: ["127.0.0.1:8080:80"]',
    ),
    "CG041": Rule(
        "login switched off",
        (Severity.HIGH, Severity.MEDIUM),
        "Anyone who can reach the service can use it. It is high when the port is open to other "
        "machines.",
        "Remove the setting that turns the login off, and set a password.",
    ),
    "CG042": Rule(
        "Docker API open over the network",
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM),
        "Port 2375 has no login or encryption. Whoever reaches it controls Docker, and so the "
        "host.",
        "Don't publish the port. For remote access use SSH:\n"
        "  docker context create server --docker host=ssh://user@server",
    ),
    "CG050": Rule(
        "no memory or CPU limit",
        _LOW,
        "One runaway or attacked container can use up the host and stop everything else.",
        "Add limits that suit the app:\n  mem_limit: 512m\n  cpus: 1.0",
    ),
    "CG051": Rule(
        "out-of-memory killer turned off",
        _LOW,
        "When memory runs out, the host can hang instead of stopping this container.",
        "Remove `oom_kill_disable: true`.",
    ),
    "CG052": Rule(
        "logging turned off",
        _LOW,
        "With no logs you can't tell what happened after a crash or a break-in.",
        "Limit the size instead:\n"
        "  logging:\n"
        "    driver: json-file\n"
        '    options: {max-size: 10m, max-file: "3"}',
    ),
    "CG060": Rule(
        "AppArmor or seccomp turned off",
        _HIGH,
        "These filters block system calls and file access that containers rarely need but "
        "attacks often do.",
        "Remove the `unconfined` entry from `security_opt`. If the app then fails, use a custom "
        "profile rather than none.",
    ),
    "CG061": Rule(
        "SELinux turned off",
        _HIGH,
        "SELinux labels keep a container away from host files even if it escapes.",
        "Remove the `label` entry. If the problem is a mounted folder, relabel that instead:\n"
        "  volumes: [./data:/data:Z]",
    ),
    "CG062": Rule(
        "build sandbox turned off",
        (Severity.HIGH, Severity.MEDIUM),
        "Build steps, including those from a downloaded Dockerfile, get extra access to the "
        "machine doing the build.",
        "Remove `privileged`, `network: host` and `entitlements` from `build:`.",
    ),
    "CG070": Rule(
        "host cgroups visible",
        _HIGH,
        "`cgroup: host` shows the container the host's resource controls, which have been used "
        "to escape containers.",
        "Remove `cgroup: host`.",
    ),
    "CG071": Rule(
        "host name shared",
        _MEDIUM,
        "`uts: host` shares the host's name with the container, which can change it if it also "
        "has SYS_ADMIN.",
        "Remove `uts: host`. To set a name for the container, use `hostname:`.",
    ),
    "CG072": Rule(
        "joined to another container",
        _MEDIUM,
        "The two containers share a network, processes or memory, so breaking into one exposes "
        "the other.",
        "Put both on a shared Compose network instead. Sending traffic through a VPN container "
        "is a good reason to keep it: accept the finding for that service.",
    ),
    "CG073": Rule(
        "network forwarding turned on",
        _LOW,
        "The container can pass traffic between networks that were meant to be separate.",
        "Remove the sysctl unless this container is a router or VPN.",
    ),
    "CG074": Rule(
        "privileged startup or shutdown hook",
        _HIGH,
        "The hook's command runs with every capability, even though the container itself doesn't.",
        "Remove `privileged: true` from the hook. `user: root` is enough for tasks such as "
        "changing file ownership.",
    ),
}
