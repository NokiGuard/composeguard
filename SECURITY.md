# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report privately via GitHub Security Advisories:
<https://github.com/NokiGuard/composeguard/security/advisories/new>

We aim to acknowledge reports within 5 business days and to ship a fix or
mitigation for confirmed issues within 30 days, depending on severity.

## Supported versions

Only the latest minor release of `composeguard` receives security updates
during the 0.x series.

## Threat model

`composeguard` parses `docker-compose.yml` files which may come from
untrusted sources. The tool is designed with these guarantees:

- YAML is parsed with a subclass of PyYAML's `SafeLoader`, which can only
  produce plain data. The only extra tags it accepts are Compose's own
  `!reset` and `!override`; it never constructs Python objects.
- Input files are size-capped (see `MAX_FILE_BYTES`).
- YAML alias expansion ("billion laughs") is not triggered: container
  values are never stringified, and `<<` merges and multi-document merges
  have a fixed entry budget.
- A file that contains nothing to check is an error (exit 2), never "clean".
- Text from the input is escaped before printing, so it cannot forge output
  lines or send terminal escape codes.
- Malformed, non-UTF-8, or pathologically nested input is reported as an
  error, not a crash.
- No network calls are made.
- No subprocess execution.
- File access is read-only and limited to user-supplied paths, plus
  `.composeguard.yml` in the current directory. When a folder is scanned,
  linked folders inside it are not followed.
- A project being checked can't hide its own findings: a `.composeguard.yml`
  next to the checked file is never used, and the number of ignored findings
  is always printed. (Running composeguard from inside an untrusted project
  does use that project's file; `--no-config` prevents it.)

If you find a way to violate any of these guarantees, please report it.
