# Changelog

## Unreleased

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

### Fixed: false alarms

- Read-only mounts of `/etc/localtime`, `/etc/timezone`, `/etc/ssl/certs` and
  `/usr/share/zoneinfo` (CG021).
- Anonymous volumes such as `/run` are no longer treated as host mounts.
- Names like `sk-learn-model-server` are no longer reported as API keys (CG031).
- `read_only: "true"` no longer triggers CG007.

### Added

- `!reset`, `!override` and multi-document files are supported.

### Security

- Service names, paths and messages are escaped before printing, so a file
  can't forge output lines or send terminal escape codes.
- `<<` merge expansion is bounded, and a slow URL pattern was fixed. Small
  files could previously use excessive memory or time.
