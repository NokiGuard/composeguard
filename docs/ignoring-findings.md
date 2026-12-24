# Ignoring findings

Some findings are fine for one service. Portainer manages Docker, so it needs
the Docker socket (CG020), but nothing else should have it.

## On the command line

```bash
composeguard --ignore CG020:portainer compose.yml   # one service
composeguard --ignore CG007,CG050 compose.yml       # every service
```

Use the service name exactly as the output shows it, after the `::`. For an
init container or a job, that is a name like `web.pre_start[0]` or
`jobs.backup`.

## In a file

Put a `.composeguard.yml` in the folder you run composeguard from:

```yaml
ignore:
  - rule: CG020
    service: portainer
    reason: Portainer manages Docker, so it needs the socket.

  - rule: CG040
    service: web
    file: blog/compose.yml
    reason: This is the public website.
```

| Key | Required | Meaning |
|---|---|---|
| `rule` | yes | The rule to ignore |
| `reason` | yes | Why it's acceptable, for whoever reads this next |
| `service` | no | Only this service. Without it, every service |
| `file` | no | Only this Compose file, relative to the config file. Without it, every file |

Ignored findings don't affect the exit code, and the last line of the output
always says how many there were. A mistake in the file, such as a misspelled
key, stops the run with exit code `2`.

- `--config FILE` uses another file, for example from a cron job.
- `--no-config` shows everything.

## Checking files you downloaded

composeguard only looks for `.composeguard.yml` in the current folder. It never
uses one from the folder it is checking, because a downloaded project could use
it to hide its own problems. If you `cd` into a downloaded project first, add
`--no-config`.
