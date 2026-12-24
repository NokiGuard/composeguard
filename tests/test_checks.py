"""Per-rule tests for the v0.3 rule set (recalibrations + new rules)."""

from __future__ import annotations

from pathlib import Path

from composeguard.analyzer import Finding, Severity, analyze_file
from tests.helpers import HARDENED_SERVICE
from tests.helpers import write_compose as _write


def _findings(tmp_path: Path, snippet: str, rule_id: str) -> list[Finding]:
    p = _write(tmp_path, HARDENED_SERVICE + snippet)
    return [f for f in analyze_file(p) if f.rule_id == rule_id]


# --- CG004: capability tiers -------------------------------------------------


def _cap_findings(tmp_path: Path, cap: str) -> list[Finding]:
    snippet = f"    cap_add:\n      - {cap}\n    cap_drop:\n      - ALL\n"
    return _findings(tmp_path, snippet, "CG004")


def test_sys_module_capability_is_critical(tmp_path: Path) -> None:
    findings = _cap_findings(tmp_path, "SYS_MODULE")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_dac_read_search_capability_is_high(tmp_path: Path) -> None:
    # The classic "shocker" open_by_handle_at escape cap.
    findings = _cap_findings(tmp_path, "DAC_READ_SEARCH")
    assert findings and findings[0].severity is Severity.HIGH


def test_bpf_capability_is_high(tmp_path: Path) -> None:
    findings = _cap_findings(tmp_path, "BPF")
    assert findings and findings[0].severity is Severity.HIGH


def test_setuid_capability_is_low(tmp_path: Path) -> None:
    # A Docker default: adding it back after cap_drop: [ALL] is good practice.
    findings = _cap_findings(tmp_path, "SETUID")
    assert findings and findings[0].severity is Severity.LOW


def test_net_raw_capability_is_low(tmp_path: Path) -> None:
    findings = _cap_findings(tmp_path, "NET_RAW")
    assert findings and findings[0].severity is Severity.LOW


def test_syslog_capability_is_low(tmp_path: Path) -> None:
    findings = _cap_findings(tmp_path, "SYSLOG")
    assert findings and findings[0].severity is Severity.LOW


# --- CG020: engine socket exposure --------------------------------------------


def _volume_findings(tmp_path: Path, volume: str, rule_id: str = "CG020") -> list[Finding]:
    return _findings(tmp_path, f"    volumes:\n      - {volume}\n", rule_id)


def test_docker_sock_is_critical(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "/var/run/docker.sock:/var/run/docker.sock")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_run_docker_sock_variant_flagged(tmp_path: Path) -> None:
    assert _volume_findings(tmp_path, "/run/docker.sock:/var/run/docker.sock")


def test_docker_sock_trailing_slash_flagged(tmp_path: Path) -> None:
    assert _volume_findings(tmp_path, "/var/run/docker.sock/:/sock")


def test_containerd_sock_flagged(tmp_path: Path) -> None:
    assert _volume_findings(tmp_path, "/run/containerd/containerd.sock:/sock")


def test_podman_sock_flagged(tmp_path: Path) -> None:
    assert _volume_findings(tmp_path, "/var/run/podman/podman.sock:/sock")


def test_run_dir_mount_exposes_sockets(tmp_path: Path) -> None:
    # Mounting /run (or /var/run) hands over every engine socket in it.
    assert _volume_findings(tmp_path, "/run:/host-run")
    assert _volume_findings(tmp_path, "/var/run:/host-run")


def test_readonly_docker_sock_still_critical(tmp_path: Path) -> None:
    # ro on a socket bind mount does not prevent API calls through it.
    findings = _volume_findings(tmp_path, "/var/run/docker.sock:/var/run/docker.sock:ro")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_long_form_readonly_docker_sock_still_critical(tmp_path: Path) -> None:
    snippet = (
        "    volumes:\n"
        "      - type: bind\n"
        "        source: /var/run/docker.sock\n"
        "        target: /var/run/docker.sock\n"
        "        read_only: true\n"
    )
    findings = _findings(tmp_path, snippet, "CG020")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_unrelated_socket_not_flagged_as_engine(tmp_path: Path) -> None:
    assert not _volume_findings(tmp_path, "/run/mysqld/mysqld.sock:/sock")


# --- CG021: sensitive path recalibration ---------------------------------------


def test_root_mount_writable_is_critical(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "/:/host", "CG021")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_root_mount_readonly_is_high(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "/:/host:ro", "CG021")
    assert findings and findings[0].severity is Severity.HIGH


def test_var_lib_docker_readonly_is_high(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "/var/lib/docker:/d:ro", "CG021")
    assert findings and findings[0].severity is Severity.HIGH


def test_nonroot_absolute_path_not_flagged_as_root(tmp_path: Path) -> None:
    # An absolute path outside the sensitive set must not match the '/' entry.
    assert not _volume_findings(tmp_path, "/opt/data:/data", "CG021")


# --- CG022: device severity tiers ----------------------------------------------


def _device_findings(tmp_path: Path, device: str) -> list[Finding]:
    return _findings(tmp_path, f"    devices:\n      - {device}\n", "CG022")


def test_dev_mem_is_critical(tmp_path: Path) -> None:
    findings = _device_findings(tmp_path, "/dev/mem:/dev/mem")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_nvme_disk_is_high(tmp_path: Path) -> None:
    findings = _device_findings(tmp_path, "/dev/nvme0n1:/dev/nvme0n1")
    assert findings and findings[0].severity is Severity.HIGH


def test_fuse_is_medium(tmp_path: Path) -> None:
    findings = _device_findings(tmp_path, "/dev/fuse:/dev/fuse")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_gpu_dri_is_low(tmp_path: Path) -> None:
    findings = _device_findings(tmp_path, "/dev/dri:/dev/dri")
    assert findings and findings[0].severity is Severity.LOW


def test_unknown_device_defaults_medium(tmp_path: Path) -> None:
    findings = _device_findings(tmp_path, "/dev/weird0:/dev/weird0")
    assert findings and findings[0].severity is Severity.MEDIUM


# --- CG023: device_cgroup_rules -------------------------------------------------


def test_all_devices_cgroup_rule_is_critical(tmp_path: Path) -> None:
    findings = _findings(tmp_path, '    device_cgroup_rules:\n      - "a *:* rwm"\n', "CG023")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_wildcard_major_minor_cgroup_rule_is_critical(tmp_path: Path) -> None:
    findings = _findings(tmp_path, '    device_cgroup_rules:\n      - "c *:* rwm"\n', "CG023")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_narrow_cgroup_rule_is_medium(tmp_path: Path) -> None:
    findings = _findings(tmp_path, '    device_cgroup_rules:\n      - "c 189:1 rw"\n', "CG023")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_no_cgroup_rules_clean(tmp_path: Path) -> None:
    p = _write(tmp_path, HARDENED_SERVICE)
    assert not any(f.rule_id == "CG023" for f in analyze_file(p))


# --- CG030 / CG031: env secrets --------------------------------------------------


def _env_findings(tmp_path: Path, env_line: str, rule_id: str) -> list[Finding]:
    return _findings(tmp_path, f"    environment:\n      {env_line}\n", rule_id)


def test_unbraced_var_reference_not_flagged(tmp_path: Path) -> None:
    # $DB_PASSWORD (no braces) is interpolation, not an inline secret.
    assert not _env_findings(tmp_path, "DB_PASSWORD: $DB_PASSWORD", "CG030")


def test_github_token_value_is_cg031_high(tmp_path: Path) -> None:
    findings = _env_findings(tmp_path, "GH: ghp_abcdefghijklmnopqrstuv123456", "CG031")
    assert findings and findings[0].severity is Severity.HIGH


def test_aws_key_id_value_is_cg031(tmp_path: Path) -> None:
    assert _env_findings(tmp_path, "CLOUD: AKIAIOSFODNN7EXAMPLE", "CG031")


def test_sk_prefixed_key_is_cg031(tmp_path: Path) -> None:
    assert _env_findings(tmp_path, "LLM: sk-ant-abcdefghijklmnopqrstuvwx", "CG031")


def test_slack_token_is_cg031(tmp_path: Path) -> None:
    assert _env_findings(tmp_path, "CHAT: xoxb-1234-abcd", "CG031")


def test_gitlab_token_is_cg031(tmp_path: Path) -> None:
    assert _env_findings(tmp_path, "CI: glpat-abcdefghijklmnopqrst", "CG031")


def test_jwt_value_is_cg031(tmp_path: Path) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123DEF"
    assert _env_findings(tmp_path, f"SESSION: {jwt}", "CG031")


def test_pem_private_key_is_cg031(tmp_path: Path) -> None:
    # Header split so pre-commit's detect-private-key doesn't flag the fixture.
    header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    snippet = f'    environment:\n      CERT: "{header}\\nMIIE..."\n'
    assert _findings(tmp_path, snippet, "CG031")


def test_token_value_suppresses_cg030(tmp_path: Path) -> None:
    # A secret-looking key with a token-shaped value reports CG031 only.
    line = "GITHUB_TOKEN: ghp_abcdefghijklmnopqrstuv123456"
    assert _env_findings(tmp_path, line, "CG031")
    assert not _env_findings(tmp_path, line, "CG030")


def test_non_token_value_not_cg031(tmp_path: Path) -> None:
    assert not _env_findings(tmp_path, "VALUE: eyJnotajwt", "CG031")


# --- CG032: build args -----------------------------------------------------------


def test_build_arg_token_is_high(tmp_path: Path) -> None:
    snippet = (
        "    build:\n      context: .\n      args:\n        GH: ghp_abcdefghijklmnopqrstuv123456\n"
    )
    findings = _findings(tmp_path, snippet, "CG032")
    assert findings and findings[0].severity is Severity.HIGH


def test_build_arg_secret_key_is_medium(tmp_path: Path) -> None:
    snippet = "    build:\n      context: .\n      args:\n        API_KEY: hunter2\n"
    findings = _findings(tmp_path, snippet, "CG032")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_build_arg_list_form_detected(tmp_path: Path) -> None:
    snippet = "    build:\n      context: .\n      args:\n        - DB_PASSWORD=hunter2\n"
    assert _findings(tmp_path, snippet, "CG032")


def test_build_string_form_clean(tmp_path: Path) -> None:
    assert not _findings(tmp_path, "    build: ./app\n", "CG032")


def test_build_arg_placeholder_clean(tmp_path: Path) -> None:
    snippet = "    build:\n      context: .\n      args:\n        API_KEY: ${API_KEY}\n"
    assert not _findings(tmp_path, snippet, "CG032")


# --- CG040: IPv6 all-interfaces binds ---------------------------------------------


def test_ipv6_all_interfaces_short_form_flagged(tmp_path: Path) -> None:
    assert _findings(tmp_path, '    ports:\n      - ":::8080:80"\n', "CG040")


def test_ipv6_all_interfaces_long_form_flagged(tmp_path: Path) -> None:
    snippet = '    ports:\n      - target: 80\n        published: 8080\n        host_ip: "::"\n'
    assert _findings(tmp_path, snippet, "CG040")


def test_ipv6_loopback_not_flagged(tmp_path: Path) -> None:
    assert not _findings(tmp_path, '    ports:\n      - "[::1]:8080:80"\n', "CG040")


# --- CG070 / CG071 / CG072: shared namespaces ------------------------------------


def test_cgroup_host_is_high(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "    cgroup: host\n", "CG070")
    assert findings and findings[0].severity is Severity.HIGH


def test_uts_host_is_medium(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "    uts: host\n", "CG071")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_network_mode_service_sharing_flagged(tmp_path: Path) -> None:
    assert _findings(tmp_path, '    network_mode: "service:db"\n', "CG072")


def test_pid_container_sharing_flagged(tmp_path: Path) -> None:
    assert _findings(tmp_path, '    pid: "container:abc"\n', "CG072")


def test_private_cgroup_clean(tmp_path: Path) -> None:
    assert not _findings(tmp_path, "    cgroup: private\n", "CG070")


# --- CG073: dangerous sysctls -----------------------------------------------------


def test_unprivileged_port_start_zero_is_dockers_default(tmp_path: Path) -> None:
    snippet = "    sysctls:\n      net.ipv4.ip_unprivileged_port_start: 0\n"
    assert not _findings(tmp_path, snippet, "CG073")


def test_forwarding_sysctl_is_low(tmp_path: Path) -> None:
    snippet = "    sysctls:\n      net.ipv4.conf.all.forwarding: 1\n"
    findings = _findings(tmp_path, snippet, "CG073")
    assert findings and findings[0].severity is Severity.LOW


def test_ip_forward_list_form_flagged(tmp_path: Path) -> None:
    snippet = '    sysctls:\n      - "net.ipv4.ip_forward=1"\n'
    assert _findings(tmp_path, snippet, "CG073")


def test_benign_sysctl_not_flagged(tmp_path: Path) -> None:
    snippet = "    sysctls:\n      net.core.somaxconn: 1024\n"
    assert not _findings(tmp_path, snippet, "CG073")


# --- CG051 / CG052: availability hygiene -------------------------------------------


def test_oom_kill_disable_flagged(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "    oom_kill_disable: true\n", "CG051")
    assert findings and findings[0].severity is Severity.LOW


def test_oom_kill_disable_false_clean(tmp_path: Path) -> None:
    assert not _findings(tmp_path, "    oom_kill_disable: false\n", "CG051")


def test_logging_driver_none_flagged(tmp_path: Path) -> None:
    findings = _findings(tmp_path, "    logging:\n      driver: none\n", "CG052")
    assert findings and findings[0].severity is Severity.LOW


def test_logging_json_file_clean(tmp_path: Path) -> None:
    assert not _findings(tmp_path, "    logging:\n      driver: json-file\n", "CG052")


# --- CG061: SELinux disabled --------------------------------------------------------


def test_selinux_label_disable_colon_form_is_high(tmp_path: Path) -> None:
    snippet = HARDENED_SERVICE.replace(
        "      - no-new-privileges:true\n",
        "      - no-new-privileges:true\n      - label:disable\n",
    )
    p = _write(tmp_path, snippet)
    findings = [f for f in analyze_file(p) if f.rule_id == "CG061"]
    assert findings and findings[0].severity is Severity.HIGH


def test_selinux_label_disable_equals_form_flagged(tmp_path: Path) -> None:
    snippet = HARDENED_SERVICE.replace(
        "      - no-new-privileges:true\n",
        "      - no-new-privileges:true\n      - label=disable\n",
    )
    p = _write(tmp_path, snippet)
    assert any(f.rule_id == "CG061" for f in analyze_file(p))


def test_selinux_custom_label_not_flagged(tmp_path: Path) -> None:
    snippet = HARDENED_SERVICE.replace(
        "      - no-new-privileges:true\n",
        "      - no-new-privileges:true\n      - label:type:svirt_apache_t\n",
    )
    p = _write(tmp_path, snippet)
    assert not any(f.rule_id == "CG061" for f in analyze_file(p))


# --- mount parsing: options, normalization, rootless sockets ----------------------


def test_ro_with_selinux_relabel_option_is_read_only(tmp_path: Path) -> None:
    for opts in ("ro,z", "Z,ro", "ro,rslave"):
        findings = _volume_findings(tmp_path, f"/sys:/host-sys:{opts}", "CG021")
        assert findings and findings[0].severity is Severity.MEDIUM, opts
        assert "read-only" in findings[0].message


def test_dotdot_path_is_normalized_before_grading(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "/var/run/../../etc:/x", "CG021")
    assert findings and findings[0].severity is Severity.HIGH  # /etc, not /var


def test_double_slash_root_is_root(tmp_path: Path) -> None:
    findings = _volume_findings(tmp_path, "//:/host", "CG021")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_root_mount_stays_cg021_not_cg020(tmp_path: Path) -> None:
    assert not _volume_findings(tmp_path, "/:/host:ro", "CG020")


def test_rootless_docker_socket_is_critical(tmp_path: Path) -> None:
    for src in (
        "/run/user/1000/docker.sock",
        "${XDG_RUNTIME_DIR}/docker.sock",
        "~/.docker/run/docker.sock",
        "${XDG_RUNTIME_DIR}/podman/podman.sock",
        "/run/k3s/containerd/containerd.sock",
        "/var/run/crio/crio.sock",
    ):
        findings = _volume_findings(tmp_path, f"{src}:/var/run/docker.sock")
        assert findings and findings[0].severity is Severity.CRITICAL, src


def test_unrelated_relative_volume_not_cg020(tmp_path: Path) -> None:
    assert not _volume_findings(tmp_path, "./data:/data")


# --- CG022: homelab peripherals ----------------------------------------------------


def test_homelab_peripherals_are_low(tmp_path: Path) -> None:
    for dev in (
        "/dev/nvidia0",
        "/dev/nvidia-uvm",
        "/dev/serial/by-id/usb-ITead_Sonoff_Zigbee-if00",
        "/dev/ttyAMA0",
        "/dev/apex_0",
    ):
        findings = _findings(tmp_path, f"    devices:\n      - {dev}:/dev/x\n", "CG022")
        assert findings and findings[0].severity is Severity.LOW, dev


# --- CG010: build + image ----------------------------------------------------------


def test_image_naming_build_output_not_flagged(tmp_path: Path) -> None:
    body = "services:\n  app:\n    build: .\n    image: myapp\n"
    assert not [f for f in analyze_file(_write(tmp_path, body)) if f.rule_id == "CG010"]


# --- CG030: false positives and URL credentials ------------------------------------


def test_secret_file_reference_not_flagged(tmp_path: Path) -> None:
    assert not _env_findings(tmp_path, "POSTGRES_PASSWORD_FILE: /run/secrets/db_password", "CG030")
    assert not _env_findings(tmp_path, "TLS_PRIVATE_KEY_PATH: /certs/key.pem", "CG030")


def test_secret_key_with_flag_value_not_flagged(tmp_path: Path) -> None:
    assert not _env_findings(tmp_path, "PASSWORD_AUTH: false", "CG030")
    assert not _env_findings(tmp_path, 'DISABLE_TOKEN: "yes"', "CG030")


def test_url_with_password_is_flagged(tmp_path: Path) -> None:
    findings = _env_findings(tmp_path, "DATABASE_URL: postgres://app:hunter2@db:5432/app", "CG030")
    assert findings and findings[0].severity is Severity.MEDIUM
    assert "URL" in findings[0].message


def test_url_with_interpolated_password_not_flagged(tmp_path: Path) -> None:
    assert not _env_findings(
        tmp_path, "DATABASE_URL: postgres://app:${DB_PASSWORD}@db/app", "CG030"
    )
    assert not _env_findings(tmp_path, "UPSTREAM: https://example.com:8443/path", "CG030")


def test_build_arg_url_with_password_flagged(tmp_path: Path) -> None:
    snippet = "    build:\n      context: .\n      args:\n        PIP_INDEX_URL: https://u:pw@pypi.example\n"
    findings = _findings(tmp_path, snippet, "CG032")
    assert findings and findings[0].severity is Severity.MEDIUM
