"""Container-restart survives per-profile gateway registrations.

The s6 dynamic scandir at /run/service/ lives on tmpfs and is wiped
on every container restart. Phase 4 Task 4.0's container_boot module
+ cont-init.d/02-reconcile-profiles regenerate the service slots from
$HERMES_HOME/profiles/<name>/gateway_state.json on every boot and
auto-start only those whose last state was `running`.

These tests stand up a container with a named volume, create profiles
inside it in various gateway states, restart the container, and
assert the reconciler did the right thing.

Every ``docker exec`` here runs as the unprivileged ``hermes`` user
(via :func:`docker_exec` / :func:`docker_exec_sh` in conftest); see
the conftest module docstring.
"""
from __future__ import annotations

import subprocess
import time

import pytest

from tests.docker.conftest import docker_exec, docker_exec_sh, wait_for_path, wait_for_log, wait_for_docker_logs, poll_container, restart_container as docker_restart_container


def _docker(*args: str, **kw) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        capture_output=True, text=True, timeout=kw.pop("timeout", 60),
        **kw,
    )





def _wait_for_reconcile_log_mention(
    container: str,
    profile: str,
    *,
    deadline_s: float = 30.0,
    interval_s: float = 0.25,
) -> str:
    """Poll until /opt/data/logs/container-boot.log mentions `profile`.
    """
    return wait_for_log(container, "/opt/data/logs/container-boot.log",  f"profile={profile}")


@pytest.fixture
def restart_container(request, built_image: str):
    """A long-running container with a named volume so docker restart
    preserves $HERMES_HOME/profiles/."""
    safe = request.node.name.replace("[", "_").replace("]", "_")
    name = f"hermes-restart-{safe}"
    volume = f"hermes-restart-vol-{safe}"
    _docker("rm", "-f", name)
    _docker("volume", "rm", "-f", volume)
    _docker("volume", "create", volume, timeout=10).check_returncode()
    r = _docker(
        "run", "-d", "--name", name,
        "-v", f"{volume}:/opt/data",
        built_image, "sleep", "infinity",
        timeout=30,
    )
    r.check_returncode()
    # Wait for s6 + stage2 + 02-reconcile to publish the boot log so
    # the test can rely on the default slot being registered before
    # it starts issuing commands. The reconciler always writes one
    # 'default' line on every boot (PR #30136 item I1) — that's our
    # readiness signal.
    wait_for_log(name, "/opt/data/logs/container-boot.log", "profile=default")
    yield name
    _docker("rm", "-f", name)
    _docker("volume", "rm", "-f", volume)




def test_stopped_gateway_stays_stopped_after_restart(restart_container: str) -> None:
    container = restart_container

    docker_exec(container, "hermes", "profile", "create", "writer").check_returncode()

    # Write 'stopped' directly so we don't have to race against the
    # gateway's own state writes.
    write_state = (
        "import json, pathlib; "
        "p = pathlib.Path('/opt/data/profiles/writer/gateway_state.json'); "
        "p.write_text(json.dumps({'gateway_state': 'stopped', 'timestamp': 1}))"
    )
    docker_exec(container, "python3", "-c", write_state, timeout=10).check_returncode()

    _docker("restart", container, timeout=60).check_returncode()
    _wait_for_reconcile_log_mention(container, "writer", deadline_s=30.0)

    # Slot exists.
    assert wait_for_path(
        container, "/run/service/gateway-writer", kind="d", deadline_s=10.0,
    )

    # Down marker present.
    r = docker_exec_sh(container, "test -f /run/service/gateway-writer/down")
    assert r.returncode == 0, "down marker missing despite prior_state=stopped"

def test_configured_default_gateway_restarts_when_state_missing(restart_container: str) -> None:
    """If a configured default gateway loses gateway_state.json, restart heals it.

    This covers the post-cache-crash contract: the default gateway is the one
    main Discord-facing front door, so configured + missing state should come
    back want-up after container restart. Named profiles remain opt-in only.
    """
    container = restart_container

    # Configure the root/default gateway without real secrets. This is enough
    # for the boot reconciler to detect operator intent and start the slot; the
    # gateway process may later fail auth, but the desired-state contract is
    # about s6 want-up after restart.
    docker_exec_sh(
        container,
        "cat > /opt/data/config.yaml <<'EOF'\n"
        "platforms:\n"
        "  discord:\n"
        "    enabled: true\n"
        "    token: restart-test-token\n"
        "discord:\n"
        "  register_slash_commands: false\n"
        "  register_skill_commands: false\n"
        "EOF\n"
        "rm -f /opt/data/gateway_state.json /opt/data/gateway.pid /opt/data/processes.json",
        user="root",
        timeout=10,
    ).check_returncode()

    docker_restart_container(container, timeout=60)
    log = wait_for_log(container, "/opt/data/logs/container-boot.log", "profile=default")
    assert "profile=default prior_state=running action=started" in log

    state = docker_exec_sh(
        container,
        "python3 - <<'PY'\n"
        "import json; print(json.load(open('/opt/data/gateway_state.json')).get('desired_state'))\n"
        "PY",
        timeout=10,
    )
    assert state.stdout.strip() == "running"
    assert docker_exec_sh(container, "test -f /run/service/gateway-default/down").returncode != 0


def test_configured_default_malformed_state_aborts_reconcile(restart_container: str) -> None:
    """Malformed default state fails visibly instead of being treated as missing."""
    container = restart_container

    docker_exec_sh(
        container,
        "cat > /opt/data/config.yaml <<'EOF'\n"
        "platforms:\n"
        "  discord:\n"
        "    enabled: true\n"
        "    token: restart-test-token\n"
        "EOF\n"
        "printf '{not-json' > /opt/data/gateway_state.json",
        user="root",
        timeout=10,
    ).check_returncode()

    _docker("restart", container, timeout=60)
    logs = wait_for_docker_logs(container, "malformed gateway desired state", deadline_s=30)
    assert "/opt/data/gateway_state.json" in logs


def test_stale_gateway_pid_cleaned_up_on_restart(restart_container: str) -> None:
    """A dead container's gateway.pid + processes.json must NOT
    survive the restart — a numerically-equal live PID in the new
    container is a different process and would confuse the gateway
    process-mismatch checks."""
    container = restart_container

    docker_exec(container, "hermes", "profile", "create", "ghost").check_returncode()

    # Stamp stale runtime files alongside a 'running' state so the
    # reconciler walks this profile.
    stamp = (
        "import json, pathlib; "
        "p = pathlib.Path('/opt/data/profiles/ghost'); "
        "(p / 'gateway_state.json').write_text(json.dumps({'gateway_state': 'stopped', 'timestamp': 1})); "
        "(p / 'gateway.pid').write_text(json.dumps({'pid': 99999, 'host': 'old'})); "
        "(p / 'processes.json').write_text('[]')"
    )
    docker_exec(container, "python3", "-c", stamp, timeout=10).check_returncode()

    _docker("restart", container, timeout=60).check_returncode()
    _wait_for_reconcile_log_mention(container, "ghost", deadline_s=30.0)

    # Stale runtime files swept.
    r = docker_exec_sh(container, "test -f /opt/data/profiles/ghost/gateway.pid")
    assert r.returncode != 0, "stale gateway.pid survived restart"
    r = docker_exec_sh(container, "test -f /opt/data/profiles/ghost/processes.json")
    assert r.returncode != 0, "stale processes.json survived restart"


