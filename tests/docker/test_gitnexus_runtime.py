"""Docker runtime smoke tests for the baked GitNexus CLI."""
from __future__ import annotations

import textwrap

from tests.docker.conftest import docker_exec_sh, start_container


def test_gitnexus_cli_available_to_hermes_user(
    built_image: str,
    container_name: str,
) -> None:
    """GitNexus is pinned and works from the normal unprivileged runtime UID."""
    start_container(built_image, container_name)

    version = docker_exec_sh(container_name, "gitnexus --version")
    assert version.returncode == 0, version.stderr[-2000:]
    assert version.stdout.strip() == "1.6.9"

    script = textwrap.dedent(
        r"""
        set -eu
        export HOME=/opt/data
        repo=$(mktemp -d /opt/data/gitnexus-canary.XXXXXX)
        git -C "$repo" init -q
        cat > "$repo/main.py" <<'PY'
        def add(a, b):
            return a + b

        if __name__ == "__main__":
            print(add(2, 3))
        PY
        cat > "$repo/app.js" <<'JS'
        export function greet(name) {
          return `hello ${name}`;
        }
        console.log(greet("gitnexus"));
        JS
        gitnexus analyze --index-only --skip-agents-md --skip-skills \
          --workers 1 --no-stats "$repo"
        test -f "$repo/.gitnexus/meta.json"
        test -f "$repo/.gitnexus/gitnexus.json"
        test -f "$repo/.gitnexus/parse-cache/index.json"
        """
    ).strip()
    canary = docker_exec_sh(container_name, script, timeout=180)
    assert canary.returncode == 0, (
        f"GitNexus index-only canary failed\n"
        f"stdout={canary.stdout[-4000:]!r}\n"
        f"stderr={canary.stderr[-4000:]!r}"
    )
