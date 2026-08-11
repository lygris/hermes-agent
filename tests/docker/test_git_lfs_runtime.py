"""Git LFS runtime smoke tests for the production Docker image."""
from __future__ import annotations

import subprocess
import textwrap


def test_git_lfs_is_available_to_runtime_user(built_image: str) -> None:
    """The image ships Debian's git-lfs binary for the Hermes runtime user."""
    script = """
    set -eu
    test "$(id -u)" = "10000"
    git-lfs version | grep -E '^git-lfs/3\.6\.1 '
    """
    r = subprocess.run(
        ["docker", "run", "--rm", built_image, "sh", "-lc", textwrap.dedent(script)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, (
        f"git-lfs runtime probe failed (exit {r.returncode}): "
        f"stdout={r.stdout[-2000:]!r} stderr={r.stderr[-2000:]!r}"
    )


def test_git_lfs_skip_smudge_worktree_creation(built_image: str) -> None:
    """Git-backed worktrees materialize LFS pointers without smudging."""
    script = """
    set -eu
    test "$(id -u)" = "10000"
    cd /opt/data
    rm -rf lfs-smoke
    mkdir lfs-smoke
    cd lfs-smoke
    git init -b main
    git config user.email smoke@example.com
    git config user.name Smoke
    git lfs install --local
    git lfs track '*.bin'
    printf payload > asset.bin
    git add .gitattributes asset.bin
    git commit -m lfs-smoke
    GIT_LFS_SKIP_SMUDGE=1 git worktree add wt -b wt HEAD
    grep -q 'version https://git-lfs.github.com/spec/v1' wt/asset.bin
    grep -q 'oid sha256:' wt/asset.bin
    if grep -qx 'payload' wt/asset.bin; then
        echo 'LFS object was smudged instead of leaving a pointer' >&2
        exit 1
    fi
    """
    r = subprocess.run(
        ["docker", "run", "--rm", built_image, "sh", "-lc", textwrap.dedent(script)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, (
        f"git-lfs skip-smudge worktree probe failed (exit {r.returncode}): "
        f"stdout={r.stdout[-2000:]!r} stderr={r.stderr[-2000:]!r}"
    )
