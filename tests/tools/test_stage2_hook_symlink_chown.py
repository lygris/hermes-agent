"""Regression tests for symlink-safe Docker stage2 ownership repair."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE2_HOOK = REPO_ROOT / "docker" / "stage2-hook.sh"


@pytest.fixture(scope="module")
def stage2_text() -> str:
    if not STAGE2_HOOK.exists():
        pytest.skip("docker/stage2-hook.sh not present in this checkout")
    return STAGE2_HOOK.read_text()


def _chown_hermes_tree_function(text: str) -> str:
    start = text.index("path_has_symlink_component() {")
    end = text.index("\n\nneeds_chown=false", start)
    return text[start:end]


def _run_helper(
    text: str,
    target: Path,
    log_path: Path,
    *,
    hermes_home: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("sh not available")
    hermes_home = target if hermes_home is None else hermes_home
    script = (
        "set -eu\n"
        f'HERMES_HOME="{hermes_home}"\n'
        f"{_chown_hermes_tree_function(text)}\n"
        f'chown() {{ printf "%s\\n" "$*" >> "{log_path}"; }}\n'
        f'chown_hermes_tree "{target}"\n'
    )
    return subprocess.run([shell, "-c", script], capture_output=True, text=True)


def test_chown_helper_repairs_real_directories(stage2_text: str, tmp_path: Path) -> None:
    target = tmp_path / "home"
    target.mkdir()
    log_path = tmp_path / "chown.log"

    proc = _run_helper(stage2_text, target, log_path)

    assert proc.returncode == 0, proc.stderr
    assert log_path.read_text().splitlines() == [
        f"-R hermes:hermes {target}",
    ]


def test_chown_helper_refuses_symlinked_directories(stage2_text: str, tmp_path: Path) -> None:
    real_home = tmp_path / "real-home"
    real_home.mkdir()
    symlinked_home = tmp_path / "hermes-home"
    try:
        symlinked_home.symlink_to(real_home, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("directory symlinks are not available on this platform")
    log_path = tmp_path / "chown.log"

    proc = _run_helper(stage2_text, symlinked_home, log_path)

    assert proc.returncode == 0, proc.stderr
    assert not log_path.exists()
    assert "refusing recursive chown through symlinked path" in proc.stdout


def test_chown_helper_refuses_target_under_symlinked_home(
    stage2_text: str,
    tmp_path: Path,
) -> None:
    real_home = tmp_path / "real-home"
    (real_home / "cron").mkdir(parents=True)
    linked_home = tmp_path / "linked-home"
    try:
        linked_home.symlink_to(real_home, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("directory symlinks are not available on this platform")
    log_path = tmp_path / "chown.log"

    proc = _run_helper(
        stage2_text,
        linked_home / "cron",
        log_path,
        hermes_home=linked_home,
    )

    assert proc.returncode == 0, proc.stderr
    assert not log_path.exists(), "must not chown through a symlinked HERMES_HOME"
    assert "refusing recursive chown through symlinked path" in proc.stdout


def test_stage2_uses_symlink_safe_helper_for_hermes_home_trees(stage2_text: str) -> None:
    assert 'chown_hermes_tree "$HERMES_HOME/$sub"' in stage2_text
    assert 'chown_hermes_tree "$HERMES_HOME/profiles"' in stage2_text
    assert 'chown_hermes_tree "$HERMES_HOME/cron"' in stage2_text
    assert 'chown -R hermes:hermes "$HERMES_HOME/$sub"' not in stage2_text
    assert 'chown -R hermes:hermes "$HERMES_HOME/profiles"' not in stage2_text
    assert 'chown -R hermes:hermes "$HERMES_HOME/cron"' not in stage2_text


def test_stage2_skips_top_level_chown_for_symlinked_hermes_home(
    stage2_text: str,
) -> None:
    assert 'refuse_symlinked_path "chown" "$HERMES_HOME"' in stage2_text


def test_stage2_skips_recursive_repairs_when_tree_is_already_owned(
    stage2_text: str,
) -> None:
    assert "tree_has_non_hermes_owner() {" in stage2_text
    assert 'if [ -e "$HERMES_HOME/$sub" ] && tree_has_non_hermes_owner "$HERMES_HOME/$sub"; then' in stage2_text
    assert 'if [ -d "$HERMES_HOME/profiles" ] && tree_has_non_hermes_owner "$HERMES_HOME/profiles"; then' in stage2_text
    # Sibling every-boot chown blocks carry the same warm-boot gate.
    assert 'if [ -d "$HERMES_HOME/cron" ] && tree_has_non_hermes_owner "$HERMES_HOME/cron"; then' in stage2_text
    assert 'if [ -d "$HERMES_HOME/platforms/pairing" ] && tree_has_non_hermes_owner "$HERMES_HOME/platforms/pairing"; then' in stage2_text
    assert 'if [ -d "$HERMES_HOME/pairing" ] && tree_has_non_hermes_owner "$HERMES_HOME/pairing"; then' in stage2_text


def test_stage2_repairs_only_task_shaped_kanban_logs(stage2_text: str) -> None:
    """Container startup migration should repair only narrow task-log paths."""
    assert 'repair_kanban_task_logs() {' in stage2_text
    assert 'for log_root in "$HERMES_HOME/kanban/logs" "$HERMES_HOME/kanban/boards"/*/logs; do' in stage2_text
    assert "find \"$log_root\" -maxdepth 1 -type f -name 't_????????.log'" in stage2_text
    assert "grep -Eq '^t_[0-9a-f]{8}\\.log$'" in stage2_text
    assert 'os.open(rel[-1], os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)' in stage2_text
    assert 'os.fchown(fd, ent.pw_uid, ent.pw_gid)' in stage2_text
    assert 'os.fchmod(fd, (st.st_mode | 0o600) & ~0o022)' in stage2_text
    assert 'chown hermes:hermes "$task_log"' not in stage2_text
    assert 'chmod u+rw,go-w "$task_log"' not in stage2_text
    assert 'chmod -R' not in stage2_text


def test_stage2_repairs_only_profile_auth_and_known_logs(stage2_text: str) -> None:
    """Profile startup repair must stay on exact auth/log paths and modes."""
    assert 'repair_profile_auth_and_logs() {' in stage2_text
    assert 'for profile_dir in "$HERMES_HOME/profiles"/*; do' in stage2_text
    assert 'auth_file="$profile_dir/auth.json"' in stage2_text
    assert 'for log_file in agent.log errors.log gateway.log gui.log; do' in stage2_text
    assert 'refuse_symlinked_path "profile auth/log repair" "$profile_dir"' in stage2_text
    assert 'refuse_symlinked_path "profile auth repair" "$auth_file"' in stage2_text
    assert 'refuse_symlinked_path "profile log repair" "$profile_log"' in stage2_text
    assert 'getattr(os, "O_NOFOLLOW", 0)' in stage2_text
    assert 'os.fchown(fd, ent.pw_uid, ent.pw_gid)' in stage2_text
    assert 'os.fchmod(fd, 0o600)' in stage2_text
    assert 'os.fchmod(fd, (st.st_mode | 0o600) & ~0o022)' in stage2_text
