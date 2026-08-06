from __future__ import annotations

import json
from pathlib import Path


def test_root_auth_store_save_prepares_temp_fd_before_publish(monkeypatch, tmp_path):
    from hermes_cli import auth

    root = tmp_path / "hermes"
    profile_home = root / "profiles" / "work"
    profile_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(auth, "get_hermes_home", lambda: profile_home)
    monkeypatch.setattr("hermes_constants.get_default_hermes_root", lambda: root)
    monkeypatch.setattr(auth, "_runtime_hermes_ids", lambda: (10000, 10000))
    monkeypatch.setattr(auth.os, "geteuid", lambda: 0, raising=False)

    chowns: list[tuple[int, int]] = []
    chmods: list[tuple[int, int]] = []
    replaces: list[tuple[str, str]] = []
    real_replace = auth.os.replace
    monkeypatch.setattr(auth.os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
    monkeypatch.setattr(auth.os, "fchmod", lambda fd, mode: chmods.append((fd, mode)))

    def tracking_replace(src, dst, *args, **kwargs):
        assert chowns == [(10000, 10000)]
        assert [mode for _fd, mode in chmods] == [0o600]
        replaces.append((src, dst))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(auth.os, "replace", tracking_replace)

    out = auth._save_auth_store({"providers": {"nous": {"access_token": "redacted"}}})

    assert out == profile_home / "auth.json"
    assert replaces and replaces[0][1] == "auth.json"
    assert (out.stat().st_mode & 0o777) == 0o600
    assert json.loads(out.read_text(encoding="utf-8"))["providers"]["nous"]["access_token"] == "redacted"


def test_root_auth_store_save_refuses_symlinked_profile_path(monkeypatch, tmp_path):
    from hermes_cli import auth

    root = tmp_path / "hermes"
    real_profile = tmp_path / "real-work"
    real_profile.mkdir(parents=True)
    profiles = root / "profiles"
    profiles.mkdir(parents=True)
    linked_profile = profiles / "work"
    try:
        linked_profile.symlink_to(real_profile, target_is_directory=True)
    except (NotImplementedError, OSError):
        return
    monkeypatch.setenv("HERMES_HOME", str(linked_profile))
    monkeypatch.setattr(auth, "get_hermes_home", lambda: linked_profile)
    monkeypatch.setattr("hermes_constants.get_default_hermes_root", lambda: root)
    monkeypatch.setattr(auth, "_runtime_hermes_ids", lambda: (10000, 10000))
    monkeypatch.setattr(auth.os, "geteuid", lambda: 0, raising=False)

    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(auth.os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    import pytest

    with pytest.raises(OSError):
        auth._save_auth_store({"providers": {}})

    assert chowns == []


def test_root_auth_store_save_fails_closed_on_intermediate_parent_swap(
    monkeypatch, tmp_path
):
    import pytest
    from hermes_cli import auth

    root = tmp_path / "hermes"
    profile_home = root / "profiles" / "work"
    profile_home.mkdir(parents=True)
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(auth, "get_hermes_home", lambda: profile_home)
    monkeypatch.setattr("hermes_constants.get_default_hermes_root", lambda: root)
    monkeypatch.setattr(auth, "_runtime_hermes_ids", lambda: (10000, 10000))
    monkeypatch.setattr(auth.os, "geteuid", lambda: 0, raising=False)
    real_root_and_rel = auth._auth_store_root_and_rel

    def swap_profiles(path: Path):
        result = real_root_and_rel(path)
        if result is not None and (root / "profiles").is_dir():
            (root / "profiles").rename(root / "profiles-real")
            (root / "profiles").symlink_to(attacker, target_is_directory=True)
        return result

    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(auth, "_auth_store_root_and_rel", swap_profiles)
    monkeypatch.setattr(auth.os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    with pytest.raises(OSError):
        auth._save_auth_store({"providers": {}})

    assert chowns == []
