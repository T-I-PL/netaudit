"""Profile import and systemd timer checks with no changes to system services."""
import json
from types import SimpleNamespace

import pytest

import netaudit_core as core
import netaudit_server as server


PROFILE = {"name": "Biuro Łódź – 100% %i", "id": "test_1-a", "params": {"targets": ["192.0.2.1"]}}
INVALID = [
    ("name", "Biuro\nDescription=druga linia"), ("name", "Biuro\r"), ("name", "\t"), ("name", " "),
    ("name", "Biuro\x00"), ("name", "Biuro\\"), ("name", "Biuro\\  "), ("name", "Biuro\u2028Nazwa"),
    ("name", 3), ("name", None), ("id", "test\n"), ("id", "test@2"), ("id", "test/other"),
    ("id", "x" * 201), ("id", []), ("id", None),
]


@pytest.fixture
def local(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(core, "DATA_DIR", str(folder))
    monkeypatch.setattr(core, "PROFILES", str(folder / "profiles.json"))
    monkeypatch.setattr(server, "UNIT_DIR", str(units))
    monkeypatch.setattr(server, "_need_root", lambda: None)
    monkeypatch.setattr(server.shutil, "which", lambda exe: None)
    calls = []

    def stub(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(server.subprocess, "run", stub)
    return units, calls


def import_data(tmp_path, data):
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data))
    return server.cmd_profile_import(SimpleNamespace(file=str(path), replace=True))


def schedule(calendar="daily", action="set", key=PROFILE["id"]):
    return server.cmd_schedule(SimpleNamespace(action=action, calendar=calendar, profile=key, random_delay=300))


@pytest.mark.parametrize("field,value", INVALID)
def test_invalid_import_leaves_previous_profiles_unchanged(local, tmp_path, field, value):
    core.save_profiles([PROFILE])
    batch = [dict(PROFILE, name="New"), dict(PROFILE, **{field: value})]
    with pytest.raises(SystemExit):
        import_data(tmp_path, batch)
    assert core.load_profiles() == [PROFILE]


@pytest.mark.parametrize("field,value", INVALID)
def test_invalid_existing_profile_does_not_create_unit(local, field, value):
    units, calls = local
    profile = dict(PROFILE, **{field: value})
    core.save_profiles([profile])
    with pytest.raises(SystemExit):
        schedule(key=PROFILE["name"] if field == "id" else PROFILE["id"])
    assert not calls and not list(units.iterdir())


@pytest.mark.parametrize("calendar", ["daily\ntest", "weekly\r", "daily\\", "daily%i", ""])
def test_calendar_checked_without_systemd_analyze(local, calendar):
    units, calls = local
    core.save_profiles([PROFILE])
    with pytest.raises(SystemExit):
        schedule(calendar)
    assert not calls and not list(units.iterdir())


def test_valid_profile_and_timer(local, tmp_path, monkeypatch):
    units, calls = local
    monkeypatch.setattr(server.shutil, "which", lambda exe: exe)
    assert import_data(tmp_path, PROFILE) == 0
    assert schedule() == 0
    timer = units / "netaudit-scan@test_1-a.timer"
    text = timer.read_text()
    assert "Description=NetAudit – harmonogram skanu: Biuro Łódź – 100%% %%i\n" in text
    assert "\nOnCalendar=*-*-* 02:30\n" in text
    assert "\nUnit=netaudit-scan@test_1-a.service\n" in text
    assert ["systemctl", "enable", "--now", timer.name] in calls
    assert server.scheduled()[PROFILE["id"]]["calendar"] == "*-*-* 02:30"
    assert schedule(action="remove") == 0
    assert not timer.exists()


def test_parameter_only_format_still_imports(local, tmp_path):
    assert import_data(tmp_path, PROFILE["params"]) == 0
    profile, = core.load_profiles()
    assert profile["name"] == "192.0.2.1" and profile["id"]


@pytest.mark.parametrize("bad", [None, "bad", {"targets": [None]}, dict(PROFILE, params=2)])
def test_bad_structure_rejected(local, tmp_path, bad):
    with pytest.raises(SystemExit):
        import_data(tmp_path, bad)


@pytest.mark.parametrize("old_id,expected", [("legacy\n", PROFILE["id"]), ("existing", "existing")])
def test_reimport_by_name_preserves_only_valid_timer_ids(tmp_path, local, old_id, expected):
    units, calls = local
    core.save_profiles([dict(PROFILE, id=old_id)])
    path = tmp_path / "input.json"
    path.write_text(json.dumps(PROFILE))
    assert server.cmd_profile_import(SimpleNamespace(file=str(path), replace=False)) == 0
    profile, = core.load_profiles()
    assert profile["id"] == expected
    assert schedule(key=expected) == 0
    assert (units / server._unit(expected)).is_file()
