import json
from types import SimpleNamespace

import pytest

import netaudit_core as core
import netaudit_server as server


PROFILE = {"name": "Biuro Łódź – 100% %i", "id": "test_1-a", "params": {"targets": ["192.0.2.1"]}}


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


def import_data(tmp_path, data, replace=True):
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data))
    return server.cmd_profile_import(SimpleNamespace(file=str(path), replace=replace))


@pytest.mark.parametrize("replace", [True, False])
@pytest.mark.parametrize("bad", [
    dict(PROFILE, params={"targets": [None]}),
    dict(PROFILE, params={"targets": "192.0.2.1"}),
    dict(PROFILE, params={"targets": None}),
    {"name": "Example", "exclude": "192.0.2.2"},
    {"name": "Example", "mail_domains": [1]},
    {"name": "Example", "dkim_selectors": {}},
    {"name": "Example", "subdomains": [False]},
    {"name": "Example", "full_names": ["example.com", []]},
])
def test_invalid_profile_lists_abort_entire_import(local, tmp_path, replace, bad):
    core.save_profiles([PROFILE])
    batch = [dict(PROFILE, name="Updated"), bad]
    with pytest.raises(SystemExit, match=server.T("Niepoprawny format profilu.")):
        import_data(tmp_path, batch, replace=replace)
    assert core.load_profiles() == [PROFILE]


def test_optional_lists_and_mail_only_profiles_round_trip(local, tmp_path):
    params = {"mail": True, "mail_domains": ["example.com"], "full_names": None, "exclude": []}
    assert import_data(tmp_path, dict(PROFILE, params=params)) == 0
    profile, = core.load_profiles()
    assert profile["params"] == params


def test_legacy_bad_profile_is_visible_but_cannot_run(local, capsys):
    bad = dict(PROFILE, id="bad", name="Broken", params={"targets": [None]})
    core.save_profiles([bad, PROFILE])
    assert server.cmd_profiles(None) == 0
    output = capsys.readouterr().out
    assert "Broken" in output and server.T("Niepoprawny format profilu.") in output
    assert "192.0.2.1" in output
    with pytest.raises(ValueError, match="Niepoprawny format profilu"):
        server.check_params(bad["params"])
    assert core.load_profiles() == [bad, PROFILE]


@pytest.mark.parametrize("params", [None, 42, [["targets", ["192.0.2.1"]]]])
def test_legacy_non_object_params_are_rejected_before_copy(local, monkeypatch, params):
    _, calls = local
    profile = dict(PROFILE, params=params)
    core.save_profiles([profile])
    monkeypatch.setattr(server.sys, "argv", ["netaudit-server", "scan", "--profile", profile["id"]])
    with pytest.raises(SystemExit) as exc:
        server.main()
    assert str(exc.value) == server.T("[!] Niepoprawny format profilu.")
    assert not calls and core.load_profiles() == [profile]
