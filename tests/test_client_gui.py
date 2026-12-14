import json

import pytest

from src import client_gui


@pytest.fixture(autouse=True)
def isolated_appdata(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.delenv("SYSAUDIT_API_URL", raising=False)
    return tmp_path


def test_config_roundtrip():
    assert client_gui.load_config() == {}
    client_gui.save_config({"license_key": "abc"})
    assert client_gui.load_config() == {"license_key": "abc"}


def test_corrupted_config_is_ignored(isolated_appdata):
    folder = isolated_appdata / "SystAudit"
    folder.mkdir()
    (folder / "config.json").write_text("pas du json", encoding="utf-8")
    assert client_gui.load_config() == {}


def test_server_url_priority(monkeypatch):
    assert client_gui.resolve_server_url({}) == client_gui.DEFAULT_SERVER_URL
    assert client_gui.resolve_server_url({"server_url": "https://a.example/"}) == "https://a.example"
    monkeypatch.setenv("SYSAUDIT_API_URL", "https://env.example")
    assert client_gui.resolve_server_url({"server_url": "https://a.example"}) == "https://env.example"


@pytest.mark.parametrize("url,expected", [
    ("https://audit.example.com", True),
    ("http://127.0.0.1:8000", True),
    ("http://localhost:8000", True),
    ("http://audit.example.com", False),
    ("ftp://audit.example.com", False),
    ("", False),
])
def test_validate_server_url(url, expected):
    assert client_gui.validate_server_url(url) is expected


def test_missing_key_is_refused():
    result = client_gui.run_client_audit("  ", "http://127.0.0.1:8000")
    assert result["ok"] is False


def test_insecure_server_is_refused():
    result = client_gui.run_client_audit("key", "http://audit.example.com")
    assert result["ok"] is False and "HTTPS" in result["message"]


def _patch(monkeypatch, license_result, submission, report=None):
    report = report or {"score": 80, "summary": {"score_reliable": True}, "findings": [], "recommendations": []}
    monkeypatch.setattr("src.license_guard.check_license", lambda key, activate=False, device_id=None: license_result)
    monkeypatch.setattr(client_gui, "run_audit_isolated", lambda: report)
    monkeypatch.setattr("src.license_client.submit_audit_report", lambda key, device, rep: submission)


def test_successful_audit_saves_local_report_and_uploads(monkeypatch, isolated_appdata):
    steps = []
    _patch(monkeypatch, {"allowed": True, "device_id": "d1"}, {"saved": True, "report_id": 5})
    result = client_gui.run_client_audit("key", "http://127.0.0.1:8000", steps.append)
    assert result["ok"] is True and result["score"] == 80
    assert len(steps) == 3
    saved = json.loads((isolated_appdata / "SystAudit" / "dernier_rapport.json").read_text(encoding="utf-8"))
    assert saved["score"] == 80


def test_refused_license_never_runs_the_audit(monkeypatch):
    monkeypatch.setattr("src.license_guard.check_license", lambda *a, **k: {"allowed": False, "reason": "Device limit reached"})
    monkeypatch.setattr(client_gui, "run_audit_isolated", lambda: pytest.fail("audit lancé"))
    result = client_gui.run_client_audit("key", "http://127.0.0.1:8000")
    assert result["ok"] is False and "Device limit reached" in result["message"]


def test_failed_upload_keeps_local_report(monkeypatch, isolated_appdata):
    _patch(monkeypatch, {"allowed": True, "device_id": "d1"}, {"saved": False, "error": "Unable to connect"})
    result = client_gui.run_client_audit("key", "http://127.0.0.1:8000")
    assert result["ok"] is False and "Unable to connect" in result["message"]
    assert (isolated_appdata / "SystAudit" / "dernier_rapport.json").exists()


def test_missing_device_id_does_not_upload(monkeypatch):
    _patch(monkeypatch, {"allowed": True}, {"saved": True})
    result = client_gui.run_client_audit("key", "http://127.0.0.1:8000")
    assert result["ok"] is False and "appareil" in result["message"]


def test_unreliable_score_warns_about_admin(monkeypatch):
    report = {"score": 50, "summary": {"score_reliable": False}, "findings": [], "recommendations": []}
    _patch(monkeypatch, {"allowed": True, "device_id": "d1"}, {"saved": True}, report)
    result = client_gui.run_client_audit("key", "http://127.0.0.1:8000")
    assert result["ok"] is True and "administrateur" in result["message"]
