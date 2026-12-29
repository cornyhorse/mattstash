"""Regression checks for the review of e496771."""

import hashlib
import json
import re
import tomllib
from pathlib import Path

import pytest
from mattstash import Credential, MattStash, serialize_credential
from mattstash.authz import edit_policy
from mattstash.authz.legacy import _parse_v1_json
from mattstash.utils.exceptions import InvalidCredentialError
from packaging.requirements import Requirement
from pykeepass import PyKeePass

from app.config import Config
from app.main import _check_sidecar
from app.models.requests import CreateCredentialRequest
from app.routers.credentials import _normalize_credential
from app.security import api_keys

from .conftest import FULL_KEY, auth


@pytest.fixture
def vault(tmp_path, monkeypatch):
    for name in ("KDBX_PASSWORD", "KDBX_PASSWORD_FILE"):
        monkeypatch.delenv(name, raising=False)
    return MattStash.create(str(tmp_path / "review.kdbx"), "fixture", sidecar=True)


def test_tagged_value_round_trip(vault):
    body = CreateCredentialRequest(value="dummy", tags=["dev"])
    vault.put("sample", **body.model_dump())
    result = MattStash(vault.path, "fixture").get("sample", show_password=True)
    assert isinstance(result, dict) and result["value"] == "dummy"


def test_missing_password_has_valid_response(vault):
    vault.put("sample", username="user")
    result = MattStash(vault.path, "fixture").get("sample", show_password=True)
    response = _normalize_credential("sample", result, True)
    assert response.password in ("", None)


def test_unknown_policy_field_rejected():
    policy = [{"id": "sample", "key": "fixture_" * 6, "prefix": ["sample-"]}]
    with pytest.raises(ValueError):
        _parse_v1_json(json.dumps(policy), 32)


def test_explicit_mask_wins():
    cred = Credential("sample", "user", "dummy", None, None, [], show_password=True)
    assert serialize_credential(cred, show_password=False)["password"] == "*****"


def test_delete_success_means_absent(vault):
    kp = PyKeePass(vault.path, password="fixture")
    for user in ("a", "b"):
        kp.add_entry(kp.root_group, "sample", user, "dummy")
    kp.save()
    assert vault.delete("sample")
    assert MattStash(vault.path, "fixture").get("sample") is None


def test_rotation_preserves_sidecar_access(vault):
    try:
        vault.rotate_password("\ufefffixture2")
    except InvalidCredentialError:
        pass  # Refusing an unrepresentable password before re-keying is also valid.
    assert MattStash(vault.path).list() == []


def test_fastapi_lock_satisfies_input():
    server = Path(__file__).resolve().parents[1]
    requirement = next(
        Requirement(line)
        for line in (server / "requirements.in").read_text().splitlines()
        if line.startswith("fastapi")
    )
    version = re.search(r"^fastapi==(\S+)", (server / "requirements.lock").read_text(), re.M)[1]
    assert version in requirement.specifier


def test_policy_rejects_unknown_wrapper_fields_and_null_scope():
    entry = {"id": "app", "key": "fixture_" * 6}
    with pytest.raises(ValueError, match="unknown"):
        _parse_v1_json(json.dumps({"keys": [entry], "prefixes": ["app-"]}), 32)
    with pytest.raises(ValueError, match="prefixes"):
        _parse_v1_json(json.dumps([dict(entry, prefixes=None)]), 32)


def test_strict_sidecar_checks_resolved_parent(configure, db_path, tmp_path):
    alias = tmp_path / "alias.kdbx"
    alias.symlink_to(db_path)
    db_path.with_name(".mattstash.txt.bak-1").touch()
    configure(DB_PATH=str(alias), REFUSE_SIDECAR=True)
    with pytest.raises(RuntimeError, match="Plaintext"):
        _check_sidecar()


def test_sidecar_inspection_failure(configure, monkeypatch, caplog):
    def denied(directory):
        raise PermissionError

    configure(REFUSE_SIDECAR=True)
    monkeypatch.setattr("app.main.os.listdir", denied)
    with pytest.raises(RuntimeError, match="Unable to inspect"):
        _check_sidecar()
    configure(REFUSE_SIDECAR=False)
    _check_sidecar()
    assert "Unable to inspect" in caplog.text


def test_strict_replicas_follow_separate_mount_updates(make_client, tmp_path, monkeypatch):
    # Simulate two independent process caches and a delayed Secret projection.
    a, b = tmp_path / "a", tmp_path / "b"
    with edit_policy(a, create=True) as ed:
        ed.add_principal("admin", "human-device", admin=True)
        old_token, old = ed.issue_token("admin")
    b.write_bytes(a.read_bytes())
    client = make_client(POLICY_FILE=str(a), STRICT_KEY_RELOAD=True)
    monkeypatch.setattr(Config, "POLICY_FILE", str(b))
    cached_b = api_keys.load_auth_state()
    monkeypatch.setattr(Config, "POLICY_FILE", str(a))
    endpoint = "/api/v1/admin/invalidate-api-key-cache"
    with edit_policy(a) as ed:
        _, new = ed.issue_token("admin")
        ed.revoke_token("admin", old_token.id)
    assert client.get("/api/v1/credentials", headers=auth(old)).status_code == 401
    revision = client.post(endpoint, headers=auth(new)).json()["file_revision"]
    assert revision == hashlib.sha256(a.read_bytes()).hexdigest()

    monkeypatch.setattr(Config, "POLICY_FILE", str(b))
    monkeypatch.setattr(api_keys, "_state", cached_b)
    assert client.post(endpoint, headers=auth(old)).json()["file_revision"] != revision
    b.unlink()
    assert client.get("/ready").status_code == 503
    assert client.get("/api/v1/credentials", headers=auth(old)).status_code == 503
    b.write_text("{")
    assert client.get("/api/v1/credentials", headers=auth(old)).status_code == 503
    replacement = tmp_path / "new"
    replacement.write_bytes(a.read_bytes())
    replacement.replace(b)
    assert client.get("/api/v1/credentials", headers=auth(old)).status_code == 401
    assert client.get("/ready").status_code == 200
    assert client.post(endpoint, headers=auth(new)).json()["file_revision"] == revision


def test_revealed_mixed_list_after_reload(rw_client):
    base = "/api/v1/credentials"
    for name, body in [
        ("user", {"username": "u"}),
        ("blank", {"value": ""}),
        ("tag", {"value": "first"}),
        ("tag", {"value": "next", "tags": ["dev"]}),
    ]:
        assert rw_client.post(f"{base}/{name}", json=body, headers=auth()).status_code == 201
    assert rw_client.post("/api/v1/admin/reload", headers=auth()).status_code == 200
    for reveal in (True, False):
        params = {"show_password": reveal}
        items = rw_client.get(base, params=params, headers=auth()).json()["credentials"]
        assert len(items) == 3
        for item in items:
            result = rw_client.get(f"{base}/{item['name']}", params=params, headers=auth()).json()
            assert result == item
            expected = "next" if item["name"] == "tag" else ""
            assert item["password"] == (expected if reveal else "*****")


def test_server_lock_satisfies_all_runtime_inputs():
    server = Path(__file__).resolve().parents[1]
    locked = dict(re.findall(r"^([\w.-]+)==(\S+)", (server / "requirements.lock").read_text(), re.M))
    requirements = tomllib.loads((server.parent / "pyproject.toml").read_text())["project"]["dependencies"]
    requirements.extend((server / "requirements.in").read_text().splitlines())
    for line in requirements:
        if spec := line.partition("#")[0].strip():
            requirement = Requirement(spec)
            assert locked[requirement.name.lower()] in requirement.specifier


def test_policy_changed_during_read_is_never_published(configure, tmp_path, monkeypatch):
    path = tmp_path / "keys"
    path.write_text("fixture_" * 6)
    configure(POLICY_FILE=str(path), STRICT_KEY_RELOAD=True)
    signatures = iter([(1,), (1,), (2,)])
    monkeypatch.setattr(api_keys, "_file_signature", lambda _stat: next(signatures))
    with pytest.raises(ValueError, match="changed during read"):
        api_keys.get_auth_state()
    assert api_keys._state is None


def test_strict_auth_runs_off_loop_and_throttles(make_client, monkeypatch):
    import asyncio
    from concurrent.futures import ThreadPoolExecutor

    client = make_client(STRICT_KEY_RELOAD=True, AUTH_FAIL_LIMIT=2)
    original = api_keys.get_auth_state

    def check_worker():
        with pytest.raises(RuntimeError, match="no running event loop"):
            asyncio.get_running_loop()
        return original()

    monkeypatch.setattr(api_keys, "get_auth_state", check_worker)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = pool.map(lambda _: client.get("/api/v1/credentials", headers=auth("wrong")).status_code, range(6))
        assert sorted(results) == [401, 401, 429, 429, 429, 429]


def test_strict_admin_reload_error_does_not_claim_old_keys_work(make_client, default_policy, monkeypatch):
    path = Path(default_policy)
    key = FULL_KEY
    client = make_client(STRICT_KEY_RELOAD=True)

    def unavailable():
        path.unlink()
        return api_keys.reload_key_policy_now()

    monkeypatch.setattr("app.routers.admin.reload_key_policy_now", unavailable)
    response = client.post("/api/v1/admin/invalidate-api-key-cache", headers=auth(key))
    assert response.status_code == 409
    assert "previous keys are still active" not in response.json()["detail"]
    assert client.get("/ready").status_code == 503


def test_replacement_during_policy_parse_is_not_published(configure, default_policy, monkeypatch):
    configure(STRICT_KEY_RELOAD=True)
    parse = api_keys.parse_policy
    path = Path(default_policy)

    def swap(text):
        replacement = path.with_suffix(".new")
        replacement.write_text(text)
        replacement.replace(path)
        return parse(text)

    monkeypatch.setattr(api_keys, "parse_policy", swap)
    with pytest.raises(ValueError, match="replaced"):
        api_keys.get_auth_state()
    assert api_keys._state is None


def test_strict_policy_rejects_invalid_encoding(make_client, default_policy):
    client = make_client(STRICT_KEY_RELOAD=True)
    Path(default_policy).write_bytes(b"\xff")
    assert client.get("/ready").status_code == 503
    assert client.get("/api/v1/credentials", headers=auth()).status_code == 503
