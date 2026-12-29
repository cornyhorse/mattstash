"""Additional library checks for metadata, masking and sidecar validation."""

import pytest

from mattstash import Credential, MattStash, serialize_credential
from mattstash.core.password_resolver import MAX_PASSWORD_FILE_BYTES
from mattstash.utils.exceptions import InvalidCredentialError


@pytest.mark.parametrize("field", ["username", "password", "url"])
def test_mixed_mode_never_writes(tmp_path, field):
    stash = MattStash.create(str(tmp_path / "test.kdbx"), "fixture")
    with pytest.raises(InvalidCredentialError, match="cannot be combined"):
        stash.put("token", value="dummy", **{field: ""})
    assert stash.list() == []


@pytest.mark.parametrize("initial", [True, False])
@pytest.mark.parametrize("reveal", [True, False])
def test_masking_is_independent_of_object(initial, reveal):
    cred = Credential("sample", "user", "dummy", None, None, [], show_password=initial)
    assert serialize_credential(cred, reveal)["password"] == ("dummy" if reveal else "*****")
    assert cred.show_password is initial


def test_sidecar_setup_and_rotation_reject_unreadable_values(tmp_path):
    path = str(tmp_path / "test.kdbx")
    vault = MattStash.create(path, "fixture", sidecar=True)
    for password in ("\ufeffnew", "é" * (MAX_PASSWORD_FILE_BYTES // 2 + 1)):
        with pytest.raises(InvalidCredentialError):
            MattStash.create(path, password, sidecar=True, force=True)
        with pytest.raises(InvalidCredentialError):
            vault.rotate_password(password)
        assert MattStash(path, "fixture").list() == []
        assert (tmp_path / ".mattstash.txt").read_text() == "fixture"


def test_nested_read_snapshot_releases_on_error(tmp_path):
    path = str(tmp_path / "snapshot.kdbx")
    reader = MattStash.create(path, "fixture")
    reader.put("sample", value="first", tags=["before"])
    writer = MattStash(path, "fixture")
    with pytest.raises(RuntimeError, match="cancelled"), reader.read_snapshot():
        writer.put("sample", value="second", tags=["after"])
        with reader.read_snapshot():
            assert reader.tags_of("sample") == ["before"]
        assert reader.get("sample", show_password=True)["value"] == "first"
        raise RuntimeError("cancelled")
    assert reader.tags_of("sample") == ["after"]
