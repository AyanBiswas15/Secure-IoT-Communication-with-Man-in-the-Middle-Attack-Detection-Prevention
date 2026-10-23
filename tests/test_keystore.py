import json
import os
import stat

import pytest

from gateway.auth import keystore


def test_generate_and_load(tmp_path):
    path = str(tmp_path / "keys.json")
    keys = keystore.generate_keys(path, ["esp32-01", "esp32-02"])
    assert set(keys) == {"esp32-01", "esp32-02"}
    assert all(len(k) == 64 for k in keys.values())
    assert keystore.load_keys(path) == keys
    assert keys["esp32-01"] != keys["esp32-02"]                # unique per device


def test_existing_keys_are_kept_unless_forced(tmp_path):
    path = str(tmp_path / "keys.json")
    first = keystore.generate_keys(path, ["esp32-01"])
    again = keystore.generate_keys(path, ["esp32-01", "esp32-02"])
    assert again["esp32-01"] == first["esp32-01"] and "esp32-02" in again
    rotated = keystore.generate_keys(path, ["esp32-01"], force=True)
    assert rotated["esp32-01"] != first["esp32-01"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions only")
def test_key_file_is_owner_only(tmp_path):
    path = str(tmp_path / "keys.json")
    keystore.generate_keys(path, ["esp32-01"])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_bad_files_are_rejected(tmp_path):
    p = tmp_path / "bad.json"
    for content in ('[]', '{"a": "short"}', '{"a": "' + "zz" * 32 + '"}'):
        p.write_text(content)
        with pytest.raises(ValueError):
            keystore.load_keys(str(p))
    with pytest.raises(FileNotFoundError):
        keystore.load_keys(str(tmp_path / "missing.json"))
