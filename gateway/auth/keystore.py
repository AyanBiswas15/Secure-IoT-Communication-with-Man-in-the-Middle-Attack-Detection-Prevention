"""Per-device HMAC keys, stored in a JSON file that is NOT committed to Git (pki/ is ignored).

    {"esp32-01": "<64 hex chars>", "esp32-02": "<64 hex chars>"}

Each device gets its own key, so one compromised device cannot sign as another.
Later, the same key is flashed into the ESP32 firmware (secrets.h).
"""
import json
import os
import secrets
import tempfile

KEY_HEX_LEN = 64      # 32 bytes


def _validate(keys: dict) -> None:
    for device_id, key in keys.items():
        if not isinstance(key, str) or len(key) != KEY_HEX_LEN:
            raise ValueError(f"key for {device_id!r} must be {KEY_HEX_LEN} hex characters")
        try:
            bytes.fromhex(key)
        except ValueError:
            raise ValueError(f"key for {device_id!r} is not valid hex")


def load_keys(path: str) -> dict:
    if not os.path.exists(path):
        raise FileNotFoundError(f"{path} not found. Create keys first: python -m scripts.make_keys")
    with open(path, encoding="utf-8") as f:
        keys = json.load(f)
    if not isinstance(keys, dict):
        raise ValueError("key file must contain a JSON object")
    _validate(keys)
    return keys


def generate_keys(path: str, device_ids, force: bool = False) -> dict:
    """Add a random key for every device that doesn't have one (or all of them with force)."""
    keys = load_keys(path) if os.path.exists(path) else {}
    for device_id in device_ids:
        if force or device_id not in keys:
            keys[device_id] = secrets.token_hex(32)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(keys, f, indent=2)
    os.chmod(tmp, 0o600)                 # owner read/write only
    os.replace(tmp, path)
    return keys
