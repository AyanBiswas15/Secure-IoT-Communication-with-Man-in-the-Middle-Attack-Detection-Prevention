"""The telemetry message format. The virtual device uses it now; the ESP32 firmware
will produce the exact same JSON later, so the gateway never has to change.

    {
      "device_id": "esp32-01",
      "seq": 1042,
      "ts": 1767312000,
      "data": {"temp_c": 28.0, "humidity": 61.0}
    }

Stage 3 adds an "hmac" field computed over canonical_string(...).
"""
import json
import re

from common import crypto

TOPIC_PREFIX = "iot"
DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,31}$")


def telemetry_topic(device_id: str) -> str:
    return f"{TOPIC_PREFIX}/{device_id}/telemetry"


def device_id_from_topic(topic: str):
    """'iot/esp32-01/telemetry' -> 'esp32-01'. Returns None if the topic doesn't match."""
    parts = topic.split("/")
    if len(parts) == 3 and parts[0] == TOPIC_PREFIX and parts[2] == "telemetry":
        return parts[1]
    return None


def build_message(device_id: str, seq: int, ts: int, temp_c: float, humidity: float) -> dict:
    return {
        "device_id": device_id,
        "seq": seq,
        "ts": ts,
        "data": {"temp_c": round(temp_c, 1), "humidity": round(humidity, 1)},
    }


def canonical_string(device_id: str, seq: int, ts: int, temp_c: float, humidity: float) -> str:
    """Exact string that will be signed with HMAC in Stage 3. Device and gateway must build
    it identically, so one decimal place is fixed here."""
    return f"{device_id}|{seq}|{ts}|{temp_c:.1f}|{humidity:.1f}"


def encode(message: dict) -> str:
    return json.dumps(message, separators=(",", ":"))


def sign_message(message: dict, key_hex: str) -> dict:
    """Return a copy of the message with an "hmac" field added (Stage 3)."""
    d = message["data"]
    text = canonical_string(message["device_id"], message["seq"], message["ts"],
                            d["temp_c"], d["humidity"])
    signed = dict(message)
    signed["hmac"] = crypto.sign(key_hex, text)
    return signed
