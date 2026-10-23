import json

from common import protocol


def test_topic_roundtrip():
    assert protocol.telemetry_topic("esp32-01") == "iot/esp32-01/telemetry"
    assert protocol.device_id_from_topic("iot/esp32-01/telemetry") == "esp32-01"


def test_topic_rejects_other_shapes():
    assert protocol.device_id_from_topic("iot/esp32-01/cmd") is None
    assert protocol.device_id_from_topic("other/esp32-01/telemetry") is None
    assert protocol.device_id_from_topic("iot/telemetry") is None
    assert protocol.device_id_from_topic("iot/a/b/telemetry") is None


def test_build_message_shape():
    m = protocol.build_message("esp32-01", 5, 1767312000, 28.04, 61.26)
    assert m == {"device_id": "esp32-01", "seq": 5, "ts": 1767312000,
                 "data": {"temp_c": 28.0, "humidity": 61.3}}
    assert json.loads(protocol.encode(m)) == m


def test_canonical_string_is_stable():
    # The ESP32 firmware must produce exactly this string in Stage 3.
    s = protocol.canonical_string("esp32-01", 5, 1767312000, 28.0, 61.0)
    assert s == "esp32-01|5|1767312000|28.0|61.0"


def test_device_id_pattern():
    assert protocol.DEVICE_ID_RE.match("esp32-01")
    for bad in ["", "ab", "ESP32", "has space", "-lead", "x" * 40, "a/b"]:
        assert not protocol.DEVICE_ID_RE.match(bad)
