import json

import pytest

from common import config, protocol
from gateway.db import database
from gateway.ingest.ingest import handle_message

S = config.Settings()
TOPIC = "iot/esp32-01/telemetry"


@pytest.fixture
def conn():
    c = database.connect(":memory:")
    yield c
    c.close()


def good(**over):
    m = protocol.build_message("esp32-01", 1, 1767312000, 28.0, 60.0)
    m.update(over)
    return protocol.encode(m)


def count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_valid_message_is_stored(conn):
    ok, reason = handle_message(conn, TOPIC, good(), S, recv_ts=1767312000.5)
    assert ok and reason == "ok"
    row = conn.execute("SELECT * FROM telemetry").fetchone()
    assert (row["device_id"], row["seq"], row["ts"]) == ("esp32-01", 1, 1767312000)
    assert (row["temp_c"], row["humidity"], row["recv_ts"]) == (28.0, 60.0, 1767312000.5)
    assert row["verified"] == 0          # real verification arrives in Stage 3
    assert count(conn, "rejected") == 0


@pytest.mark.parametrize("payload, reason", [
    (b"not json", "invalid JSON"),
    (b"[1,2,3]", "message must be a JSON object"),
    (b"\xff\xfe", "invalid JSON"),
    (json.dumps({"seq": 1}), "bad or missing device_id"),
    (json.dumps({"device_id": "ESP 1", "seq": 1}), "bad or missing device_id"),
])
def test_malformed_messages_are_rejected(conn, payload, reason):
    ok, why = handle_message(conn, TOPIC, payload, S)
    assert not ok and why == reason
    assert count(conn, "telemetry") == 0
    assert count(conn, "rejected") == 1


@pytest.mark.parametrize("field, value, reason", [
    ("seq", -1, "seq must be a non-negative integer"),
    ("seq", "7", "seq must be a non-negative integer"),
    ("seq", True, "seq must be a non-negative integer"),
    ("ts", 0, "ts must be a positive integer"),
    ("ts", 1.5, "ts must be a positive integer"),
    ("data", None, "missing data object"),
    ("data", {"temp_c": "hot", "humidity": 50}, "temp_c must be a number"),
    ("data", {"temp_c": 20, "humidity": None}, "humidity must be a number"),
    ("data", {"temp_c": 500, "humidity": 50}, "temp_c out of range"),
    ("data", {"temp_c": 20, "humidity": 150}, "humidity out of range"),
])
def test_bad_fields_are_rejected(conn, field, value, reason):
    ok, why = handle_message(conn, TOPIC, good(**{field: value}), S)
    assert not ok and why == reason
    assert count(conn, "telemetry") == 0


def test_device_id_must_match_topic(conn):
    ok, why = handle_message(conn, "iot/esp32-02/telemetry", good(), S)
    assert not ok and why == "device_id does not match topic"


def test_unexpected_topic_is_rejected(conn):
    ok, why = handle_message(conn, "iot/esp32-01/other", good(), S)
    assert not ok and why == "unexpected topic"


def test_rejected_payload_is_truncated(conn):
    handle_message(conn, TOPIC, b"x" * 5000, S)
    assert len(conn.execute("SELECT payload FROM rejected").fetchone()[0]) == 500


def test_many_messages_keep_order(conn):
    for i in range(1, 21):
        m = protocol.build_message("esp32-01", i, 1767312000 + i, 28.0, 60.0)
        assert handle_message(conn, TOPIC, protocol.encode(m), S)[0]
    seqs = [r[0] for r in conn.execute("SELECT seq FROM telemetry ORDER BY id")]
    assert seqs == list(range(1, 21))
