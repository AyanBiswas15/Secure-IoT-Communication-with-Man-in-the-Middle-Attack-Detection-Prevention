import pytest

from common import config, protocol
from gateway.auth.verifier import Verifier
from gateway.db import database
from gateway.ingest.ingest import handle_message, parse_message

S = config.Settings()
KEY = "11" * 32
NOW = 1_800_000_000
TOPIC = "iot/esp32-01/telemetry"


def parsed(seq=1, ts=NOW, temp=28.0, key=KEY, signed=True, device="esp32-01"):
    m = protocol.build_message(device, seq, ts, temp, 60.0)
    if signed:
        m = protocol.sign_message(m, key)
    return parse_message(protocol.encode(m), S)


@pytest.fixture
def v():
    return Verifier({"esp32-01": KEY}, window_s=60)


def test_good_message_passes(v):
    assert v.check(parsed(), now=NOW).ok


def test_unknown_device(v):
    r = v.check(parsed(device="esp32-09", key=KEY), now=NOW)
    assert (r.ok, r.detector) == (False, "D5_AUTH")


def test_missing_hmac(v):
    r = v.check(parsed(signed=False), now=NOW)
    assert (r.ok, r.detector, r.reason) == (False, "D6_INTEGRITY", "hmac missing")


def test_wrong_key(v):
    r = v.check(parsed(key="22" * 32), now=NOW)
    assert (r.ok, r.detector, r.reason) == (False, "D6_INTEGRITY", "hmac mismatch")


def test_tampered_value(v):
    m = protocol.sign_message(protocol.build_message("esp32-01", 1, NOW, 28.0, 60.0), KEY)
    m["data"]["temp_c"] = 35.0
    r = v.check(parse_message(protocol.encode(m), S), now=NOW)
    assert r.reason == "hmac mismatch"


def test_replay_same_seq(v):
    assert v.check(parsed(seq=5), now=NOW).ok
    r = v.check(parsed(seq=5), now=NOW)
    assert (r.ok, r.detector) == (False, "D7_REPLAY")


def test_lower_seq_rejected_higher_accepted(v):
    assert v.check(parsed(seq=10), now=NOW).ok
    assert not v.check(parsed(seq=9), now=NOW).ok
    assert v.check(parsed(seq=11), now=NOW).ok


def test_stale_and_future_timestamps(v):
    assert v.check(parsed(seq=1, ts=NOW - 61), now=NOW).reason == "timestamp outside window"
    assert v.check(parsed(seq=1, ts=NOW + 61), now=NOW).reason == "timestamp outside window"
    assert v.check(parsed(seq=1, ts=NOW - 60), now=NOW).ok        # exactly on the edge is allowed


def test_forged_message_cannot_advance_the_counter(v):
    v.check(parsed(seq=1), now=NOW)
    v.check(parsed(seq=1000, key="22" * 32), now=NOW)             # forged, rejected
    assert v.check(parsed(seq=2), now=NOW).ok                      # real device unaffected


def test_hmac_checked_before_sequence(v):
    v.check(parsed(seq=5), now=NOW)
    r = v.check(parsed(seq=3, key="22" * 32), now=NOW)             # wrong key AND old seq
    assert r.detector == "D6_INTEGRITY"


def test_load_last_seq_after_restart():
    conn = database.connect(":memory:")
    first = Verifier({"esp32-01": KEY})
    for seq in (1, 2, 3):
        ok, _ = handle_message(conn, TOPIC, protocol.encode(
            protocol.sign_message(protocol.build_message("esp32-01", seq, NOW, 28.0, 60.0), KEY)),
            S, recv_ts=NOW, verifier=first)
        assert ok
    restarted = Verifier({"esp32-01": KEY})
    restarted.load_last_seq(conn)
    assert restarted.last_seq == {"esp32-01": 3}
    assert not restarted.check(parsed(seq=3), now=NOW).ok         # old message still a replay


def test_ingest_stores_verified_flag_and_evidence():
    conn = database.connect(":memory:")
    ver = Verifier({"esp32-01": KEY})
    good = protocol.encode(protocol.sign_message(
        protocol.build_message("esp32-01", 1, NOW, 28.0, 60.0), KEY))
    assert handle_message(conn, TOPIC, good, S, recv_ts=NOW, verifier=ver)[0]
    assert conn.execute("SELECT verified FROM telemetry").fetchone()[0] == 1

    ok, why = handle_message(conn, TOPIC, good, S, recv_ts=NOW, verifier=ver)   # same bytes again
    assert not ok and why == "seq not increasing (replay?)"
    ev = conn.execute("SELECT detector, severity, device_id FROM evidence").fetchall()
    assert [tuple(r) for r in ev] == [("D7_REPLAY", 1.0, "esp32-01")]
    assert conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0] == 1


def test_topic_mismatch_creates_evidence():
    conn = database.connect(":memory:")
    good = protocol.encode(protocol.build_message("esp32-01", 1, NOW, 28.0, 60.0))
    ok, why = handle_message(conn, "iot/esp32-02/telemetry", good, S, recv_ts=NOW)
    assert not ok
    assert conn.execute("SELECT detector FROM evidence").fetchone()[0] == "D5_AUTH"
