import time

import pytest

from common import config, protocol
from gateway.auth.verifier import Verifier
from gateway.db import database
from gateway.ingest.ingest import handle_message
from lab.send_test_messages import make_messages

from .conftest import Session, wait_until

HMAC_KEY = "5a" * 32
S = config.Settings()


@pytest.fixture
def sessions():
    opened = []
    def make(*a, **kw):
        s = Session(*a, **kw)
        opened.append(s)
        return s
    yield make
    for s in opened:
        s.stop()


# ---------- Stage 2: who may connect, and what they may do ----------

def test_device_with_valid_certificate_can_connect(broker, pki, sessions):
    assert sessions(broker.port, "esp32-01", pki).start()


def test_client_without_certificate_is_refused(broker, pki, sessions):
    s = sessions(broker.port, "esp32-01", pki, use_cert=False)
    assert not s.start(wait=2.0)


def test_certificate_from_another_ca_is_refused(broker, pki, rogue_pki, sessions):
    # Client trusts our CA (to accept the broker) but presents a certificate signed by a rogue CA.
    s = sessions(broker.port, "esp32-01", pki, cert_dir=rogue_pki)
    assert not s.start(wait=2.0)


def test_client_refuses_a_broker_with_the_wrong_certificate(rogue_broker, pki, sessions):
    # Our device trusts only OUR CA, so a server holding a certificate from another CA is rejected.
    # This is the protection against a rogue server certificate (feeds detector D4 later).
    s = sessions(rogue_broker.port, "esp32-01", pki)
    assert not s.start(wait=2.0)
    assert not s.connected


def test_device_cannot_publish_to_another_devices_topic(broker, pki, sessions):
    gw = sessions(broker.port, "gateway-ingest", pki)
    assert gw.start()
    gw.client.subscribe("iot/+/telemetry", qos=1)
    time.sleep(0.3)
    dev = sessions(broker.port, "esp32-01", pki)
    assert dev.start()
    dev.client.publish("iot/esp32-02/telemetry", b"spoof", qos=1)       # not allowed by the ACL
    dev.client.publish("iot/esp32-01/telemetry", b"mine", qos=1)        # allowed
    assert wait_until(lambda: any(p == b"mine" for _, p in gw.received))
    time.sleep(0.5)
    assert all(p != b"spoof" for _, p in gw.received)


def test_device_cannot_read_other_devices_telemetry(broker, pki, sessions):
    spy = sessions(broker.port, "esp32-02", pki)
    assert spy.start()
    spy.client.subscribe("iot/esp32-01/telemetry", qos=1)               # not allowed by the ACL
    time.sleep(0.3)
    dev = sessions(broker.port, "esp32-01", pki)
    assert dev.start()
    dev.client.publish("iot/esp32-01/telemetry", b"private", qos=1)
    time.sleep(0.8)
    assert spy.received == []


# ---------- Stage 2 + 3 together: the whole secure pipeline ----------

def run_scenario(broker, pki, sessions, conn, verifier, scenario, seq):
    """Gateway session stores whatever arrives; a lab device sends the scenario's messages."""
    before = conn.execute("SELECT (SELECT COUNT(*) FROM telemetry) + (SELECT COUNT(*) FROM rejected)").fetchone()[0]
    payloads = make_messages(scenario, "esp32-01", seq, HMAC_KEY, int(time.time()))
    dev = sessions(broker.port, "esp32-01", pki, client_id=f"dev-{scenario}")
    assert dev.start()
    for p in payloads:
        dev.client.publish(protocol.telemetry_topic("esp32-01"), p, qos=1).wait_for_publish(3)
    wait_until(lambda: conn.execute(
        "SELECT (SELECT COUNT(*) FROM telemetry) + (SELECT COUNT(*) FROM rejected)").fetchone()[0]
        >= before + len(payloads))


def test_end_to_end_valid_tampered_and_replayed(broker, pki, sessions, tmp_path):
    conn = database.connect(str(tmp_path / "gw.db"))
    verifier = Verifier({"esp32-01": HMAC_KEY}, window_s=60)

    gw = sessions(broker.port, "gateway-ingest", pki)
    gw.client.on_message = lambda c, u, m: handle_message(conn, m.topic, m.payload, S, verifier=verifier)
    assert gw.start()
    gw.client.subscribe("iot/+/telemetry", qos=1)
    time.sleep(0.3)

    run_scenario(broker, pki, sessions, conn, verifier, "ok", 1)
    run_scenario(broker, pki, sessions, conn, verifier, "tamper", 2)
    run_scenario(broker, pki, sessions, conn, verifier, "replay", 3)     # valid once, then repeated
    run_scenario(broker, pki, sessions, conn, verifier, "stale", 4)
    run_scenario(broker, pki, sessions, conn, verifier, "nohmac", 5)
    time.sleep(0.5)

    stored = [(r["seq"], r["verified"]) for r in conn.execute("SELECT seq, verified FROM telemetry ORDER BY id")]
    assert stored == [(1, 1), (3, 1)]                    # 'ok' and the FIRST copy of 'replay'

    reasons = [r[0] for r in conn.execute("SELECT reason FROM rejected ORDER BY id")]
    assert reasons == ["hmac mismatch", "seq not increasing (replay?)",
                       "timestamp outside window", "hmac missing"]

    detectors = [r[0] for r in conn.execute("SELECT detector FROM evidence ORDER BY id")]
    assert detectors == ["D6_INTEGRITY", "D7_REPLAY", "D7_REPLAY", "D6_INTEGRITY"]
