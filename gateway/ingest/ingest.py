"""Gateway ingestion: receive telemetry over MQTT, validate it, verify it, store it.

handle_message() is a plain function (no MQTT inside), so it is easy to unit-test.

    Stage 1: shape/range validation only
    Stage 3: + HMAC, timestamp window and sequence number checks (when a Verifier is given)
"""
import json
import logging
import time
from dataclasses import dataclass
from typing import Optional

from common import config
from common.protocol import DEVICE_ID_RE, device_id_from_topic
from gateway.db import database
from gateway.detection import evidence

log = logging.getLogger("gateway.ingest")


class MessageError(ValueError):
    """Raised when a message must be rejected. The text becomes the 'reason' in the rejected table."""


@dataclass
class Telemetry:
    device_id: str
    seq: int
    ts: int
    temp_c: float
    humidity: float
    hmac: Optional[str] = None


def _number(value, name):
    # bool is a subclass of int in Python; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MessageError(f"{name} must be a number")
    return value


def parse_message(raw, settings: config.Settings) -> Telemetry:
    try:
        msg = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
        raise MessageError("invalid JSON")
    if not isinstance(msg, dict):
        raise MessageError("message must be a JSON object")

    device_id = msg.get("device_id")
    if not isinstance(device_id, str) or not DEVICE_ID_RE.match(device_id):
        raise MessageError("bad or missing device_id")

    seq, ts = msg.get("seq"), msg.get("ts")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise MessageError("seq must be a non-negative integer")
    if isinstance(ts, bool) or not isinstance(ts, int) or ts <= 0:
        raise MessageError("ts must be a positive integer")

    data = msg.get("data")
    if not isinstance(data, dict):
        raise MessageError("missing data object")
    temp = _number(data.get("temp_c"), "temp_c")
    hum = _number(data.get("humidity"), "humidity")
    if not (settings.temp_min_c <= temp <= settings.temp_max_c):
        raise MessageError("temp_c out of range")
    if not (settings.humidity_min <= hum <= settings.humidity_max):
        raise MessageError("humidity out of range")

    tag = msg.get("hmac")
    if tag is not None and not isinstance(tag, str):
        raise MessageError("hmac must be a string")

    return Telemetry(device_id, seq, ts, float(temp), float(hum), tag)


def handle_message(conn, topic: str, payload, settings: config.Settings,
                   recv_ts=None, verifier=None):
    """Validate, verify and store one MQTT message. Returns (ok, reason)."""
    recv_ts = time.time() if recv_ts is None else recv_ts
    try:
        t = parse_message(payload, settings)

        topic_id = device_id_from_topic(topic)
        if topic_id is None:
            raise MessageError("unexpected topic")
        if topic_id != t.device_id:
            # A device publishing under another device's name. With TLS + ACLs the broker
            # already blocks this; the check stays as a second line of defence.
            evidence.emit(conn, "D5_AUTH", t.device_id, 0.9,
                          f"claims {t.device_id} on topic of {topic_id}", ts=recv_ts)
            raise MessageError("device_id does not match topic")

        verified = 0
        if verifier is not None:                       # Stage 3
            verdict = verifier.check(t, now=recv_ts)
            if not verdict.ok:
                evidence.emit(conn, verdict.detector, t.device_id, verdict.severity,
                              verdict.reason, ts=recv_ts)
                raise MessageError(verdict.reason)
            verified = 1

        conn.execute(
            "INSERT INTO telemetry(device_id, seq, ts, recv_ts, temp_c, humidity, verified) "
            "VALUES (?,?,?,?,?,?,?)",
            (t.device_id, t.seq, t.ts, recv_ts, t.temp_c, t.humidity, verified),
        )
        conn.commit()
        return True, "ok"
    except MessageError as e:
        text = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)
        conn.execute(
            "INSERT INTO rejected(recv_ts, topic, reason, payload) VALUES (?,?,?,?)",
            (recv_ts, topic, str(e), text[:500]),
        )
        conn.commit()
        log.warning("rejected on %s: %s", topic, e)
        return False, str(e)


def run() -> None:
    import paho.mqtt.client as mqtt
    from common import tls
    from gateway.auth import keystore
    from gateway.auth.verifier import Verifier

    settings = config.load()
    conn = database.connect(settings.db_path)

    verifier = None
    if settings.hmac_enabled:
        verifier = Verifier(keystore.load_keys(settings.keys_file), settings.replay_window_s)
        verifier.load_last_seq(conn)
        log.info("HMAC verification ON (%d device keys)", len(verifier.keys))
    log.info("TLS %s", "ON" if settings.tls_enabled else "OFF (plaintext, Stage 1)")

    def on_connect(client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            log.error("broker refused connection: %s", reason_code)
            return
        log.info("connected to broker")
        client.subscribe(settings.telemetry_topic_filter)

    def on_message(client, userdata, m):
        ok, reason = handle_message(conn, m.topic, m.payload, settings, verifier=verifier)
        if ok:
            log.info("stored message on %s", m.topic)

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="gateway-ingest")
    if settings.tls_enabled:
        tls.enable_tls(client, settings.pki_dir, "gateway-ingest")
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(settings.broker_host, settings.broker_port)
    client.loop_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    run()
