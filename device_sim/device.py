"""Virtual ESP32 temperature/humidity sensor.

    python -m device_sim.device --device-id esp32-01 --interval 2
    python -m device_sim.device --device-id esp32-02 --count 10     # stop after 10 messages

Behaviour follows the environment switches (see common/config.py):
    MITM_TLS=1   connect with TLS using pki/<device-id>.crt and .key
    MITM_HMAC=1  sign every message with this device's key from pki/device_keys.json

The sequence number is saved in data/<device-id>.seq after each message, like the ESP32 will
do in flash memory. Without that, a restarted device would send seq=1 again and the gateway
would (correctly) treat it as a replay.
"""
import argparse
import os
import random
import time

import paho.mqtt.client as mqtt

from common import config, tls
from common.protocol import DEVICE_ID_RE, build_message, encode, sign_message, telemetry_topic


def next_reading(temp: float, hum: float, rng: random.Random):
    """Gentle random walk so the data looks like a real sensor."""
    temp = min(45.0, max(15.0, temp + rng.uniform(-0.2, 0.2)))
    hum = min(90.0, max(20.0, hum + rng.uniform(-0.5, 0.5)))
    return temp, hum


def load_seq(path: str) -> int:
    try:
        with open(path, encoding="utf-8") as f:
            return int(f.read().strip())
    except (FileNotFoundError, ValueError):
        return 0


def save_seq(path: str, seq: int) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(str(seq))


def main() -> None:
    s = config.load()
    p = argparse.ArgumentParser(description="Virtual IoT sensor")
    p.add_argument("--device-id", default="esp32-01")
    p.add_argument("--host", default=s.broker_host)
    p.add_argument("--port", type=int, default=s.broker_port)
    p.add_argument("--interval", type=float, default=2.0, help="seconds between messages")
    p.add_argument("--count", type=int, default=0, help="stop after N messages (0 = run forever)")
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--state-dir", default="data", help="where the sequence number is saved")
    p.add_argument("--reset-seq", action="store_true", help="start again from seq=1")
    a = p.parse_args()

    if not DEVICE_ID_RE.match(a.device_id):
        p.error("device-id must be 3-32 chars: lowercase letters, digits, '-' or '_'")

    key = None
    if s.hmac_enabled:
        from gateway.auth import keystore
        keys = keystore.load_keys(s.keys_file)
        if a.device_id not in keys:
            p.error(f"no HMAC key for {a.device_id}; run: python -m scripts.make_keys --devices {a.device_id}")
        key = keys[a.device_id]

    seq_file = os.path.join(a.state_dir, f"{a.device_id}.seq")
    seq = 0 if a.reset_seq else load_seq(seq_file)

    rng = random.Random(a.seed)
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=a.device_id)
    if s.tls_enabled:
        tls.enable_tls(client, s.pki_dir, a.device_id)
    client.connect(a.host, a.port)
    client.loop_start()

    topic = telemetry_topic(a.device_id)
    mode = f"tls={'on' if s.tls_enabled else 'off'} hmac={'on' if key else 'off'}"
    print(f"[{a.device_id}] starting at seq={seq + 1} ({mode})")
    temp, hum, sent = 28.0, 60.0, 0
    try:
        while a.count == 0 or sent < a.count:
            seq += 1
            sent += 1
            temp, hum = next_reading(temp, hum, rng)
            msg = build_message(a.device_id, seq, int(time.time()), temp, hum)
            if key:
                msg = sign_message(msg, key)
            client.publish(topic, encode(msg), qos=1)
            save_seq(seq_file, seq)
            print(f"[{a.device_id}] seq={seq} temp={msg['data']['temp_c']} hum={msg['data']['humidity']}")
            time.sleep(a.interval)
    except KeyboardInterrupt:
        pass
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
