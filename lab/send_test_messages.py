"""Send deliberately faulty messages from YOUR OWN lab device to test the gateway's checks.

    python -m lab.send_test_messages --scenario ok
    python -m lab.send_test_messages --scenario tamper     # believable value changed after signing
    python -m lab.send_test_messages --scenario replay     # same valid message sent twice
    python -m lab.send_test_messages --scenario stale      # correctly signed, but an hour old
    python -m lab.send_test_messages --scenario wrongkey   # signed with a key the gateway doesn't know
    python -m lab.send_test_messages --scenario nohmac     # unsigned message

Run it with the same MITM_TLS / MITM_HMAC switches as the rest of the system.
For use ONLY on your own isolated lab network.
"""
import argparse
import copy
import os
import secrets
import time

import paho.mqtt.client as mqtt

from common import config, tls
from common.protocol import build_message, encode, sign_message, telemetry_topic
from device_sim.device import load_seq, save_seq

SCENARIOS = ["ok", "tamper", "replay", "stale", "wrongkey", "nohmac"]


def make_messages(scenario, device_id, seq, key, now):
    """Return the list of encoded payloads to publish for a scenario (pure function, easy to test)."""
    msg = build_message(device_id, seq, now, 28.0, 60.0)
    if scenario == "ok":
        return [encode(sign_message(msg, key))]
    if scenario == "tamper":
        signed = sign_message(msg, key)
        bad = copy.deepcopy(signed)
        # A believable value (inside the valid range), so only the HMAC can catch the change.
        bad["data"]["temp_c"] = 35.0            # changed after signing -> HMAC no longer matches
        return [encode(bad)]
    if scenario == "replay":
        payload = encode(sign_message(msg, key))
        return [payload, payload]               # byte-for-byte identical, sent twice
    if scenario == "stale":
        old = build_message(device_id, seq, now - 3600, 28.0, 60.0)
        return [encode(sign_message(old, key))]
    if scenario == "wrongkey":
        return [encode(sign_message(msg, secrets.token_hex(32)))]
    if scenario == "nohmac":
        return [encode(msg)]
    raise ValueError(scenario)


def main():
    s = config.load()
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scenario", choices=SCENARIOS, required=True)
    p.add_argument("--device-id", default="esp32-01")
    p.add_argument("--state-dir", default="data")
    a = p.parse_args()

    key = None
    if s.hmac_enabled or a.scenario != "nohmac":
        from gateway.auth import keystore
        key = keystore.load_keys(s.keys_file).get(a.device_id)
        if key is None:
            raise SystemExit(f"no key for {a.device_id}; run: python -m scripts.make_keys --devices {a.device_id}")

    seq_file = os.path.join(a.state_dir, f"{a.device_id}.seq")
    seq = load_seq(seq_file) + 1

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{a.device_id}-lab")
    if s.tls_enabled:
        tls.enable_tls(client, s.pki_dir, a.device_id)
    client.connect(s.broker_host, s.broker_port)
    client.loop_start()
    for payload in make_messages(a.scenario, a.device_id, seq, key, int(time.time())):
        client.publish(telemetry_topic(a.device_id), payload, qos=1).wait_for_publish(5)
        print(f"sent ({a.scenario}) seq={seq}")
    save_seq(seq_file, seq)
    client.loop_stop()
    client.disconnect()


if __name__ == "__main__":
    main()
