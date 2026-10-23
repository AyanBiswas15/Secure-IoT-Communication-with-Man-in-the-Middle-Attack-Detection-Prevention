# MITM Detection for IoT: Software Phase

Secure IoT communication system with Man-in-the-Middle attack detection.
This repo covers the **software phase (up to threat detection)**. Prevention and hardware come later.

| Stage | Status | What it adds |
|---|---|---|
| 1 | done | Virtual device -> MQTT -> gateway -> SQLite (plaintext, on purpose) |
| 2 | done | Your own CA, TLS broker, device certificates, per-device topic rules (ACLs) |
| 3 | done | HMAC signing, timestamp window, sequence numbers (replay protection), evidence log |
| 4 | next | Baseline measurements and the none / auth-only / auth+detection switch |
| 5 | next | Packet monitor (Scapy), device registry, detectors D1 to D3 |
| 6 | next | Detectors D4 to D8, scoring engine, incidents |
| 7 | next | Dashboard |
| 8 | next | Scenario runner, experiments, report |

## Setup (Ubuntu / Linux VM)

```bash
sudo apt install -y python3-venv mosquitto mosquitto-clients wireshark openssl
sudo systemctl stop mosquitto && sudo systemctl disable mosquitto   # we start our own broker
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q          # should print: 61 passed
```

The integration tests start a real broker on random ports and are skipped automatically if
`mosquitto` or `openssl` is missing.

## The two switches

Every program reads the same environment variables. Set them in **every terminal** you use:

```bash
export MITM_TLS=1     # Stage 2: TLS with client certificates (port 8883)
export MITM_HMAC=1    # Stage 3: sign and verify messages
```

Leave both unset to run Stage 1 (plaintext) again, for example to capture it in Wireshark.

## Run Stage 1 (plaintext)

```bash
python -m scripts.run_broker --stage 1          # terminal 1
python -m gateway.ingest.ingest                 # terminal 2
python -m device_sim.device --device-id esp32-01 --interval 2     # terminal 3
python -m scripts.show_data                     # terminal 4
```

## Run Stages 2 + 3 (secure)

One-time setup (creates `pki/`, which is git-ignored; never commit it):
```bash
python -m scripts.make_pki        # CA, broker certificate, esp32-01, esp32-02, gateway-ingest
python -m scripts.make_keys       # per-device HMAC keys in pki/device_keys.json
```

Then, with `MITM_TLS=1` and `MITM_HMAC=1` exported in every terminal:
```bash
python -m scripts.run_broker --stage 2                            # terminal 1
python -m gateway.ingest.ingest                                   # terminal 2
python -m device_sim.device --device-id esp32-01 --interval 2     # terminal 3
python -m device_sim.device --device-id esp32-02 --interval 2     # terminal 4
python -m scripts.show_data                                       # terminal 5
```

### Test the defences (on your own lab only)

```bash
python -m lab.send_test_messages --scenario tamper     # value changed after signing
python -m lab.send_test_messages --scenario replay     # valid message sent twice
python -m lab.send_test_messages --scenario stale      # correctly signed, but an hour old
python -m lab.send_test_messages --scenario nohmac     # unsigned
python -m lab.send_test_messages --scenario wrongkey   # signed with an unknown key
python -m scripts.show_data
```

| Scenario | Gateway reason | Evidence |
|---|---|---|
| tamper | `hmac mismatch` | D6_INTEGRITY |
| nohmac | `hmac missing` | D6_INTEGRITY |
| wrongkey | `hmac mismatch` | D6_INTEGRITY |
| replay (2nd copy) | `seq not increasing (replay?)` | D7_REPLAY |
| stale | `timestamp outside window` | D7_REPLAY |

Other things to try:
- Connect with no certificate: `mosquitto_pub -h 127.0.0.1 -p 8883 -t iot/x/telemetry -m hi` is refused.
- Publish to another device's topic with a valid certificate: the broker silently drops it (ACL).
- Delete `pki/ca.crt`, make a different CA, and watch a device refuse the broker (rogue server).

## Layout

| Path | Purpose |
|---|---|
| `common/protocol.py` | Message format, topics, canonical string to sign |
| `common/crypto.py` | HMAC-SHA256 sign and constant-time verify |
| `common/tls.py` | Turns a paho client into a mutual-TLS client that trusts only your CA |
| `common/config.py` | Settings and the `MITM_*` switches |
| `device_sim/device.py` | Virtual ESP32 (TLS, signing, saved sequence number) |
| `gateway/ingest/ingest.py` | Validate -> verify -> store; rejected messages and evidence are logged |
| `gateway/auth/keystore.py` | Per-device HMAC keys |
| `gateway/auth/verifier.py` | The five checks: key, HMAC present, HMAC correct, timestamp, sequence |
| `gateway/detection/evidence.py` | Writes evidence rows (D5/D6/D7 so far) |
| `gateway/db/` | SQLite schema (all stages) and connection helper |
| `scripts/` | `make_pki`, `make_keys`, `run_broker`, `show_data` |
| `mosquitto/acl.conf` | Topic permissions per device |
| `lab/send_test_messages.py` | Send faulty messages from your own device to test the checks |
| `tests/` | 61 tests; `tests/integration` runs against a real TLS broker |
| `gateway/monitor`, `detection`, `response` | Stage 5 and 6 (and next semester's prevention) |

## Your tasks for Stages 2 and 3

1. **Read the handshake.** Capture on `lo` with Wireshark, filter `tls`. Find Client Hello, the
   server certificate and the client certificate. Compare with the Stage 1 capture: the readings
   are no longer visible.
2. **Read your certificates.** `openssl x509 -in pki/esp32-01.crt -noout -text`. Find the CN,
   the issuer, the validity dates and (in `broker.crt`) the SAN.
3. **Break TLS on purpose.** Change the system clock, point a device at a hostname that is not in
   the SAN, or use a certificate from `--out pki_rogue`. Note each error message.
4. **Study `verifier.py`.** Explain why HMAC is checked before the sequence number
   (test `test_forged_message_cannot_advance_the_counter`).
5. **Add a scenario.** For example `future` (timestamp one hour ahead). Add it to `make_messages`,
   to a test, and check which evidence it produces.
6. **Add a third device.** `make_pki --clients esp32-03` (in a new folder) and `make_keys --devices esp32-03`.
7. **Write down what TLS alone does not stop** and what HMAC adds on top. This is a viva question.

## Known limitations at this stage

- `ts` is whole seconds, so latency shown by `show_data` is only accurate to about 1 second.
  Stage 4 adds a millisecond timestamp for experiments.
- The replay window assumes device and gateway clocks agree within 60 seconds.
  On the real ESP32 this needs NTP.
- HMAC keys are in one JSON file shared by the lab. On the real device each key goes only on its device.
- Rejections are logged as evidence, but nothing scores them or raises an alert yet (Stage 6).
- Malformed JSON and out-of-range values are rejected without evidence, to avoid noise.
