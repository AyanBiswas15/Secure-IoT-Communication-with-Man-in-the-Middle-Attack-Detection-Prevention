"""Central settings. Every value can be overridden with an environment variable,
so the same code runs on a laptop/VM now and on the Raspberry Pi later.

Stage switches (set the same values in every terminal):
    MITM_TLS=1     use TLS with client certificates (Stage 2)
    MITM_HMAC=1    sign and verify messages with HMAC (Stage 3)
"""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    broker_host: str = "127.0.0.1"
    broker_port: int = 1883            # becomes 8883 when MITM_TLS=1
    db_path: str = "data/gateway.db"
    telemetry_topic_filter: str = "iot/+/telemetry"
    # Stage 2
    tls_enabled: bool = False
    pki_dir: str = "pki"
    # Stage 3
    hmac_enabled: bool = False
    keys_file: str = "pki/device_keys.json"
    replay_window_s: int = 60          # max allowed difference between device clock and gateway clock
    # Sanity range for the temperature sensor (DHT22 spec range).
    temp_min_c: float = -40.0
    temp_max_c: float = 80.0
    humidity_min: float = 0.0
    humidity_max: float = 100.0


def _flag(name: str) -> bool:
    return os.getenv(name, "0").strip().lower() in ("1", "true", "yes", "on")


def load() -> Settings:
    d = Settings()
    tls = _flag("MITM_TLS")
    pki_dir = os.getenv("MITM_PKI_DIR", d.pki_dir)
    return Settings(
        broker_host=os.getenv("MITM_BROKER_HOST", d.broker_host),
        broker_port=int(os.getenv("MITM_BROKER_PORT", 8883 if tls else 1883)),
        db_path=os.getenv("MITM_DB_PATH", d.db_path),
        telemetry_topic_filter=os.getenv("MITM_TOPIC_FILTER", d.telemetry_topic_filter),
        tls_enabled=tls,
        pki_dir=pki_dir,
        hmac_enabled=_flag("MITM_HMAC"),
        keys_file=os.getenv("MITM_KEYS_FILE", os.path.join(pki_dir, "device_keys.json")),
        replay_window_s=int(os.getenv("MITM_REPLAY_WINDOW", d.replay_window_s)),
    )
