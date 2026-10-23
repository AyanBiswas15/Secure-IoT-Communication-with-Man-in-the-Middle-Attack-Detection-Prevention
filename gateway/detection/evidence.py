"""Evidence = one small, timestamped observation that something looks wrong.

Detectors (and the verifier) call emit(). Stage 6's scoring engine reads these rows and
combines them into a risk score. Nothing is blocked here: detection only.

Detector codes used so far:
    D5_AUTH       unknown device, auth problems
    D6_INTEGRITY  HMAC missing or wrong (message altered or forged)
    D7_REPLAY     old timestamp or repeated/decreasing sequence number
"""
import time


def emit(conn, detector: str, device_id: str, severity: float, details: str = "", ts=None) -> int:
    ts = time.time() if ts is None else ts
    cur = conn.execute(
        "INSERT INTO evidence(ts, device_id, detector, severity, details) VALUES (?,?,?,?,?)",
        (ts, device_id, detector, severity, details))
    conn.commit()
    return cur.lastrowid
