"""Stage 3: decide whether a message really comes from the device it claims to come from,
was not altered, and is not an old message being sent again.

Checks, in this order (the order matters, see comments):
    1. device is known and has a key                 -> else D5_AUTH
    2. message carries an HMAC                       -> else D6_INTEGRITY
    3. HMAC is correct                               -> else D6_INTEGRITY
    4. timestamp is close to the gateway's clock     -> else D7_REPLAY
    5. sequence number is higher than the last one   -> else D7_REPLAY

State (last accepted seq) is only updated after ALL checks pass. HMAC is checked before
the sequence number, so a forged message can never push the counter forward.
"""
import time
from dataclasses import dataclass
from typing import Optional

from common import crypto
from common.protocol import canonical_string


@dataclass(frozen=True)
class Verdict:
    ok: bool
    detector: Optional[str] = None     # which detector code applies when ok is False
    severity: float = 0.0              # 0..1, used by the scoring engine later
    reason: str = "ok"


class Verifier:
    def __init__(self, keys: dict, window_s: int = 60):
        self.keys = dict(keys)
        self.window_s = window_s
        self.last_seq = {}             # device_id -> highest accepted seq

    def load_last_seq(self, conn) -> None:
        """After a gateway restart, continue from what was already accepted."""
        rows = conn.execute(
            "SELECT device_id, MAX(seq) FROM telemetry WHERE verified=1 GROUP BY device_id")
        for device_id, seq in rows:
            self.last_seq[device_id] = seq

    def check(self, t, now: Optional[float] = None) -> Verdict:
        now = time.time() if now is None else now

        key = self.keys.get(t.device_id)
        if key is None:
            return Verdict(False, "D5_AUTH", 1.0, "unknown device (no key)")

        if not t.hmac:
            return Verdict(False, "D6_INTEGRITY", 0.8, "hmac missing")

        text = canonical_string(t.device_id, t.seq, t.ts, t.temp_c, t.humidity)
        if not crypto.verify(key, text, t.hmac):
            return Verdict(False, "D6_INTEGRITY", 1.0, "hmac mismatch")

        if abs(now - t.ts) > self.window_s:
            return Verdict(False, "D7_REPLAY", 0.8, "timestamp outside window")

        if t.seq <= self.last_seq.get(t.device_id, -1):
            return Verdict(False, "D7_REPLAY", 1.0, "seq not increasing (replay?)")

        self.last_seq[t.device_id] = t.seq
        return Verdict(True)
