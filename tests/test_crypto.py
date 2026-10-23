from common import crypto, protocol

KEY = "ab" * 32


def test_sign_is_deterministic_and_hex():
    t = crypto.sign(KEY, "hello")
    assert t == crypto.sign(KEY, "hello") and len(t) == 64
    int(t, 16)


def test_verify_accepts_correct_and_rejects_wrong():
    t = crypto.sign(KEY, "hello")
    assert crypto.verify(KEY, "hello", t)
    assert not crypto.verify(KEY, "hello!", t)                 # message changed
    assert not crypto.verify("cd" * 32, "hello", t)            # different key
    assert not crypto.verify(KEY, "hello", t[:-1] + ("0" if t[-1] != "0" else "1"))


def test_verify_handles_garbage_tags():
    for bad in (None, 123, "", "not hex at all", "é" * 64):
        assert not crypto.verify(KEY, "hello", bad)


def test_sign_message_adds_hmac_and_covers_values():
    m = protocol.build_message("esp32-01", 7, 1767312000, 28.0, 60.0)
    s = protocol.sign_message(m, KEY)
    assert "hmac" not in m and "hmac" in s                     # original untouched
    s["data"]["temp_c"] = 29.0
    text = protocol.canonical_string("esp32-01", 7, 1767312000, 29.0, 60.0)
    assert not crypto.verify(KEY, text, s["hmac"])             # editing the value breaks the tag
