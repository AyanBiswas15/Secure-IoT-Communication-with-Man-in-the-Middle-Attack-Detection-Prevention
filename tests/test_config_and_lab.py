import json

from common import config, tls
from lab.send_test_messages import make_messages
from scripts.run_broker import render_conf

KEY = "ab" * 32


def test_defaults_are_stage1(monkeypatch):
    for v in ("MITM_TLS", "MITM_HMAC", "MITM_BROKER_PORT", "MITM_PKI_DIR"):
        monkeypatch.delenv(v, raising=False)
    s = config.load()
    assert (s.tls_enabled, s.hmac_enabled, s.broker_port) == (False, False, 1883)


def test_tls_switch_changes_default_port(monkeypatch):
    monkeypatch.setenv("MITM_TLS", "1")
    monkeypatch.delenv("MITM_BROKER_PORT", raising=False)
    s = config.load()
    assert s.tls_enabled and s.broker_port == 8883


def test_cert_paths():
    assert tls.cert_paths("pki", "esp32-01") == ("pki/ca.crt", "pki/esp32-01.crt", "pki/esp32-01.key")


def test_stage2_conf_requires_certificates_and_acl():
    conf = render_conf(2, "pki", 8883)
    for line in ("require_certificate true", "use_identity_as_username true",
                 "allow_anonymous false", "listener 8883 127.0.0.1"):
        assert line in conf
    assert "acl_file" in conf and "allow_anonymous true" not in conf


def test_stage1_conf_is_plain():
    conf = render_conf(1, "pki", 1883)
    assert "allow_anonymous true" in conf and "cafile" not in conf


def test_lab_scenarios_build_expected_payloads():
    ok = make_messages("ok", "esp32-01", 3, KEY, 1_800_000_000)
    assert len(ok) == 1 and "hmac" in json.loads(ok[0])
    rep = make_messages("replay", "esp32-01", 3, KEY, 1_800_000_000)
    assert len(rep) == 2 and rep[0] == rep[1]
    assert json.loads(make_messages("tamper", "esp32-01", 3, KEY, 1)[0])["data"]["temp_c"] == 35.0
    assert "hmac" not in json.loads(make_messages("nohmac", "esp32-01", 3, KEY, 1)[0])
    assert json.loads(make_messages("stale", "esp32-01", 3, KEY, 10_000)[0])["ts"] == 10_000 - 3600
