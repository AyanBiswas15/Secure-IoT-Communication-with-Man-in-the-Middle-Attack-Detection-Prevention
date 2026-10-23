"""Fixtures for tests that start a real Mosquitto broker. Skipped if mosquitto or openssl is missing."""
import shutil
import socket
import subprocess
import time

import paho.mqtt.client as mqtt
import pytest

from common import tls
from scripts import make_pki
from scripts.run_broker import render_conf

pytestmark = pytest.mark.skipif(
    not (shutil.which("mosquitto") and shutil.which("openssl")),
    reason="mosquitto and openssl are required for integration tests")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


class Broker:
    def __init__(self, pki_dir, tmp_path, name):
        self.port = free_port()
        self.pki_dir = str(pki_dir)
        conf = tmp_path / f"{name}.conf"
        conf.write_text(render_conf(2, self.pki_dir, self.port))
        self.proc = subprocess.Popen(["mosquitto", "-c", str(conf)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert wait_until(self._up), "broker did not start"

    def _up(self):
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
            return True
        except OSError:
            return False

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    make_pki.build(str(d), ["esp32-01", "esp32-02", "gateway-ingest"], days=30)
    return d


@pytest.fixture(scope="module")
def rogue_pki(tmp_path_factory):
    """A completely separate CA that our clients do NOT trust."""
    d = tmp_path_factory.mktemp("rogue")
    make_pki.build(str(d), ["esp32-01"], days=30)
    return d


@pytest.fixture(scope="module")
def broker(pki, tmp_path_factory):
    b = Broker(pki, tmp_path_factory.mktemp("conf"), "real")
    yield b
    b.stop()


@pytest.fixture(scope="module")
def rogue_broker(rogue_pki, tmp_path_factory):
    b = Broker(rogue_pki, tmp_path_factory.mktemp("conf"), "rogue")
    yield b
    b.stop()


class Session:
    """A paho client plus a record of whether it connected and what it received."""
    def __init__(self, port, identity, trust_dir, cert_dir=None, use_cert=True, client_id=None):
        self.connected = False
        self.refused = None
        self.received = []
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id or identity)
        ca = f"{trust_dir}/ca.crt"
        if use_cert:
            cdir = cert_dir or trust_dir
            self.client.tls_set(ca_certs=ca, certfile=f"{cdir}/{identity}.crt", keyfile=f"{cdir}/{identity}.key")
        else:
            self.client.tls_set(ca_certs=ca)
        self.client.on_connect = self._on_connect
        self.client.on_message = lambda c, u, m: self.received.append((m.topic, m.payload))
        self.port = port

    def _on_connect(self, client, userdata, flags, rc, props):
        if rc.is_failure:
            self.refused = str(rc)
        else:
            self.connected = True

    def start(self, wait=3.0):
        try:
            self.client.connect("127.0.0.1", self.port)
        except Exception as e:                  # TLS errors surface here when the server is refused
            self.refused = repr(e)
            return False
        self.client.loop_start()
        wait_until(lambda: self.connected or self.refused, wait)
        return self.connected

    def stop(self):
        self.client.loop_stop()
        try:
            self.client.disconnect()
        except Exception:
            pass
