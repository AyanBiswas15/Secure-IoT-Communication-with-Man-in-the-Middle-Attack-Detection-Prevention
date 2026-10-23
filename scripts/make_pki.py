"""Create your own Certificate Authority (CA) and certificates for the lab.

    python -m scripts.make_pki                                   # CA + broker + esp32-01, esp32-02, gateway-ingest
    python -m scripts.make_pki --clients esp32-01 esp32-03       # choose the client identities
    python -m scripts.make_pki --out pki_rogue --clients rogue   # a second, untrusted CA (for tests)

Files written to the output folder (default pki/, which is git-ignored):
    ca.crt / ca.key         the authority. ca.key signs certificates, so guard it.
    broker.crt / .key       the Mosquitto server identity (valid for localhost and 127.0.0.1)
    <identity>.crt / .key   one pair per client. The CN (Common Name) IS the identity, and the
                            broker uses it as the MQTT username (ACL rules refer to it).

Uses EC P-256 keys: small and fast, which suits the ESP32 later.
Requires the openssl command-line tool.
"""
import argparse
import os
import subprocess
import tempfile

DEFAULT_CLIENTS = ["esp32-01", "esp32-02", "gateway-ingest"]


def _run(cmd):
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except FileNotFoundError:
        raise SystemExit("openssl not found. Install it: sudo apt install openssl")
    except subprocess.CalledProcessError as e:
        raise SystemExit(f"openssl failed:\n{e.stderr}")


def _genkey(path):
    _run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path])
    os.chmod(path, 0o600)


def make_ca(out, days, cn="IoT-Lab-CA"):
    key, crt = os.path.join(out, "ca.key"), os.path.join(out, "ca.crt")
    _genkey(key)
    _run(["openssl", "req", "-x509", "-new", "-key", key, "-sha256", "-days", str(days),
          "-subj", f"/CN={cn}",
          "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign",
          "-out", crt])


def make_leaf(out, name, days, usage, san=None):
    """Create <name>.key and <name>.crt signed by the CA in `out`.
    usage: 'serverAuth' for the broker, 'clientAuth' for devices/services."""
    key, csr, crt = (os.path.join(out, f"{name}.{e}") for e in ("key", "csr", "crt"))
    _genkey(key)
    _run(["openssl", "req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr])
    lines = ["basicConstraints=CA:FALSE", f"extendedKeyUsage={usage}",
             "keyUsage=critical,digitalSignature"]
    if san:
        lines.append(f"subjectAltName={san}")
    with tempfile.NamedTemporaryFile("w", suffix=".ext", delete=False) as f:
        f.write("\n".join(lines) + "\n")
        ext = f.name
    try:
        _run(["openssl", "x509", "-req", "-in", csr,
              "-CA", os.path.join(out, "ca.crt"), "-CAkey", os.path.join(out, "ca.key"),
              "-CAcreateserial", "-out", crt, "-days", str(days), "-sha256", "-extfile", ext])
    finally:
        os.unlink(ext)
        os.unlink(csr)


def build(out, clients, days=365, broker_ips=("127.0.0.1",), broker_dns=("localhost",)):
    os.makedirs(out, exist_ok=True)
    make_ca(out, days)
    san = ",".join([f"DNS:{d}" for d in broker_dns] + [f"IP:{i}" for i in broker_ips])
    make_leaf(out, "broker", days, "serverAuth", san=san)
    for c in clients:
        make_leaf(out, c, days, "clientAuth")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default="pki")
    p.add_argument("--clients", nargs="+", default=DEFAULT_CLIENTS)
    p.add_argument("--days", type=int, default=365)
    p.add_argument("--broker-ip", nargs="+", default=["127.0.0.1"],
                   help="extra IPs the broker certificate must be valid for (e.g. the gateway VM address)")
    a = p.parse_args()
    if os.path.exists(os.path.join(a.out, "ca.key")):
        raise SystemExit(f"{a.out}/ca.key already exists. Delete the folder first if you want to start over.")
    build(a.out, a.clients, a.days, tuple(a.broker_ip))
    print(f"Created CA, broker and {len(a.clients)} client certificates in {a.out}/")
    print("Keep ca.key private. Never commit this folder.")


if __name__ == "__main__":
    main()
