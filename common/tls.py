"""TLS helper: one place that turns a paho client into a mutual-TLS client.

The client trusts ONLY our own CA (ca.crt). A broker presenting a certificate from any
other authority is refused. That is the pinning that stops a rogue server certificate.
Each client also presents its own certificate; the broker reads the certificate CN as
the username (see mosquitto/acl.conf).
"""
import os


def cert_paths(pki_dir: str, identity: str):
    """Return (ca_cert, client_cert, client_key) paths for an identity such as 'esp32-01'."""
    return (
        os.path.join(pki_dir, "ca.crt"),
        os.path.join(pki_dir, f"{identity}.crt"),
        os.path.join(pki_dir, f"{identity}.key"),
    )


def enable_tls(client, pki_dir: str, identity: str) -> None:
    ca, crt, key = cert_paths(pki_dir, identity)
    for path in (ca, crt, key):
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"{path} not found. Create certificates first: python -m scripts.make_pki")
    # Hostname/IP of the broker is checked against the broker certificate's SAN.
    client.tls_set(ca_certs=ca, certfile=crt, keyfile=key)
