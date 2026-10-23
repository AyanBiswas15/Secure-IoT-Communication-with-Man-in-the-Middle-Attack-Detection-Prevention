"""Write a Mosquitto config with absolute paths, then start the broker.

    python -m scripts.run_broker --stage 1        # plain, anonymous MQTT on port 1883
    python -m scripts.run_broker --stage 2        # TLS + client certificates + ACLs on port 8883
    python -m scripts.run_broker --stage 2 --bind 0.0.0.0     # reachable from other VMs/devices
"""
import argparse
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def render_conf(stage, pki_dir, port, bind="127.0.0.1"):
    pki = os.path.abspath(pki_dir)
    acl = os.path.join(ROOT, "mosquitto", "acl.conf")
    lines = ["persistence false"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        lines.append("user root")        # only matters if you run as root (e.g. in a container)
    lines.append(f"listener {port} {bind}")
    if stage == 1:
        lines.append("allow_anonymous true")
    else:
        lines += [
            f"cafile {pki}/ca.crt",
            f"certfile {pki}/broker.crt",
            f"keyfile {pki}/broker.key",
            "require_certificate true",       # no client certificate, no connection
            "use_identity_as_username true",  # certificate CN becomes the MQTT username
            "allow_anonymous false",
            f"acl_file {acl}",
        ]
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--stage", type=int, choices=(1, 2), default=2)
    p.add_argument("--pki", default="pki")
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--bind", default="127.0.0.1")
    a = p.parse_args()
    port = a.port or (1883 if a.stage == 1 else 8883)
    os.makedirs("data", exist_ok=True)
    conf_path = os.path.join("data", f"mosquitto-stage{a.stage}.conf")
    with open(conf_path, "w", encoding="utf-8") as f:
        f.write(render_conf(a.stage, a.pki, port, a.bind))
    print(f"Starting Mosquitto with {conf_path} (port {port}). Ctrl+C to stop.")
    subprocess.run(["mosquitto", "-c", conf_path])


if __name__ == "__main__":
    main()
