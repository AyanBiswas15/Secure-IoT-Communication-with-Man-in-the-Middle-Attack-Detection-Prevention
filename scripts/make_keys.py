"""Create the per-device HMAC keys (Stage 3).

    python -m scripts.make_keys                          # esp32-01, esp32-02
    python -m scripts.make_keys --devices esp32-03       # add a device, keep existing keys
    python -m scripts.make_keys --force                  # replace ALL listed keys (key rotation)
"""
import argparse

from common import config
from gateway.auth import keystore


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--devices", nargs="+", default=["esp32-01", "esp32-02"])
    p.add_argument("--file", default=config.load().keys_file)
    p.add_argument("--force", action="store_true")
    a = p.parse_args()
    keys = keystore.generate_keys(a.file, a.devices, force=a.force)
    print(f"{a.file} now has keys for: {', '.join(sorted(keys))}")


if __name__ == "__main__":
    main()
