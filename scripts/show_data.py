"""Print the latest stored telemetry and rejected messages.

    python -m scripts.show_data            # last 10 rows of each
    python -m scripts.show_data --limit 25
"""
import argparse
import datetime

from common import config
from gateway.db import database


def fmt(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int, default=10)
    a = p.parse_args()
    conn = database.connect(config.load().db_path)

    total = conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
    print(f"== telemetry (latest {a.limit} of {total}) ==")
    rows = conn.execute(
        "SELECT * FROM telemetry ORDER BY id DESC LIMIT ?", (a.limit,)).fetchall()
    for r in reversed(rows):
        lat_ms = (r["recv_ts"] - r["ts"]) * 1000
        print(f'{fmt(r["recv_ts"])}  {r["device_id"]:<10} seq={r["seq"]:<5} '
              f'temp={r["temp_c"]:<5} hum={r["humidity"]:<5} verified={r["verified"]}  (~{lat_ms:.0f} ms)')

    bad = conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0]
    print(f"\n== rejected (latest {a.limit} of {bad}) ==")
    for r in conn.execute("SELECT * FROM rejected ORDER BY id DESC LIMIT ?", (a.limit,)).fetchall():
        print(f'{fmt(r["recv_ts"])}  {r["topic"]}  -> {r["reason"]}')


if __name__ == "__main__":
    main()
