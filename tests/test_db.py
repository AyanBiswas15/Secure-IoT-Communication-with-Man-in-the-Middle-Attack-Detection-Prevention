from gateway.db import database

EXPECTED = {"devices", "telemetry", "rejected", "packets", "evidence", "incidents", "experiments"}


def test_schema_creates_all_tables():
    conn = database.connect(":memory:")
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert EXPECTED <= names


def test_schema_is_idempotent(tmp_path):
    path = str(tmp_path / "g.db")
    database.connect(path).close()
    database.connect(path).close()      # second open must not fail
