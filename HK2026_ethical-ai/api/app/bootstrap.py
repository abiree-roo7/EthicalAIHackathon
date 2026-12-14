"""Initialize restored volumes and give Grafana a narrowly scoped SQL account."""
import os
import time
from pathlib import Path

import psycopg
from psycopg import sql

from . import init_storage

ROLE = "hk_dashboard_reader"


def prepare_database(conn, migrations: Path, password: str):
    # Timescale runs the migrations on first boot. Upgrade a volume created with
    # the original starter or the team's first version without deleting its data.
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(202603)")
        if not conn.execute("SELECT to_regclass('public.evidence_index')").fetchone()[0]:
            conn.execute((migrations / "002_application.sql").read_text(encoding="utf-8"))
        conn.execute((migrations / "003_defer_custody_references.sql").read_text(encoding="utf-8"))

        if not password or conn.info.user == ROLE:
            raise RuntimeError("Configure a dedicated dashboard login, separate from the database owner")
        existing = conn.execute(
            "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls "
            "FROM pg_roles WHERE rolname=%s", (ROLE,)
        ).fetchone()
        if existing and existing[0]:
            raise RuntimeError("Reserved dashboard login already has privileged permissions")
        if not existing:
            conn.execute("CREATE ROLE hk_dashboard_reader LOGIN NOINHERIT")
        # Send a SCRAM verifier to PostgreSQL, keeping the password out of SQL text.
        verifier = conn.pgconn.encrypt_password(password.encode(), ROLE.encode(), b"scram-sha-256")
        conn.execute(sql.SQL("ALTER ROLE hk_dashboard_reader PASSWORD {}").format(sql.Literal(verifier.decode())))
        conn.execute("ALTER ROLE hk_dashboard_reader SET default_transaction_read_only = on")
        conn.execute("ALTER ROLE hk_dashboard_reader SET statement_timeout = '5s'")
        conn.execute("GRANT USAGE ON SCHEMA public TO hk_dashboard_reader")
        conn.execute("""GRANT SELECT (seq, batch_id, source_module, received_at, event_count, merkle_root,
                     previous_hash, current_hash, key_fingerprint, integrity_status)
                     ON custody TO hk_dashboard_reader""")
        conn.execute("""GRANT SELECT (seq, at, action, role, case_id, reason, result, current_hash, previous_hash)
                     ON audit_log TO hk_dashboard_reader""")
        conn.execute("GRANT SELECT ON integrity_incidents, rejections TO hk_dashboard_reader")


def main():
    init_storage.main()
    deadline = time.monotonic() + 120
    while True:
        try:
            with psycopg.connect(host="hot", dbname=os.environ["HK_DB_NAME"], user=os.environ["HK_DB_USER"],
                                 password=os.environ["HK_DB_PASSWORD"], connect_timeout=4) as conn:
                prepare_database(conn, Path(__file__).resolve().parent, os.environ["HK_GRAFANA_ADMIN_PASSWORD"])
            return
        except psycopg.OperationalError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)


if __name__ == "__main__":
    main()
