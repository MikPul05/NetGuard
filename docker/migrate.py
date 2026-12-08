import logging
import os
import sys
import time
from pathlib import Path

import psycopg2

LOCK_ID = 727274
BASELINE = "001_initial"

log = logging.getLogger("netguard.migrate")


def connect(url, attempts=30):
    for i in range(attempts):
        try:
            return psycopg2.connect(url)
        except psycopg2.OperationalError as e:
            if i == attempts - 1:
                raise
            log.info("database not ready (%s), retrying", str(e).strip().splitlines()[0])
            time.sleep(2)


def table_exists(cur, name):
    cur.execute("SELECT to_regclass(%s)", (f"public.{name}",))
    return cur.fetchone()[0] is not None


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    url = os.environ["DATABASE_URL"]
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("MIGRATIONS_DIR", "/migrations"))
    files = sorted(folder.glob("[0-9][0-9][0-9]_*.sql"))
    if not files:
        log.error("no migration files found in %s", folder)
        return 1

    conn = connect(url)
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_lock(%s)", (LOCK_ID,))
        fresh_tracking = not table_exists(cur, "schema_migrations")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version VARCHAR(100) PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        if fresh_tracking and table_exists(cur, "alerts"):
            cur.execute("INSERT INTO schema_migrations (version) VALUES (%s) ON CONFLICT DO NOTHING", (BASELINE,))
            log.info("existing database without migration history: %s marked as applied (baseline)", BASELINE)
        conn.commit()

        cur.execute("SELECT version FROM schema_migrations")
        applied = {row[0] for row in cur.fetchall()}
        pending = [f for f in files if f.stem not in applied]
        if not pending:
            log.info("schema up to date (%d migrations applied)", len(applied))
        for f in pending:
            log.info("applying %s", f.name)
            try:
                cur.execute(f.read_text(encoding="utf-8"))
                cur.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (f.stem,))
                conn.commit()
            except psycopg2.Error as e:
                conn.rollback()
                log.error("migration %s failed and was rolled back: %s", f.name, str(e).strip())
                return 1
            log.info("applied %s", f.name)
        cur.execute("SELECT pg_advisory_unlock(%s)", (LOCK_ID,))
        conn.commit()
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
