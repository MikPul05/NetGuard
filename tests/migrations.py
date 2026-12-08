import sys

from common import ROOT, Report, compose, log, stack_up

MIGRATIONS = sorted(p.stem for p in (ROOT / "backend" / "migrations").glob("[0-9][0-9][0-9]_*.sql"))
OLD_SCHEMA = """
CREATE TABLE flows (id SERIAL PRIMARY KEY, start_time_unix_us BIGINT NOT NULL, duration_us BIGINT,
    source_ip VARCHAR(45) NOT NULL, destination_ip VARCHAR(45) NOT NULL, source_port INTEGER,
    destination_port INTEGER, protocol INTEGER NOT NULL, packet_count INTEGER NOT NULL,
    byte_count BIGINT NOT NULL, tcp_flags JSONB, input_file VARCHAR(255));
CREATE TABLE alerts (id SERIAL PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL, source_ip VARCHAR(45) NOT NULL, destination_ip VARCHAR(45) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP);
INSERT INTO flows (start_time_unix_us, source_ip, destination_ip, protocol, packet_count, byte_count)
    VALUES (1, '10.0.0.1', '10.0.0.2', 6, 1, 60);
INSERT INTO alerts (timestamp, type, severity, source_ip, destination_ip)
    VALUES (now(), 'PORT_SCAN', 'HIGH', '10.0.0.1', '10.0.0.2');
"""


def admin_sql(sql, db=None):
    target = f'-d "{db}"' if db else '-d "$POSTGRES_DB"'
    return compose("exec", "-T", "db", "sh", "-c",
                   f'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" {target} -tA -c "$1"', "_", sql, check=False)


def db_url(db):
    res = compose("exec", "-T", "db", "sh", "-c", 'echo "$POSTGRES_USER:$POSTGRES_PASSWORD"')
    user_pw = res.stdout.strip()
    return f"postgresql://{user_pw}@db:5432/{db}"


def migrate(db):
    res = compose("run", "--rm", "-T", "--no-deps", "-e", f"DATABASE_URL={db_url(db)}", "migrate", check=False)
    return res.returncode, res.stdout + res.stderr


def query(db, sql):
    return admin_sql(sql, db).stdout.strip()


def recreate(db):
    admin_sql(f'DROP DATABASE IF EXISTS "{db}"')
    admin_sql(f'CREATE DATABASE "{db}"')


def main():
    report = Report("migrations", "NetGuard - Database migration tests")
    stack_up()
    fresh, old = "netguard_migtest_fresh", "netguard_migtest_old"
    try:
        recreate(fresh)
        rc, out = migrate(fresh)
        versions = query(fresh, "SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations")
        cols = query(fresh, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'flows' "
                            "AND column_name IN ('vlan_ids', 'icmpv6')")
        report.add("MIG-01", "Empty database gets the full schema", "migrate on a new empty database",
                   f"exit 0, all migrations applied: {','.join(MIGRATIONS)}",
                   f"exit={rc}, applied={versions}, new flow columns={cols}",
                   rc == 0 and versions == ",".join(MIGRATIONS) and cols == "2")

        rc, out = migrate(fresh)
        report.add("MIG-02", "Second run changes nothing", "migrate again on the same database",
                   "exit 0, 'schema up to date'", f"exit={rc}, up to date={'schema up to date' in out}",
                   rc == 0 and "schema up to date" in out)

        recreate(old)
        admin_sql(OLD_SCHEMA, old)
        rc, out = migrate(old)
        versions = query(old, "SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations")
        cols = query(old, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'flows' "
                          "AND column_name IN ('vlan_ids', 'icmpv6')")
        rows = query(old, "SELECT (SELECT count(*) FROM flows) || '/' || (SELECT count(*) FROM alerts)")
        report.add("MIG-03", "Existing database is upgraded without data loss",
                   "database created by the old init.sql (no migration history, 1 flow, 1 alert)",
                   "baseline recorded, later migrations applied, rows kept (1/1)",
                   f"exit={rc}, baseline={'baseline' in out}, applied={versions}, new columns={cols}, rows={rows}",
                   rc == 0 and "baseline" in out and versions == ",".join(MIGRATIONS) and cols == "2" and rows == "1/1")

        admin_sql("CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(100) PRIMARY KEY, "
                  "applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())", fresh)
        broken = ROOT / "backend" / "migrations" / "999_broken_test.sql"
        broken.write_text("CREATE TABLE should_not_exist (id INT);\nSELECT * FROM table_that_does_not_exist;\n")
        try:
            rc, out = migrate(fresh)
        finally:
            broken.unlink()
        leftover = query(fresh, "SELECT to_regclass('public.should_not_exist') IS NOT NULL")
        recorded = query(fresh, "SELECT count(*) FROM schema_migrations WHERE version = '999_broken_test'")
        report.add("MIG-04", "Failing migration is rolled back and stops startup",
                   "migration file with an SQL error", "non-zero exit, no partial changes, not recorded",
                   f"exit={rc}, partial table left={leftover}, recorded={recorded}",
                   rc != 0 and leftover == "f" and recorded == "0")

        main_versions = query(None, "SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations")
        report.add("MIG-05", "Platform database is at the latest version", "schema_migrations of the running stack",
                   ",".join(MIGRATIONS), main_versions, main_versions == ",".join(MIGRATIONS))
    finally:
        for db in (fresh, old):
            admin_sql(f'DROP DATABASE IF EXISTS "{db}"')
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
