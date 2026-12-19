import io
import os
import time
from contextlib import redirect_stdout
from pathlib import Path
import oracledb
from dotenv import load_dotenv

from src.src_py.generate_prod import generate_prod
from src.src_py.classify_and_mask import classify_columns, mask_and_load
from src.src_py.verify_and_audit import verify_and_audit

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)
DB_DIR = Path(__file__).resolve().parent / "src" / "DB"


def run_sql_file(filename: str):
    """Execute a .sql file (supports normal SQL ';' and PL/SQL '/')."""
    text = (DB_DIR / filename).read_text(encoding="utf-8")
    for key in ("PROD_PASS", "TEST_PASS", "DEV_PASS", "ANALYST_PASS"):
        if f"__{key}__" in text:
            val = os.getenv(key)
            if not val:
                raise ValueError(f"Missing {key} in .env")
            text = text.replace(f"__{key}__", val)

    statements, buf, in_plsql = [], [], False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("--"):
            continue
        if not buf and s.upper().startswith(("CREATE OR REPLACE PROCEDURE", "CREATE OR REPLACE TRIGGER")):
            in_plsql = True
        if in_plsql:
            if s == "/":
                statements.append("\n".join(buf))
                buf, in_plsql = [], False
            else:
                buf.append(line)
        elif s.endswith(";"):
            buf.append(s[:-1])
            statements.append("\n".join(buf))
            buf = []
        else:
            buf.append(line)

    with oracledb.connect(
        user="sys",
        password=os.getenv("ORACLE_PASSWORD"),
        dsn=os.getenv("ORACLE_DSN"),
        mode=oracledb.AUTH_MODE_SYSDBA,
    ) as conn:
        with conn.cursor() as cur:
            for stmt in statements:
                try:
                    cur.execute(stmt)
                except oracledb.DatabaseError as e:
                    code = e.args[0].code
                    if stmt.upper().startswith(("DROP ", "NOAUDIT ")) and code in (942, 1918, 1919, 2380, 4080, 46357, 46358):
                        continue
                    print("FAILED SQL:\n", stmt)
                    raise
    print(f"[SQL] Executed {filename}")


if __name__ == "__main__":
    start = time.perf_counter()

    run_sql_file("01_schemas.sql")
    generate_prod()
    classify_columns()
    mask_and_load()
    run_sql_file("02_security.sql")

    buf = io.StringIO()
    with redirect_stdout(buf):
        verify_and_audit()
        elapsed = time.perf_counter() - start
        print(f"\n--- 8. PIPELINE PERFORMANCE ---")
        print(f"Total end-to-end execution time: {elapsed:.2f} seconds")

    report_text = buf.getvalue()
    print(report_text)
    Path("compliance_report.txt").write_text(report_text, encoding="utf-8")
    print("\n[OK] Saved compliance_report.txt")