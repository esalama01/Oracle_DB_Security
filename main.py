import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import oracledb
from dotenv import load_dotenv

from src.src_py.generate_prod import generate_prod
from src.src_py.classify_and_mask import classify_columns, mask_and_load
from src.src_py.verify_and_audit import verify_and_audit

load_dotenv()
DB_DIR = Path("src/DB")


def run_sql_file(filename: str):
    """Execute a .sql file (supports normal SQL ';' and PL/SQL '/')."""
    text = (DB_DIR / filename).read_text(encoding="utf-8")
    for key in ("PROD_PASS", "TEST_PASS", "DEV_PASS", "ANALYST_PASS"):
        text = text.replace(f"__{key}__", os.getenv(key, ""))
    statements, buf, in_plsql = [], [], False

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("--"):
            continue
        if not buf and s.upper().startswith("CREATE OR REPLACE PROCEDURE"):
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
                    if stmt.upper().startswith(("DROP ", "NOAUDIT ")) and code in (1918, 1919, 2380, 46357, 46358):
                        continue
                    print("FAILED SQL:\n", stmt)
                    raise
    print(f"[SQL] Executed {filename}")


if __name__ == "__main__":
    run_sql_file("01_schemas.sql")
    generate_prod()
    classify_columns()
    mask_and_load()
    run_sql_file("02_security.sql")

    buf = io.StringIO()
    with redirect_stdout(buf):
        verify_and_audit()

    report_text = buf.getvalue()
    print(report_text)
    Path("compliance_report.txt").write_text(report_text, encoding="utf-8")
    print("\n[OK] Saved compliance_report.txt")