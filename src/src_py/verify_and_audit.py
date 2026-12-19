import os
from collections import Counter
from pathlib import Path
import oracledb
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env", override=True)


def _test_query(user, pwd, sql, should_work):
    dsn = os.getenv("ORACLE_DSN")
    try:
        with oracledb.connect(user=user, password=pwd, dsn=dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                if sql.strip().upper().startswith("SELECT"):
                    cur.fetchone()
                conn.rollback()
        status = "PASS" if should_work else "FAIL"
        return status, "ALLOWED"
    except oracledb.DatabaseError as e:
        code = e.args[0].code
        status = "PASS" if not should_work else "FAIL"
        return status, f"BLOCKED (ORA-{code:05d})"


def verify_and_audit():
    dsn = os.getenv("ORACLE_DSN")

    with oracledb.connect(user="ins_prod", password=os.getenv("PROD_PASS"), dsn=dsn) as prod, \
         oracledb.connect(user="ins_test", password=os.getenv("TEST_PASS"), dsn=dsn) as test:

        p_cur, t_cur = prod.cursor(), test.cursor()

        # 1. Relational Integrity + PL/SQL Constraint Check
        print("\n--- 1. INTEGRITY CHECK ---")
        for tbl in ("CUSTOMERS", "POLICIES", "CLAIMS"):
            p_cur.execute(f"SELECT COUNT(*) FROM {tbl}")
            t_cur.execute(f"SELECT COUNT(*) FROM {tbl}")
            p_cnt, t_cnt = p_cur.fetchone()[0], t_cur.fetchone()[0]
            print(f"[{'PASS' if p_cnt == t_cnt else 'FAIL'}] {tbl}: INS_PROD={p_cnt}, INS_TEST={t_cnt}")

        broken = t_cur.var(oracledb.NUMBER)
        t_cur.callproc("check_constraints", [broken])
        print(f"[{'PASS' if broken.getvalue() == 0 else 'FAIL'}] PL/SQL check_constraints -> broken={int(broken.getvalue())}")

        # 2. Zero PII Leakage Check
        print("\n--- 2. ZERO PII LEAKAGE CHECK ---")
        for col in ("cin", "email", "phone"):
            p_cur.execute(f"SELECT {col} FROM customers")
            t_cur.execute(f"SELECT {col} FROM customers")
            overlap = len({r[0] for r in p_cur.fetchall()} & {r[0] for r in t_cur.fetchall()})
            print(f"[{'PASS' if overlap == 0 else 'FAIL'}] {col.upper()} overlap = {overlap}")

        # 3. Statistical Utility Check (Average Claim Amount)
        p_cur.execute("SELECT AVG(claim_amount) FROM claims")
        t_cur.execute("SELECT AVG(claim_amount) FROM claims")
        p_avg, t_avg = p_cur.fetchone()[0], t_cur.fetchone()[0]
        drift = abs(t_avg - p_avg) / p_avg * 100
        print("\n--- 3. DATA UTILITY CHECK ---")
        print(f"[{'PASS' if drift < 2 else 'FAIL'}] Avg Claim Amount: Prod={p_avg:.2f} | Test={t_avg:.2f} | Drift={drift:.2f}%")

        # 4. Residual Disclosure Risk (k-Anonymity on DOB + CITY + GENDER)
        p_cur.execute("SELECT dob, city, gender FROM customers")
        prod_groups = Counter(p_cur.fetchall())
        t_cur.execute("SELECT dob, city, gender FROM customers")
        test_groups = Counter(t_cur.fetchall())

        prod_unique = sum(1 for c in prod_groups.values() if c == 1)
        test_unique = sum(1 for c in test_groups.values() if c == 1)
        print("\n--- 4. RESIDUAL RISK (k-ANONYMITY) ---")
        print(f"Before masking (INS_PROD): min k = {min(prod_groups.values())} | unique customers (k=1) = {prod_unique}/300")
        print(f"After  masking (INS_TEST): min k = {min(test_groups.values())} | unique customers (k=1) = {test_unique}/300")

    # 5. RBAC & Unauthorized Access Tests
    print("\n--- 5. RBAC & UNAUTHORIZED ACCESS TESTS ---")
    tests = [
        ("dev_user reads INS_TEST.CUSTOMERS",     "dev_user",     os.getenv("DEV_PASS"),     "SELECT COUNT(*) FROM ins_test.customers", True),
        ("dev_user reads INS_PROD.CUSTOMERS",     "dev_user",     os.getenv("DEV_PASS"),     "SELECT COUNT(*) FROM ins_prod.customers", False),
        ("dev_user deletes INS_TEST.CUSTOMERS",   "dev_user",     os.getenv("DEV_PASS"),     "DELETE FROM ins_test.customers WHERE customer_id=1", False),
        ("analyst_user reads V_CLAIMS_SUMMARY",   "analyst_user", os.getenv("ANALYST_PASS"), "SELECT COUNT(*) FROM ins_test.v_claims_summary", True),
        ("analyst_user reads INS_TEST.CUSTOMERS", "analyst_user", os.getenv("ANALYST_PASS"), "SELECT COUNT(*) FROM ins_test.customers", False),
        ("dev_user wrong password login",         "dev_user",     "WrongPass!",              "SELECT 1 FROM dual", False),
    ]
    for label, user, pwd, sql, should_work in tests:
        status, result = _test_query(user, pwd, sql, should_work)
        print(f"[{status}] {label:<40} -> {result}")

    # 6 & 7. Data Dictionary Role Audit + Oracle Security Audit Log
    with oracledb.connect(
        user="sys",
        password=os.getenv("ORACLE_PASSWORD"),
        dsn=dsn,
        mode=oracledb.AUTH_MODE_SYSDBA,
    ) as conn:
        with conn.cursor() as cur:
            print("\n--- 6. DATA DICTIONARY AUDIT (DBA_ROLE_PRIVS) ---")
            cur.execute("""
                SELECT grantee, granted_role FROM dba_role_privs
                WHERE grantee IN ('DEV_USER', 'ANALYST_USER')
            """)
            for grantee, role in cur.fetchall():
                print(f"User {grantee:<14} -> Role {role}")

            print("\n--- 7. ORACLE AUDIT TRAIL (FAILED ATTEMPTS) ---")
            cur.execute("""
                SELECT TO_CHAR(event_time, 'HH24:MI:SS'), db_user, error_code, SUBSTR(sql_text, 1, 70)
                FROM ins_prod.security_audit_log
                ORDER BY event_time DESC
                FETCH FIRST 10 ROWS ONLY
            """)
            rows = cur.fetchall()
            if not rows:
                print("No failed audit records found yet.")
            for event_time, usr, code, sql_txt in rows:
                print(f"[{event_time}] User={usr:<12} | ORA-{int(code):05d} | {sql_txt}")


if __name__ == "__main__":
    verify_and_audit()