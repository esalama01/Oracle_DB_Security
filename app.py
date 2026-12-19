import io
import os
from contextlib import redirect_stdout
import oracledb
import streamlit as st
from dotenv import load_dotenv

from main import run_sql_file
from src.src_py.generate_prod import generate_prod
from src.src_py.classify_and_mask import classify_columns, mask_and_load
from src.src_py.verify_and_audit import verify_and_audit

load_dotenv()
DSN = os.getenv("ORACLE_DSN")

st.set_page_config(page_title="Project 19 — Oracle Data Security", layout="wide")
st.title("Project 19 — Oracle Sensitive Data Protection & Compliance")


def fetch_table(user: str, password: str, sql: str):
    """Run a SELECT query and return rows as a list of dicts for Streamlit."""
    with oracledb.connect(user=user, password=password, dsn=DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


tab1, tab2, tab3, tab4 = st.tabs([
    "1. Run Pipeline",
    "2. Before vs. After Masking",
    "3. Live RBAC Tester",
    "4. Compliance & Risk Audit",
])

# --- TAB 1: Run your existing pipeline with one click ---
with tab1:
    st.subheader("End-to-End Privacy Pipeline")
    st.write("Creates `INS_PROD` & `INS_TEST`, loads synthetic data, classifies & masks columns, and applies Oracle RBAC.")

    if st.button("Run Full Pipeline", type="primary"):
        buf = io.StringIO()
        with st.spinner("Running Oracle SQL & Python pipeline..."):
            with redirect_stdout(buf):
                run_sql_file("01_schemas.sql")
                generate_prod()
                classify_columns()
                mask_and_load()
                run_sql_file("02_security.sql")
        st.success("Pipeline completed successfully.")
        st.code(buf.getvalue(), language="text")

# --- TAB 2: Side-by-side synthetic source vs. masked target ---
with tab2:
    st.subheader("Masking Comparison (Synthetic Source vs. Masked Test DB)")
    table = st.selectbox("Select Table", ["CUSTOMERS", "POLICIES", "CLAIMS"])
    limit = st.slider("Rows to preview", 5, 25, 10)

    col1, col2 = st.columns(2)
    try:
        query = f"SELECT * FROM {table} FETCH FIRST {limit} ROWS ONLY"
        with col1:
            st.markdown("**`INS_PROD` (Synthetic Source)**")
            st.dataframe(fetch_table("ins_prod", os.getenv("PROD_PASS"), query), use_container_width=True)
        with col2:
            st.markdown("**`INS_TEST` (Masked Target)**")
            st.dataframe(fetch_table("ins_test", os.getenv("TEST_PASS"), query), use_container_width=True)
    except oracledb.DatabaseError as e:
        st.warning(f"Run the pipeline in Tab 1 first. ({e})")

# --- TAB 3: Interactive RBAC attack simulator ---
with tab3:
    st.subheader("Test Oracle Role-Based Access Control Live")
    users = {
        "dev_user (ROLE_DEV — INS_TEST R/W, no DELETE, no INS_PROD)": ("dev_user", os.getenv("DEV_PASS")),
        "analyst_user (ROLE_ANALYST — V_CLAIMS_SUMMARY view only)": ("analyst_user", os.getenv("ANALYST_PASS")),
    }
    choice = st.selectbox("Connect as Oracle User", list(users.keys()))
    db_user, db_pass = users[choice]

    presets = [
        "SELECT * FROM ins_test.customers FETCH FIRST 5 ROWS ONLY",
        "SELECT * FROM ins_prod.customers FETCH FIRST 5 ROWS ONLY",
        "DELETE FROM ins_test.customers WHERE customer_id = 1",
        "SELECT * FROM ins_test.v_claims_summary FETCH FIRST 5 ROWS ONLY",
    ]
    preset = st.selectbox("Quick Test Query", presets)
    sql_input = st.text_area("SQL Statement", value=preset, height=90)

    if st.button("Execute Query"):
        try:
            with oracledb.connect(user=db_user, password=db_pass, dsn=DSN) as conn:
                with conn.cursor() as cur:
                    cur.execute(sql_input.strip().rstrip(";"))
                    if cur.description:
                        cols = [d[0] for d in cur.description]
                        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
                        st.success(f"ALLOWED — Returned {len(rows)} row(s).")
                        st.dataframe(rows, use_container_width=True)
                    else:
                        conn.rollback()  # Keep demo data untouched
                        st.success("ALLOWED (rolled back automatically to preserve demo data).")
        except oracledb.DatabaseError as e:
            st.error(f"BLOCKED BY ORACLE: {e}")

# --- TAB 4: Run verification & k-anonymity report ---
with tab4:
    st.subheader("Automated Compliance, Integrity & k-Anonymity Audit")
    if st.button("Run Verification & Audit"):
        buf = io.StringIO()
        with st.spinner("Running checks against Oracle..."):
            with redirect_stdout(buf):
                verify_and_audit()
        report = buf.getvalue()
        st.code(report, language="text")
        st.download_button("Download compliance_report.txt", report, file_name="compliance_report.txt")