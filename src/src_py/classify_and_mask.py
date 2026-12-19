import hashlib
import os
import random
import re
from datetime import date
import oracledb
from dotenv import load_dotenv

load_dotenv()

SECRET_SALT = os.getenv("SECRET_SALT")

# Step 2: Data Protection Policy
POLICY = {
    "CIN":            "hash_cin",
    "FULL_NAME":      "hash_name",
    "EMAIL":          "hash_email",
    "PHONE":          "hash_phone",
    "POLICY_NUMBER":  "hash_policy",
    "DOB":            "generalize_decade",
    "CITY":           "generalize_region",
    "DIAGNOSIS_CODE": "generalize_diag",
    "ANNUAL_PREMIUM": "add_noise",
    "CLAIM_AMOUNT":   "add_noise",
}

REGIONS = {
    "Casablanca": "Casablanca-Settat", "Settat": "Casablanca-Settat", "Mohammedia": "Casablanca-Settat",
    "Rabat": "Rabat-Sale-Kenitra",     "Sale": "Rabat-Sale-Kenitra",  "Kenitra": "Rabat-Sale-Kenitra",
    "Marrakech": "Marrakech-Safi",     "Safi": "Marrakech-Safi",
}

DIAG_GROUPS = {
    "E11.9": "Endocrine", "I10": "Cardiovascular", "J45.9": "Respiratory",
    "M54.5": "Musculoskeletal", "S82.0": "Injury",
}


def _short_hash(val: str) -> str:
    return hashlib.sha256(f"{SECRET_SALT}:{val}".encode()).hexdigest()[:10]


def classify_columns():#created to identify sensitive info.
    """Step 1: Scan INS_PROD metadata + sample values to classify every column."""
    dsn = os.getenv("ORACLE_DSN")
    print("\n--- STEP 1: DATA CLASSIFICATION ---")
    print(f"{'TABLE':<12} {'COLUMN':<16} {'TIER':<20} {'POLICY RULE'}")
    print("-" * 68)

    with oracledb.connect(user="ins_prod", password=os.getenv("PROD_PASS"), dsn=dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT table_name, column_name FROM user_tab_columns ORDER BY table_name, column_id") #user_tab_columns describes the columns of the tables used by the current user.
            for table, col in cur.fetchall():
                cur.execute(f"SELECT {col} FROM {table} FETCH FIRST 20 ROWS ONLY")
                samples = [str(r[0]) for r in cur.fetchall() if r[0] is not None]

                # Simple regex + name classification
                if samples and all(re.match(r"^[^@]+@[^@]+\.[^@]+$", s) for s in samples):
                    tier = "DIRECT_PII (regex)"
                elif samples and all(re.match(r"^\+212-", s) for s in samples):
                    tier = "DIRECT_PII (regex)"
                elif col in ("CIN", "FULL_NAME", "POLICY_NUMBER"):
                    tier = "DIRECT_PII (name)"
                elif col in ("DOB", "CITY", "GENDER"):
                    tier = "QUASI_IDENTIFIER"
                elif col in ("DIAGNOSIS_CODE", "ANNUAL_PREMIUM", "CLAIM_AMOUNT"):
                    tier = "SENSITIVE_ATTR"
                else:
                    tier = "NON_SENSITIVE"

                print(f"{table:<12} {col:<16} {tier:<20} {POLICY.get(col, 'keep')}")


def mask_and_load():
    """Step 3: Read INS_PROD, mask according to POLICY, and load INS_TEST."""
    dsn = os.getenv("ORACLE_DSN")
    rng = random.Random(99)

    with oracledb.connect(user="ins_prod", password=os.getenv("PROD_PASS"), dsn=dsn) as prod, \
         oracledb.connect(user="ins_test", password=os.getenv("TEST_PASS"), dsn=dsn) as test:

        p_cur, t_cur = prod.cursor(), test.cursor()

        # Clear INS_TEST child-to-parent
        t_cur.execute("DELETE FROM claims")
        t_cur.execute("DELETE FROM policies")
        t_cur.execute("DELETE FROM customers")

        # Mask CUSTOMERS
        p_cur.execute("SELECT customer_id, cin, full_name, email, phone, dob, city, gender FROM customers")
        masked_cust = []
        for cid, cin, name, email, phone, dob, city, gender in p_cur.fetchall():
            h_phone = int(_short_hash(phone)[:6], 16) % 1_000_000
            masked_cust.append((
                cid,
                f"CIN-{_short_hash(cin).upper()}",
                f"User_{_short_hash(name)[:6].upper()}",
                f"u_{_short_hash(email)}@masked.test",
                f"+212-600-{h_phone:06d}",
                date((dob.year // 10) * 10, 1, 1),   # Generalize DOB to decade
                REGIONS.get(city, "Other"),          # Generalize city to region
                gender,
            ))
        t_cur.executemany("INSERT INTO customers VALUES (:1,:2,:3,:4,:5,:6,:7,:8)", masked_cust)

        # Mask POLICIES
        p_cur.execute("SELECT policy_id, customer_id, policy_number, policy_type, annual_premium FROM policies")
        masked_pol = [
            (pid, cid, f"P-{_short_hash(pnum).upper()}", ptype, round(prem * rng.uniform(0.95, 1.05), 2))
            for pid, cid, pnum, ptype, prem in p_cur.fetchall()
        ]
        t_cur.executemany("INSERT INTO policies VALUES (:1,:2,:3,:4,:5)", masked_pol)

        # Mask CLAIMS
        p_cur.execute("SELECT claim_id, policy_id, claim_date, diagnosis_code, claim_amount FROM claims")
        masked_clm = [
            (clid, pid, cdate, DIAG_GROUPS.get(diag, "Other"), round(amt * rng.uniform(0.95, 1.05), 2))
            for clid, pid, cdate, diag, amt in p_cur.fetchall()
        ]
        t_cur.executemany("INSERT INTO claims VALUES (:1,:2,:3,:4,:5)", masked_clm)

        test.commit()

    print(f"\n[classify_and_mask] Masked and loaded INS_TEST ({len(masked_cust)} customers, {len(masked_pol)} policies, {len(masked_clm)} claims).")


if __name__ == "__main__":
    classify_columns()
    mask_and_load()