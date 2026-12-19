# Protection of Sensitive Data and Compliance Controls in Oracle Database

An automated Oracle database security and privacy-engineering pipeline designed to protect sensitive insurance customer data used in development and testing environments—combining automated data classification, deterministic masking and generalization, least-privilege Role-Based Access Control (RBAC), native Oracle auditing, and automated compliance reporting without paid Oracle Enterprise add-ons.

---

## 1. Business Context & Architecture

An insurance company copies production customer, policy, and medical claim records into development and testing environments, exposing Personally Identifiable Information (PII) to unauthorized disclosure and inappropriate access.

### End-to-End Pipeline Architecture

```text
Synthetic Source (INS_PROD)
        │
        ▼
[1] Data Classification (USER_TAB_COLUMNS + Regex & Name Heuristics)
        │
        ▼
[2] Masking & Pseudonymization (Salted SHA-256 + Generalization + ±5% Noise)
        │
        ▼
Masked Oracle Test Database (INS_TEST — Full PK/FK/UNIQUE/CHECK Constraints)
        │
        ▼
[3] Oracle Access Controls (Profiles, Least-Privilege Roles, Restricted View, Auditing)
        │
        ▼
[4] Automated Compliance, Utility & k-Anonymity Audit -> compliance_report.txt
```

---

## 2. Repository Structure

```text
.
├── .env.example                 # Template for Oracle credentials & hashing salt
├── .gitignore                   # Excludes .env, caches, and temporary files
├── requirements.txt             # Python dependencies
├── README.md                    # Documentation, setup guide, and Access Control Matrix
├── main.py                      # Single-command end-to-end pipeline orchestrator
├── app.py                       # Interactive Streamlit security & demo dashboard
├── compliance_report.txt        # Auto-generated compliance & risk audit output (zero real PII)
├── tests.ipynb                  # Interactive validation notebook
└── src/
    ├── DB/
    │   ├── 01_schemas.sql       # INS_PROD & INS_TEST schemas + 3 relational tables
    │   └── 02_security.sql      # Profile, roles, users, secure view, PL/SQL verifier & auditing
    └── src_py/
        ├── generate_prod.py     # Loads synthetic insurance data into INS_PROD
        ├── classify_and_mask.py # Step 1 classifier + Step 2/3 masking & load into INS_TEST
        └── verify_and_audit.py  # Integrity, zero-leakage, utility, k-anonymity & RBAC/audit checks
```

*(Place final architecture diagrams, technical report PDF, and defense presentation slides in a `docs/` folder before final submission.)*

---

## 3. Prerequisites

* **Oracle Database:** Oracle 19c or Oracle Database Free running in Docker (tested on `localhost:1521/ORCLPDB1`)
* **Python:** Python 3.10+
* **CLI Tools:** Git, Docker, and Oracle SQLcl / SQL*Plus (for manual SQL inspection)
* **Hardware:** Minimum 4 GB RAM allocated to Docker for the Oracle container

---

## 4. Installation & Configuration

### Step 1: Clone the Repository and Install Dependencies

```bash
git clone [https://github.com/esalama01/Oracle_DB_Security.git](https://github.com/esalama01/Oracle_DB_Security.git)
cd Oracle_DB_Security
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Step 2: Configure Environment Variables

Never commit real credentials or secrets. Copy `.env.example` to `.env` and fill in your local Oracle values:

```bash
cp .env.example .env
```

```env
ORACLE_USER=system
ORACLE_PASSWORD=YourAdminPassword
ORACLE_DSN=localhost:1521/ORCLPDB1
PROD_PASS=YourProdSchemaPass
TEST_PASS=YourTestSchemaPass
DEV_PASS=YourDevUserPass
ANALYST_PASS=YourAnalystUserPass
SECRET_SALT=YourRandomHashingSalt
```

### Step 3: Start Oracle and Confirm the PDB Service Is Ready

```bash
docker start oracle19c
docker exec oracle19c lsnrctl status | grep -i ORCLPDB1
```

Wait until the listener reports `Service "orclpdb1" has 1 instance(s).`

---

## 5. Execution & Interactive Demo

### Option A: Run the Full Automated Pipeline (CLI)

Executes `01_schemas.sql`, generates synthetic data in `INS_PROD`, classifies and masks into `INS_TEST`, applies `02_security.sql`, runs all compliance checks, and writes `compliance_report.txt`:

```bash
python main.py
```

### Option B: Launch the Interactive Web Dashboard (Streamlit)

Provides a 4-tab UI to run the pipeline, inspect side-by-side synthetic vs. masked rows, execute live RBAC attack queries as `dev_user` / `analyst_user`, and download `compliance_report.txt`:

```bash
streamlit run app.py
```

---

## 6. Data Classification & Masking Policy

| Table | Column | Classification Tier | Protection Rule |
| :--- | :--- | :--- | :--- |
| `CUSTOMERS` | `CUSTOMER_ID` | Non-Sensitive (Key) | Keep as-is (preserves FK joins) |
| `CUSTOMERS` | `CIN`, `FULL_NAME`, `EMAIL`, `PHONE` | Direct PII | Deterministic salted SHA-256 pseudonymization |
| `CUSTOMERS` | `DOB` | Quasi-Identifier | Generalize to 10-year birth decade (`YYYY-01-01`) |
| `CUSTOMERS` | `CITY` | Quasi-Identifier | Generalize city to administrative region |
| `CUSTOMERS` | `GENDER` | Quasi-Identifier | Keep as-is (validated via $k$-anonymity) |
| `POLICIES` | `POLICY_ID`, `CUSTOMER_ID`, `POLICY_TYPE` | Non-Sensitive | Keep as-is |
| `POLICIES` | `POLICY_NUMBER` | Direct PII | Deterministic salted SHA-256 pseudonymization |
| `POLICIES` | `ANNUAL_PREMIUM` | Sensitive Attribute | Bounded ±5% random noise |
| `CLAIMS` | `CLAIM_ID`, `POLICY_ID`, `CLAIM_DATE` | Non-Sensitive | Keep as-is |
| `CLAIMS` | `DIAGNOSIS_CODE` | Sensitive Attribute | Generalize ICD-10 code to medical category |
| `CLAIMS` | `CLAIM_AMOUNT` | Sensitive Attribute | Bounded ±5% random noise |

---

## 7. Access Control Matrix (RBAC)

| Role | Assigned User | Oracle Profile | `INS_PROD.*` (Source) | `INS_TEST` Base Tables | `INS_TEST.V_CLAIMS_SUMMARY` | `INS_PROD.SECURITY_AUDIT_LOG` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ROLE_DEV` | `dev_user` | `PROF_TEST` | **DENIED** | `SELECT`, `INSERT`, `UPDATE` (No `DELETE`) | **DENIED** | **DENIED** |
| `ROLE_ANALYST` | `analyst_user` | `PROF_TEST` | **DENIED** | **DENIED** | `SELECT` only | **DENIED** |

### Oracle Security Profile (`PROF_TEST`) & Auditing
* **Password Limits:** `FAILED_LOGIN_ATTEMPTS = 3`, `PASSWORD_LOCK_TIME = 1/24` (1 hour lockout).
* **Resource Limits (`RESOURCE_LIMIT = TRUE`):** `SESSIONS_PER_USER = 3`, `IDLE_TIME = 15` minutes.
* **Database Auditing:** Native `AFTER SERVERERROR ON DATABASE` trigger (`sys.trg_audit_security_errors`) writing `ORA-00942`, `ORA-01031`, `ORA-01017`, and `ORA-28000` incidents into protected `ins_prod.security_audit_log`, paired with Oracle 19c Unified Audit Policy `pol_ins_audit`.

---

## 8. Verified Compliance & Performance Results

Results recorded from an end-to-end run of `python main.py` (full log in [`compliance_report.txt`](compliance_report.txt)):

| Verification Category | Measured Indicator | Result | Status |
| :--- | :--- | :--- | :---: |
| **Relational Integrity** | Row-count parity (`CUSTOMERS` / `POLICIES` / `CLAIMS`) | `300 / 450 / 600` (100% match) | **PASS** |
| **Constraint Validation** | PL/SQL `ins_test.check_constraints` | `0` disabled/broken constraints | **PASS** |
| **Zero PII Leakage** | Exact overlap on `CIN`, `EMAIL`, `PHONE` (`INS_PROD ∩ INS_TEST`) | `0` overlapping values | **PASS** |
| **Statistical Utility** | Mean `CLAIM_AMOUNT` drift (`12,512.18` vs `12,504.34`) | `0.06%` drift (< 2% target) | **PASS** |
| **Residual Disclosure Risk** | $k$-Anonymity on `(DOB, CITY, GENDER)` | `min k`: `1 → 7`; unique (`k=1`): `300/300 → 0/300` | **PASS** |
| **RBAC Enforcement** | Automated allowed/blocked queries + bad login test | `6/6` passed (`ORA-00942`, `ORA-01031`, `ORA-01017`) | **PASS** |
| **Audit Trail Verification** | Failed attempts logged inside Oracle | All 4 blocked attempts recorded with timestamps & SQL | **PASS** |
| **Pipeline Performance** | Total end-to-end execution time | `1.81 seconds` | **PASS** |

---

## 9. Acceptance Criteria Compliance

* **No original sensitive PII in deliverables:** All source data is synthetically generated, `.env` is excluded via `.gitignore`, and `compliance_report.txt` contains only aggregated metrics and audit summaries.
* **Preserved relationships:** Identical PK, FK, `UNIQUE`, and `CHECK` constraints remain active and validated in `INS_TEST`.
* **Unauthorized accesses rejected:** Enforced natively by Oracle roles and profiles and verified through automated tests and audit logs.
* **Verified and documented:** Reproducible via `python main.py` and `streamlit run app.py`, with evidence saved in `compliance_report.txt`.