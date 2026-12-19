import os
import random
from datetime import date, timedelta
import oracledb
from dotenv import load_dotenv

load_dotenv()

FIRST_M = ["Youssef", "Amine", "Karim", "Omar", "Hamza", "Mehdi", "Rachid"]
FIRST_F = ["Salma", "Kenza", "Meryem", "Sara", "Nadia", "Imane", "Zineb"]
LAST    = ["El Amrani", "Benali", "Tazi", "Berrada", "Idrissi", "Alaoui", "Bennani"]
CITIES  = ["Casablanca", "Settat", "Mohammedia", "Rabat", "Sale", "Kenitra", "Marrakech", "Safi"]
DIAGS   = ["E11.9", "I10", "J45.9", "M54.5", "S82.0"]


def generate_prod():
    rng = random.Random(42)
    dsn = os.getenv("ORACLE_DSN")

    # 1. Build 300 synthetic customers
    customers = []
    for cid in range(1, 301):
        gender = rng.choice(["M", "F"])
        fname = rng.choice(FIRST_M if gender == "M" else FIRST_F)
        lname = rng.choice(LAST)
        cin = f"AB{100000 + cid}"
        email = f"{fname.lower()}.{lname.lower().replace(' ', '')}{cid}@insure.ma"
        phone = f"+212-6{rng.randint(10000000, 99999999)}"
        dob = date(1960, 1, 1) + timedelta(days=rng.randint(0, 14600))  # 1960–1999
        city = rng.choice(CITIES)
        customers.append((cid, cin, f"{fname} {lname}", email, phone, dob, city, gender))

    # 2. Build 450 policies
    policies = []
    for pid in range(1, 451):
        cid = pid if pid <= 300 else rng.randint(1, 300)
        pnum = f"POL-2025-{pid:05d}"
        ptype = rng.choice(["AUTO", "HEALTH", "HOME"])
        premium = round(rng.uniform(2000, 10000), 2)
        policies.append((pid, cid, pnum, ptype, premium))

    # 3. Build 600 claims
    claims = []
    for clid in range(1, 601):
        pid = rng.randint(1, 450)
        cdate = date(2024, 1, 1) + timedelta(days=rng.randint(0, 700))
        diag = rng.choice(DIAGS)
        amount = round(rng.uniform(500, 25000), 2)
        claims.append((clid, pid, cdate, diag, amount))

    # 4. Insert into INS_PROD (parent tables first)
    with oracledb.connect(user="ins_prod", password=os.getenv("PROD_PASS"), dsn=dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM claims")
            cur.execute("DELETE FROM policies")
            cur.execute("DELETE FROM customers")

            cur.executemany("INSERT INTO customers VALUES (:1,:2,:3,:4,:5,:6,:7,:8)", customers)
            cur.executemany("INSERT INTO policies  VALUES (:1,:2,:3,:4,:5)", policies)
            cur.executemany("INSERT INTO claims    VALUES (:1,:2,:3,:4,:5)", claims)
        conn.commit()

    print(f"[generate_prod] Loaded {len(customers)} customers, {len(policies)} policies, {len(claims)} claims.")

if __name__ == "__main__":
    generate_prod()