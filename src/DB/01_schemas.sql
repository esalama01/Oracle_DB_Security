-- Clean up on re-run
DROP USER ins_prod CASCADE;
DROP USER ins_test CASCADE;

-- Create two isolated schemas (passwords injected from .env at runtime)
CREATE USER ins_prod IDENTIFIED BY "__PROD_PASS__"
    DEFAULT TABLESPACE users TEMPORARY TABLESPACE temp QUOTA UNLIMITED ON users;
GRANT CREATE SESSION, CREATE TABLE TO ins_prod;

CREATE USER ins_test IDENTIFIED BY "__TEST_PASS__"
    DEFAULT TABLESPACE users TEMPORARY TABLESPACE temp QUOTA UNLIMITED ON users;
GRANT CREATE SESSION, CREATE TABLE TO ins_test;

-- Source tables (INS_PROD)
CREATE TABLE ins_prod.customers (
    customer_id NUMBER PRIMARY KEY,
    cin         VARCHAR2(20) UNIQUE NOT NULL,
    full_name   VARCHAR2(80) NOT NULL,
    email       VARCHAR2(100) UNIQUE NOT NULL,
    phone       VARCHAR2(25) NOT NULL,
    dob         DATE NOT NULL,
    city        VARCHAR2(40) NOT NULL,
    gender      VARCHAR2(1) CHECK (gender IN ('M', 'F'))
);

CREATE TABLE ins_prod.policies (
    policy_id      NUMBER PRIMARY KEY,
    customer_id    NUMBER NOT NULL REFERENCES ins_prod.customers(customer_id),
    policy_number  VARCHAR2(25) UNIQUE NOT NULL,
    policy_type    VARCHAR2(20) CHECK (policy_type IN ('AUTO', 'HEALTH', 'HOME')),
    annual_premium NUMBER(10, 2) CHECK (annual_premium > 0)
);

CREATE TABLE ins_prod.claims (
    claim_id       NUMBER PRIMARY KEY,
    policy_id      NUMBER NOT NULL REFERENCES ins_prod.policies(policy_id),
    claim_date     DATE NOT NULL,
    diagnosis_code VARCHAR2(30) NOT NULL,
    claim_amount   NUMBER(10, 2) CHECK (claim_amount > 0)
);

-- Masked target tables (INS_TEST — identical structure & constraints)
CREATE TABLE ins_test.customers (
    customer_id NUMBER PRIMARY KEY,
    cin         VARCHAR2(20) UNIQUE NOT NULL,
    full_name   VARCHAR2(80) NOT NULL,
    email       VARCHAR2(100) UNIQUE NOT NULL,
    phone       VARCHAR2(25) NOT NULL,
    dob         DATE NOT NULL,
    city        VARCHAR2(40) NOT NULL,
    gender      VARCHAR2(1) CHECK (gender IN ('M', 'F'))
);

CREATE TABLE ins_test.policies (
    policy_id      NUMBER PRIMARY KEY,
    customer_id    NUMBER NOT NULL REFERENCES ins_test.customers(customer_id),
    policy_number  VARCHAR2(25) UNIQUE NOT NULL,
    policy_type    VARCHAR2(20) CHECK (policy_type IN ('AUTO', 'HEALTH', 'HOME')),
    annual_premium NUMBER(10, 2) CHECK (annual_premium > 0)
);

CREATE TABLE ins_test.claims (
    claim_id       NUMBER PRIMARY KEY,
    policy_id      NUMBER NOT NULL REFERENCES ins_test.policies(policy_id),
    claim_date     DATE NOT NULL,
    diagnosis_code VARCHAR2(30) NOT NULL,
    claim_amount   NUMBER(10, 2) CHECK (claim_amount > 0)
);