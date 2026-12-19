-- Enable profile resource limits
ALTER SYSTEM SET RESOURCE_LIMIT = TRUE;

-- Clean up on re-run
DROP USER dev_user CASCADE;
DROP USER analyst_user CASCADE;
DROP ROLE role_dev;
DROP ROLE role_analyst;
DROP PROFILE prof_test CASCADE;

-- Password & resource profile
CREATE PROFILE prof_test LIMIT
    FAILED_LOGIN_ATTEMPTS 3
    PASSWORD_LOCK_TIME 1/24
    SESSIONS_PER_USER 3
    IDLE_TIME 15;

-- Restricted view for analysts (no direct PII)
CREATE OR REPLACE VIEW ins_test.v_claims_summary AS
SELECT c.city AS region, p.policy_type, cl.diagnosis_code AS category,
       COUNT(*) AS nb_claims, ROUND(AVG(cl.claim_amount), 2) AS avg_amount
FROM ins_test.claims cl
JOIN ins_test.policies p  ON cl.policy_id = p.policy_id
JOIN ins_test.customers c ON p.customer_id = c.customer_id
GROUP BY c.city, p.policy_type, cl.diagnosis_code;

-- Role 1: Developer (read/write masked tables, NO DELETE, NO INS_PROD)
CREATE ROLE role_dev;
GRANT CREATE SESSION TO role_dev;
GRANT SELECT, INSERT, UPDATE ON ins_test.customers TO role_dev;
GRANT SELECT, INSERT, UPDATE ON ins_test.policies  TO role_dev;
GRANT SELECT, INSERT, UPDATE ON ins_test.claims    TO role_dev;

-- Role 2: Analyst (aggregated view ONLY)
CREATE ROLE role_analyst;
GRANT CREATE SESSION TO role_analyst;
GRANT SELECT ON ins_test.v_claims_summary TO role_analyst;

-- Create users and assign roles + profile (passwords injected from .env)
CREATE USER dev_user IDENTIFIED BY "__DEV_PASS__"
    DEFAULT TABLESPACE users TEMPORARY TABLESPACE temp PROFILE prof_test;
GRANT role_dev TO dev_user;

CREATE USER analyst_user IDENTIFIED BY "__ANALYST_PASS__"
    DEFAULT TABLESPACE users TEMPORARY TABLESPACE temp PROFILE prof_test;
GRANT role_analyst TO analyst_user;

-- Simple PL/SQL procedure to count broken/disabled constraints
CREATE OR REPLACE PROCEDURE ins_test.check_constraints (p_broken OUT NUMBER) AS
BEGIN
    SELECT COUNT(*) INTO p_broken
    FROM user_constraints
    WHERE status != 'ENABLED';
END;
/

-- Oracle 19c Unified Auditing for unauthorized access attempts
NOAUDIT POLICY pol_ins_audit;
DROP AUDIT POLICY pol_ins_audit;

CREATE AUDIT POLICY pol_ins_audit
    ACTIONS
        SELECT, INSERT, UPDATE, DELETE ON ins_prod.customers,
        SELECT, INSERT, UPDATE, DELETE ON ins_test.customers;

AUDIT POLICY pol_ins_audit WHENEVER NOT SUCCESSFUL;