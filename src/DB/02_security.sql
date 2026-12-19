-- Enable profile resource limits
ALTER SYSTEM SET RESOURCE_LIMIT = TRUE;

-- Clean up on re-run
DROP TRIGGER sys.trg_audit_security_errors;
DROP TABLE ins_prod.security_audit_log;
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

-- Protected Security Audit Table (stored in INS_PROD, inaccessible to dev/analyst)
CREATE TABLE ins_prod.security_audit_log (
    event_time  TIMESTAMP DEFAULT SYSTIMESTAMP,
    db_user     VARCHAR2(50),
    error_code  NUMBER,
    sql_text    VARCHAR2(400)
);

-- Native Oracle Database Event Trigger: logs ORA-00942, ORA-01017, ORA-01031, ORA-28000
CREATE OR REPLACE TRIGGER sys.trg_audit_security_errors
AFTER SERVERERROR ON DATABASE
DECLARE
    PRAGMA AUTONOMOUS_TRANSACTION;
    v_user  VARCHAR2(50)  := NVL(SYS_CONTEXT('USERENV', 'SESSION_USER'), 'UNKNOWN');
    v_err   NUMBER        := ORA_SERVER_ERROR(1);
    v_msg   VARCHAR2(200) := SUBSTR(ORA_SERVER_ERROR_MSG(1), 1, 200);
    v_parts ORA_NAME_LIST_T;
    v_n     PLS_INTEGER;
    v_sql   VARCHAR2(400) := '';
BEGIN
    IF v_err IN (942, 1017, 1031, 28000) THEN
        IF v_err = 1017 THEN
            v_user := 'FAILED_LOGON';
            v_sql  := 'Invalid username/password login attempt';
        ELSE
            v_n := ORA_SQL_TXT(v_parts);
            IF v_n IS NOT NULL AND v_n > 0 THEN
                FOR i IN 1 .. v_n LOOP
                    EXIT WHEN NVL(LENGTH(v_sql), 0) + NVL(LENGTH(v_parts(i)), 0) > 390;
                    v_sql := v_sql || v_parts(i);
                END LOOP;
            END IF;
        END IF;

        INSERT INTO ins_prod.security_audit_log (db_user, error_code, sql_text)
        VALUES (v_user, v_err, NVL(TRIM(v_sql), v_msg));
        COMMIT;
    END IF;
EXCEPTION
    WHEN OTHERS THEN
        NULL;
END;
/

-- Oracle 19c Unified Audit Policy (defense-in-depth alongside event trigger)
NOAUDIT POLICY pol_ins_audit;
DROP AUDIT POLICY pol_ins_audit;

CREATE AUDIT POLICY pol_ins_audit
    ACTIONS SELECT, INSERT, UPDATE, DELETE, LOGON;

AUDIT POLICY pol_ins_audit WHENEVER NOT SUCCESSFUL;