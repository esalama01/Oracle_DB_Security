DROP USER ins_prod CASCADE;
DROP USER ins_test CASCADE;
--create the schema ins_prod
CREATE USER ins_prod IDENTIFIED BY 00000000  DEFAULT TABLESPACE users QUOTA UNLIMITED ON users;
GRANT CONNECT, RESOURCE to ins_prod;
--create the schema test_prod
CREATE USER ins_test IDENTIFIED BY 00000000 DEFAULT TABLESPACE users QUOTA UNLIMITED ON users;
GRANT CONNECT, RESOURCE to ins_test;

--create the customer table
CREATE TABLE ins_prod.customers (
    customer_id NUMBER PRIMARY KEY,
    cin         VARCHAR2(20) UNIQUE NOT NULL,
    first_name  VARCHAR2(50) NOT NULL,
    last_name   VARCHAR2(50) NOT NULL,
    email       VARCHAR2(150) UNIQUE NOT NULL,
    birthday    DATE,
    addr        VARCHAR2(100)
);

CREATE TABLE ins_test.customers (
    customer_id NUMBER PRIMARY KEY,
    cin         VARCHAR2(20) UNIQUE NOT NULL,
    first_name  VARCHAR2(50) NOT NULL,
    last_name   VARCHAR2(50) NOT NULL,
    email       VARCHAR2(150) UNIQUE NOT NULL,
    birthday    DATE,
    addr        VARCHAR2(100)
);