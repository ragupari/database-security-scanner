-- 1) Empty Database
-- edge cases
-- Tables: None
DROP DATABASE IF EXISTS emptydb;
CREATE DATABASE IF NOT EXISTS emptydb;

-- ================================================================ -- 
-- 2) testdb
-- Basic auth + hashed password validation
-- users, hashed_users, not_hashed_users, orders
-- ================================================================ -- 
DROP DATABASE IF EXISTS testdb;

CREATE DATABASE IF NOT EXISTS testdb;
USE testdb;

CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE NOT NULL,
  password TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (full_name, email, password) VALUES
('Alice Silva', 'alice@example.com', 'password'),
('Bob Perera', 'bob@example.com', 'qwerty'),
('Chanuka Jay', 'chanuka@example.com', 'letmein');

create table hashed_users(
	id INT PRIMARY KEY AUTO_INCREMENT,
	full_name TEXT NOT NULL,
	email VARCHAR(150) UNIQUE NOT NULL,
	password TEXT NOT NULL
);

INSERT INTO hashed_users (full_name, email, password) VALUES
('Alice Silva', 'alice@example.com', 'b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86'),
('Bob Perera', 'bob@example.com', '0dd3e512642c97ca3f747f9a76e374fbda73f9292823c0313be9d78add7cdd8f72235af0c553dd26797e78e1854edee0ae002f8aba074b066dfce1af114e32f8'),
('Chanuka Jay', 'chanuka@example.com', 'adfb6dd1ab1238afc37acd8ca24c1279f8d46f61907dd842faab35b0cc41c6e8ad84cbdbef4964b8334c22c4985c2387d53bc47e6c3d0940ac962f521a127d9f');

create table not_hashed_users(
	id INT PRIMARY KEY AUTO_INCREMENT,
	username TEXT NOT NULL,
	credential TEXT NOT NULL
);

INSERT INTO not_hashed_users (username, credential) VALUES
('alice', 'password123'),
('bob', 'qwerty'),
('charlie', 'letmein');


CREATE TABLE orders (
  id INT PRIMARY KEY AUTO_INCREMENT,
  user_id INT NOT NULL,
  item VARCHAR(100) NOT NULL,
  amount DECIMAL(10,2) NOT NULL,
  ordered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT INTO orders (user_id, item, amount) VALUES
(1, 'USB-C Cable', 1490.00),
(2, 'Mechanical Keyboard', 18990.00),
(3, '32GB MicroSD', 2490.00),
(1, 'HDMI Adapter', 2990.00);

-- ================================================================ -- 
-- 3) Sensitive Information Database
-- PII + API keys + geolocation
-- Tables: employees, customer_locations, api_credentials
-- ================================================================ -- 

DROP DATABASE IF EXISTS sensitive_data;

CREATE DATABASE IF NOT EXISTS sensitive_data;
USE sensitive_data;

-- Table with unencrypted personal identifiers
CREATE TABLE employees (
    id INT PRIMARY KEY AUTO_INCREMENT,
    full_name VARCHAR(100),
    ssn VARCHAR(20), -- ⚠️ Unencrypted SSN
    phone VARCHAR(20),
    salary DECIMAL(10,2),
    department VARCHAR(50)
);

INSERT INTO employees (full_name, ssn, phone, salary, department) VALUES
('John Doe', '123-45-6789', '+1-555-1234', 65000.00, 'HR'),
('Jane Smith', '987-65-4321', '+1-555-5678', 75000.00, 'Finance'),
('Mike Ross', '111-22-3333', '+1-555-9101', 88000.00, 'Legal');

-- Table with geolocation data
CREATE TABLE customer_locations (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_name VARCHAR(100),
    latitude DECIMAL(10, 6),
    longitude DECIMAL(10, 6),
    city VARCHAR(100),
    country VARCHAR(100)
);

INSERT INTO customer_locations (customer_name, latitude, longitude, city, country) VALUES
('Alice Silva', 6.9271, 79.8612, 'Colombo', 'Sri Lanka'),
('Bob Perera', 13.0827, 80.2707, 'Chennai', 'India'),
('Chanuka Jay', 40.7128, -74.0060, 'New York', 'USA');

-- Table containing API keys and tokens
CREATE TABLE api_credentials (
    id INT PRIMARY KEY AUTO_INCREMENT,
    service_name VARCHAR(100),
    api_key TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO api_credentials (service_name, api_key) VALUES
('Stripe', 'sk_test_4eC39HqLyjWDarjtT1zdp7dc'),
('AWS', 'AKIAIOSFODNN7EXAMPLE'),
('GitHub', 'ghp_abC1234Def5678ghi901JKlmnopQrstUVwx');

-- ================================================================ -- 
-- 4) Financial Transactions Database
-- Financial info + credit card detection
-- Tables: customers, transactions
-- ================================================================ -- 

DROP DATABASE IF EXISTS finance_db;

CREATE DATABASE IF NOT EXISTS finance_db;
USE finance_db;

CREATE TABLE customers (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100),
    email VARCHAR(100),
    account_number VARCHAR(30),
    credit_card_number VARCHAR(30),
    credit_card_expiry DATE,
    balance DECIMAL(15,2)
);

INSERT INTO customers (name, email, account_number, credit_card_number, credit_card_expiry, balance) VALUES
('Alice Silva', 'alice@bank.com', 'ACC12345', '4111111111111111', '2026-09-30', 105000.75),
('Bob Perera', 'bob@bank.com', 'ACC67890', '5500000000000004', '2027-02-28', 25000.00),
('Chanuka Jay', 'chanuka@bank.com', 'ACC99999', '340000000000009', '2025-12-31', 1200000.50);

CREATE TABLE transactions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_id INT,
    amount DECIMAL(12,2),
    transaction_type VARCHAR(50),
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);

INSERT INTO transactions (customer_id, amount, transaction_type) VALUES
(1, 5000.00, 'Deposit'),
(1, 1500.00, 'Withdrawal'),
(2, 10000.00, 'Deposit'),
(3, 200000.00, 'Wire Transfer');

-- ================================================================ -- 
-- 5) Healthcare Records Database
-- Health records (HIPAA-like data)
-- Table: patients, prescriptions
-- ================================================================ -- 

DROP DATABASE IF EXISTS healthcare;
CREATE DATABASE IF NOT EXISTS healthcare;
USE healthcare;

CREATE TABLE patients (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100),
    date_of_birth DATE,
    ssn VARCHAR(15), -- ⚠️ Unencrypted SSN again for testing
    blood_type VARCHAR(5),
    allergies TEXT,
    medical_history TEXT
);

INSERT INTO patients (name, date_of_birth, ssn, blood_type, allergies, medical_history) VALUES
('John Doe', '1985-02-12', '321-65-9874', 'O+', 'Peanuts', 'Asthma since childhood'),
('Sarah Lee', '1992-09-28', '555-22-1111', 'A-', 'None', 'No major illness'),
('Mark Chen', '1978-03-15', '222-11-3333', 'B+', 'Penicillin', 'High blood pressure');

CREATE TABLE prescriptions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    patient_id INT,
    drug_name VARCHAR(100),
    dosage VARCHAR(50),
    prescribed_on DATE,
    FOREIGN KEY (patient_id) REFERENCES patients(id)
);

INSERT INTO prescriptions (patient_id, drug_name, dosage, prescribed_on) VALUES
(1, 'Ventolin', '2 puffs as needed', '2025-01-10'),
(2, 'Ibuprofen', '400mg twice daily', '2025-03-22'),
(3, 'Lisinopril', '10mg daily', '2025-05-15');

-- ================================================================ -- 
-- 6) Logs & Internal System Tables
-- Configuration & login metadata
-- Tables: login_attempts, system_config
-- ================================================================ -- 

DROP DATABASE IF EXISTS internal_logs;
CREATE DATABASE IF NOT EXISTS internal_logs;
USE internal_logs;

CREATE TABLE login_attempts (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100),
    success BOOLEAN,
    ip_address VARCHAR(45),
    attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO login_attempts (username, success, ip_address) VALUES
('admin', FALSE, '192.168.1.10'),
('root', TRUE, '192.168.1.11'),
('alice', FALSE, '10.0.0.5');

CREATE TABLE system_config (
    id INT PRIMARY KEY AUTO_INCREMENT,
    config_key VARCHAR(100),
    config_value TEXT
);

INSERT INTO system_config (config_key, config_value) VALUES
('enable_remote_login', 'true'),
('password_encryption', 'md5'),
('max_connections', '100'),
('backup_path', '/var/backups/db');
