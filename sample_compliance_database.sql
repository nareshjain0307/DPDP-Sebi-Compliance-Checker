-- =====================================================
-- Sample DPDP & SEBI Compliance Database for XAMPP
-- =====================================================

-- Create database
CREATE DATABASE IF NOT EXISTS compliance_db;
USE compliance_db;

-- =====================================================
-- DPDP Compliance Tables
-- =====================================================

-- Table: customers (Personal Data)
CREATE TABLE IF NOT EXISTS customers (
    customer_id INT PRIMARY KEY AUTO_INCREMENT,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    email VARCHAR(255),
    phone VARCHAR(20),
    aadhaar_number VARCHAR(20),
    pan_number VARCHAR(20),
    date_of_birth DATE,
    gender VARCHAR(20),
    address TEXT,
    city VARCHAR(100),
    state VARCHAR(100),
    pincode VARCHAR(10),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: sensitive_personal_data (Sensitive Personal Data)
CREATE TABLE IF NOT EXISTS sensitive_personal_data (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_id INT,
    medical_records TEXT,
    biometric_data VARCHAR(255),
    genetic_data VARCHAR(255),
    health_insurance_details TEXT,
    bank_account_number VARCHAR(20),
    credit_card_number VARCHAR(20),
    password_hash VARCHAR(255),
    political_opinions TEXT,
    religious_beliefs TEXT,
    sexual_orientation VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: employee_records (Employee Data)
CREATE TABLE IF NOT EXISTS employee_records (
    employee_id INT PRIMARY KEY AUTO_INCREMENT,
    full_name VARCHAR(200),
    email VARCHAR(255),
    phone VARCHAR(20),
    date_of_birth DATE,
    gender VARCHAR(20),
    address TEXT,
    department VARCHAR(100),
    job_title VARCHAR(100),
    salary DECIMAL(15,2),
    bank_account VARCHAR(20),
    pan_number VARCHAR(20),
    aadhaar_number VARCHAR(20),
    emergency_contact VARCHAR(255),
    performance_rating VARCHAR(10),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: consent_records (DPDP Consent)
CREATE TABLE IF NOT EXISTS consent_records (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_id INT,
    consent_given BOOLEAN,
    consent_date TIMESTAMP,
    consent_purpose TEXT,
    data_processing_types TEXT,
    marketing_opt_in BOOLEAN,
    third_party_sharing BOOLEAN,
    retention_period VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: data_retention_policy
CREATE TABLE IF NOT EXISTS data_retention_policy (
    id INT PRIMARY KEY AUTO_INCREMENT,
    data_category VARCHAR(100),
    retention_period_days INT,
    deletion_method VARCHAR(100),
    legal_basis TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- SEBI Compliance Tables
-- =====================================================

-- Table: company_details (IPO Readiness)
CREATE TABLE IF NOT EXISTS company_details (
    company_id INT PRIMARY KEY AUTO_INCREMENT,
    company_name VARCHAR(255),
    cin_number VARCHAR(50),
    registered_address TEXT,
    email VARCHAR(255),
    website VARCHAR(255),
    incorporation_date DATE,
    authorized_capital DECIMAL(15,2),
    paid_up_capital DECIMAL(15,2),
    face_value DECIMAL(10,2),
    promoter_name VARCHAR(200),
    promoter_din VARCHAR(20),
    number_of_shares INT,
    is_listed BOOLEAN,
    stock_exchange VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: board_directors (Board Composition)
CREATE TABLE IF NOT EXISTS board_directors (
    director_id INT PRIMARY KEY AUTO_INCREMENT,
    company_id INT,
    din_number VARCHAR(20),
    director_name VARCHAR(200),
    designation VARCHAR(100),
    appointment_date DATE,
    date_of_birth DATE,
    nationality VARCHAR(50),
    qualification TEXT,
    experience_years INT,
    is_independent BOOLEAN,
    is_women_director BOOLEAN,
    other_directorships INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: shareholding_pattern (Public Shareholding)
CREATE TABLE IF NOT EXISTS shareholding_pattern (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_id INT,
    category VARCHAR(100),
    shareholder_type VARCHAR(100),
    number_of_shares INT,
    percentage DECIMAL(5,2),
    as_on_date DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: financial_statements
CREATE TABLE IF NOT EXISTS financial_statements (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_id INT,
    financial_year VARCHAR(10),
    total_revenue DECIMAL(15,2),
    net_profit DECIMAL(15,2),
    total_assets DECIMAL(15,2),
    total_liabilities DECIMAL(15,2),
    profit_after_tax DECIMAL(15,2),
    eps DECIMAL(10,4),
    roe DECIMAL(10,2),
    debt_to_equity_ratio DECIMAL(10,2),
    current_ratio DECIMAL(10,2),
    audited BOOLEAN,
    audit_qualification TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: audit_committee
CREATE TABLE IF NOT EXISTS audit_committee (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_id INT,
    member_name VARCHAR(200),
    din_number VARCHAR(20),
    role VARCHAR(50),
    is_independent BOOLEAN,
    meeting_attended INT,
    appointment_date DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table: statutory_compliance
CREATE TABLE IF NOT EXISTS statutory_compliance (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_id INT,
    compliance_type VARCHAR(100),
    filing_due_date DATE,
    filing_actual_date DATE,
    status VARCHAR(50),
    penalty_if_any DECIMAL(15,2),
    remarks TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- Insert Sample Data - DPDP
-- =====================================================

INSERT INTO customers (first_name, last_name, email, phone, aadhaar_number, pan_number, date_of_birth, gender, address, city, state, pincode) VALUES
('Rahul', 'Sharma', 'rahul.sharma@email.com', '9876543210', '123456789012', 'ABCDE1234F', '1990-05-15', 'Male', '123 MG Road', 'Mumbai', 'Maharashtra', '400001'),
('Priya', 'Patel', 'priya.patel@email.com', '9876543211', '123456789013', 'ABCDE1234F', '1988-08-22', 'Female', '456 Link Road', 'Delhi', 'Delhi', '110001'),
('Amit', 'Kumar', 'amit.kumar@email.com', '9876543212', '123456789014', 'ABCDE2345F', '1992-11-30', 'Male', '789 Civil Lines', 'Bangalore', 'Karnataka', '560001'),
('Sneha', 'Reddy', 'sneha.reddy@email.com', '9876543213', '123456789015', 'ABCDE3456F', '1995-03-18', 'Female', '321 IT Park', 'Hyderabad', 'Telangana', '500001'),
('Vikram', 'Singh', 'vikram.singh@email.com', '9876543214', '123456789016', 'ABCDE4567F', '1987-07-25', 'Male', '654 Park Avenue', 'Chennai', 'Tamil Nadu', '600001'),
('Anjali', 'Gupta', 'anjali.gupta@email.com', '9876543215', '123456789017', 'ABCDE5678F', '1993-12-10', 'Female', '987 MG Road', 'Kolkata', 'West Bengal', '700001'),
('Raj', 'Malhotra', 'raj.malhotra@email.com', '9876543216', '123456789018', 'ABCDE6789F', '1991-02-28', 'Male', '147 High Street', 'Pune', 'Maharashtra', '411001'),
('Meera', 'Shah', 'meera.shah@email.com', '9876543217', '123456789019', 'ABCDE7890F', '1994-09-05', 'Female', '258 Marine Drive', 'Mumbai', 'Maharashtra', '400020'),
('Karan', 'Joshi', 'karan.joshi@email.com', '9876543218', '123456789020', 'ABCDE8901F', '1989-04-12', 'Male', '369 FC Road', 'Pune', 'Maharashtra', '411002'),
('Pooja', 'Agarwal', 'pooja.agarwal@email.com', '9876543219', '123456789021', 'ABCDE9012F', '1996-06-20', 'Female', '741 Brigade Road', 'Bangalore', 'Karnataka', '560002');

INSERT INTO sensitive_personal_data (customer_id, medical_records, biometric_data, genetic_data, health_insurance_details, bank_account_number, credit_card_number, password_hash, political_opinions, religious_beliefs, sexual_orientation) VALUES
(1, 'Annual health check: Normal, BP: 120/80', 'Fingerprint stored', 'Family history of diabetes', 'Policy No: HL123456, Sum Insured: 5L', 'ACCT1234567890', 'CVCCard1234', 'hashed_password_123', 'Independent', 'Hindu', 'Heterosexual'),
(2, 'Recent surgery: Appendectomy 2023', 'Face recognition data', 'No genetic conditions', 'Policy No: HL234567, Sum Insured: 10L', 'ACCT2345678901', 'CVCCard2345', 'hashed_password_234', 'BJP', 'Hindu', 'Heterosexual'),
(3, 'Regular dental checkups', 'Voice recognition', 'Family history of hypertension', 'Policy No: HL345678, Sum Insured: 5L', 'ACCT3456789012', 'CVCCard3456', 'hashed_password_345', 'Congress', 'Christian', 'Heterosexual'),
(4, 'No medical history', 'Iris scan', 'No genetic conditions', 'Policy No: HL456789, Sum Insured: 3L', 'ACCT4567890123', 'CVCCard4567', 'hashed_password_456', 'AAP', 'Hindu', 'Heterosexual'),
(5, 'Diabetes type 2, on medication', 'Fingerprint + Face', 'Genetic predisposition to diabetes', 'Policy No: HL567890, Sum Insured: 7L', 'ACCT5678901234', 'CVCCard5678', 'hashed_password_567', 'None', 'Jain', 'Heterosexual');

INSERT INTO employee_records (full_name, email, phone, date_of_birth, gender, address, department, job_title, salary, bank_account, pan_number, aadhaar_number, emergency_contact, performance_rating) VALUES
('Rohit Verma', 'rohit.verma@company.com', '9988776655', '1985-03-15', 'Male', '101 Tower A, Sector 15', 'IT', 'Senior Developer', 850000, 'BANK123456', 'ABCD1234EF', '111111111111', '9876543210', 'A'),
('Swati Nair', 'swati.nair@company.com', '9988776656', '1990-07-22', 'Female', '202 Tower B, Sector 16', 'HR', 'HR Manager', 650000, 'BANK234567', 'EFGH5678IJ', '222222222222', '9876543211', 'A+'),
('Arun Prakash', 'arun.prakash@company.com', '9988776657', '1988-11-10', 'Male', '303 Sector 10', 'Finance', 'Financial Analyst', 720000, 'BANK345678', 'IJKL9012MN', '333333333333', '9876543212', 'B+'),
('Divya Sharma', 'divya.sharma@company.com', '9988776658', '1992-02-28', 'Female', '404 Tower C', 'Marketing', 'Marketing Manager', 680000, 'BANK456789', 'OPQR3456ST', '444444444444', '9876543213', 'A'),
('Sanjay Reddy', 'sanjay.reddy@company.com', '9988776659', '1987-09-18', 'Male', '505 IT Park', 'Operations', 'Operations Head', 950000, 'BANK567890', 'UVWX7890YZ', '555555555555', '9876543214', 'A+');

INSERT INTO consent_records (customer_id, consent_given, consent_purpose, data_processing_types, marketing_opt_in, third_party_sharing, retention_period) VALUES
(1, TRUE, 'Service delivery, Account management', 'Personal data processing, Marketing', TRUE, TRUE, '5 years'),
(2, TRUE, 'Service delivery, Credit evaluation', 'Personal data processing, Credit check', TRUE, TRUE, '7 years'),
(3, TRUE, 'Service delivery', 'Personal data processing', FALSE, FALSE, '3 years'),
(4, TRUE, 'Service delivery, Marketing', 'Personal data processing, Marketing', TRUE, TRUE, '5 years'),
(5, FALSE, 'Service delivery', 'Personal data processing', FALSE, FALSE, '0 years');

INSERT INTO data_retention_policy (data_category, retention_period_days, deletion_method, legal_basis) VALUES
('Customer Personal Data', 1825, 'Secure Deletion', 'DPDP Act 2023'),
('Financial Transactions', 2555, 'Secure Archival', 'Income Tax Act'),
('Employee Records', 2555, 'Secure Deletion', 'Labor Laws'),
('Marketing Data', 730, 'Permanent Deletion', 'Consent Withdrawal'),
('Audit Logs', 2190, 'Secure Archival', 'SEBI Regulations');

-- =====================================================
-- Insert Sample Data - SEBI
-- =====================================================

INSERT INTO company_details (company_name, cin_number, registered_address, email, website, incorporation_date, authorized_capital, paid_up_capital, face_value, promoter_name, promoter_din, number_of_shares, is_listed, stock_exchange) VALUES
('TechVision Solutions Private Limited', 'U72200MH2020PTC123456', '101 Tech Park, Andheri East, Mumbai', 'info@techvision.in', 'www.techvision.in', '2020-01-15', 100000000, 75000000, 10, 'Rajendra Prasad', '01234567', 7500000, FALSE, 'N/A'),
('GreenEarth Energy Limited', 'U40100GJ2019PLC056789', '202 Business Park, Ahmedabad', 'cs@greenearth.in', 'www.greenearth.in', '2019-06-20', 250000000, 200000000, 2, 'Mehta Family Trust', '02345678', 100000000, TRUE, 'BSE'),
('Alpha Retail Limited', 'U51900KA2018PLC987654', '303 Shopping Complex, Bangalore', 'investors@alpharetail.com', 'www.alpharetail.com', '2018-03-10', 500000000, 450000000, 5, 'Alpha Group Holdings', '03456789', 90000000, TRUE, 'NSE'),
('Healthcare Dynamics India Ltd', 'U85110MH2017PLC456789', '404 Medical Center, Mumbai', 'compliance@healthdynamics.in', 'www.healthdynamics.in', '2017-11-25', 150000000, 120000000, 10, 'Dr. Suresh Mehta', '04567890', 12000000, TRUE, 'BSE'),
('NextGen Fintech Private Limited', 'U72900DL2022PTC345678', '505 Cyber Hub, Gurgaon', 'hello@nextgenfin.in', 'www.nextgenfin.in', '2022-02-14', 75000000, 50000000, 10, 'Vikram Khanna', '05678901', 5000000, FALSE, 'N/A');

INSERT INTO board_directors (company_id, din_number, director_name, designation, appointment_date, date_of_birth, nationality, qualification, experience_years, is_independent, is_women_director, other_directorships) VALUES
(1, 'DIN00123456', 'Rajendra Prasad', 'Chairman & MD', '2020-01-15', '1965-05-10', 'Indian', 'Engineering, MBA', 25, FALSE, FALSE, 2),
(1, 'DIN00123457', 'Dr. Priya Joshi', 'Independent Director', '2020-06-01', '1970-08-15', 'Indian', 'PhD, CA', 20, TRUE, TRUE, 4),
(1, 'DIN00123458', 'Anil Mehta', 'Whole-time Director', '2021-03-01', '1975-12-20', 'Indian', 'CA, MBA', 15, FALSE, FALSE, 1),
(2, 'DIN00234567', 'Mahesh Mehta', 'Chairman', '2019-06-20', '1960-03-25', 'Indian', 'Engineering', 30, FALSE, FALSE, 3),
(2, 'DIN00234568', 'Sunita Rao', 'Independent Director', '2019-12-01', '1968-09-10', 'Indian', 'CA, CS', 18, TRUE, TRUE, 5),
(3, 'DIN00345678', 'Rajesh Khanna', 'Chairman & MD', '2018-03-10', '1962-07-15', 'Indian', 'MBA', 28, FALSE, FALSE, 2),
(3, 'DIN00345679', 'Ananya Khanna', 'Executive Director', '2018-05-01', '1985-02-20', 'Indian', 'Finance Degree', 12, FALSE, TRUE, 1),
(3, 'DIN00345680', 'Prof. Raghunath', 'Independent Director', '2019-01-15', '1955-11-30', 'Indian', 'PhD', 35, TRUE, FALSE, 6);

INSERT INTO shareholding_pattern (company_id, category, shareholder_type, number_of_shares, percentage, as_on_date) VALUES
(1, 'Promoter', 'Individual/HUF', 4500000, 60, '2024-03-31'),
(1, 'Public', 'FII', 1500000, 20, '2024-03-31'),
(1, 'Public', 'DII', 750000, 10, '2024-03-31'),
(1, 'Public', 'Retail', 750000, 10, '2024-03-31'),
(2, 'Promoter', 'Corporate', 120000000, 60, '2024-03-31'),
(2, 'Public', 'FII', 40000000, 20, '2024-03-31'),
(2, 'Public', 'DII', 20000000, 10, '2024-03-31'),
(2, 'Public', 'Retail', 20000000, 10, '2024-03-31'),
(3, 'Promoter', 'Corporate', 54000000, 60, '2024-03-31'),
(3, 'Public', 'FII', 18000000, 20, '2024-03-31'),
(3, 'Public', 'DII', 9000000, 10, '2024-03-31'),
(3, 'Public', 'Retail', 9000000, 10, '2024-03-31');

INSERT INTO financial_statements (company_id, financial_year, total_revenue, net_profit, total_assets, total_liabilities, profit_after_tax, eps, roe, debt_to_equity_ratio, current_ratio, audited, audit_qualification) VALUES
(1, '2023-24', 500000000, 45000000, 300000000, 150000000, 35000000, 4.67, 15.2, 0.5, 2.1, TRUE, 'None'),
(1, '2022-23', 420000000, 38000000, 280000000, 140000000, 30000000, 4.00, 14.5, 0.6, 2.0, TRUE, 'None'),
(2, '2023-24', 1200000000, 180000000, 900000000, 400000000, 150000000, 7.50, 18.5, 0.4, 2.5, TRUE, 'None'),
(2, '2022-23', 1000000000, 150000000, 850000000, 380000000, 120000000, 6.00, 17.2, 0.5, 2.3, TRUE, 'None'),
(3, '2023-24', 2500000000, 350000000, 1800000000, 800000000, 280000000, 3.11, 16.8, 0.7, 1.8, TRUE, 'None'),
(3, '2022-23', 2200000000, 3000000000, 1650000000, 750000000, 240000000, 2.67, 15.5, 0.8, 1.7, TRUE, 'Qualified - Emphasis of Matter');

INSERT INTO audit_committee (company_id, member_name, din_number, role, is_independent, meeting_attended, appointment_date) VALUES
(1, 'Dr. Priya Joshi', 'DIN00123457', 'Chairperson', TRUE, 4, '2020-06-01'),
(1, 'Anil Mehta', 'DIN00123458', 'Member', FALSE, 4, '2021-03-01'),
(1, 'Suresh Iyer', 'DIN00123459', 'Member', TRUE, 3, '2021-06-01'),
(2, 'Sunita Rao', 'DIN00234568', 'Chairperson', TRUE, 5, '2019-12-01'),
(2, 'Mahesh Mehta', 'DIN00234567', 'Member', FALSE, 5, '2019-06-20'),
(2, 'Priya Patel', 'DIN00234569', 'Member', TRUE, 4, '2020-01-15'),
(3, 'Prof. Raghunath', 'DIN00345680', 'Chairperson', TRUE, 4, '2019-01-15'),
(3, 'Ananya Khanna', 'DIN00345679', 'Member', FALSE, 4, '2018-05-01'),
(3, 'CA Rajesh Kumar', 'DIN00345681', 'Member', TRUE, 3, '2019-06-01');

INSERT INTO statutory_compliance (company_id, compliance_type, filing_due_date, filing_actual_date, status, penalty_if_any, remarks) VALUES
(1, 'MCA Annual Return', '2024-11-30', '2024-11-25', ' Filed', 0, 'Submitted on time'),
(1, 'Income Tax Return', '2024-07-31', '2024-07-28', ' Filed', 0, 'Submitted on time'),
(1, 'GST Returns', '2024-04-20', '2024-04-18', ' Filed', 0, 'Monthly returns'),
(2, 'MCA Annual Return', '2024-11-30', '2024-11-28', ' Filed', 0, 'Submitted on time'),
(2, 'SEBI Quarterly Filing', '2024-07-15', '2024-07-10', ' Filed', 0, 'Compliant'),
(2, 'Stock Exchange Filing', '2024-04-05', '2024-04-03', ' Filed', 0, 'Intimations filed'),
(3, 'MCA Annual Return', '2024-11-30', NULL, 'Pending', 0, 'Due date approaching'),
(3, 'SEBI Annual Report', ' '2024-09-30', '2024-09-25', ' Filed', 0, 'Annual report uploaded'),
(3, 'Stock Exchange Filing', '2024-04-05', '2024-04-06', 'Late Filed', 5000, 'One day delay - penalty imposed');

-- =====================================================
-- Verify Data
-- =====================================================

SELECT 'DPDP Tables' AS Type, COUNT(*) AS Record_Count FROM customers
UNION ALL
SELECT 'Sensitive Data', COUNT(*) FROM sensitive_personal_data
UNION ALL
SELECT 'Employees', COUNT(*) FROM employee_records
UNION ALL
SELECT 'Consent Records', COUNT(*) FROM consent_records
UNION ALL
SELECT 'Company Details', COUNT(*) FROM company_details
UNION ALL
SELECT 'Board Directors', COUNT(*) FROM board_directors
UNION ALL
SELECT 'Shareholding', COUNT(*) FROM shareholding_pattern
UNION ALL
SELECT 'Financials', COUNT(*) FROM financial_statements
UNION ALL
SELECT 'Audit Committee', COUNT(*) FROM audit_committee
UNION ALL
SELECT 'Statutory Compliance', COUNT(*) FROM statutory_compliance;
