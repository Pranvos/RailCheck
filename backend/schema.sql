-- Creates the 'users' table only if it does not already exist (safe to re-run on server startup)
CREATE TABLE IF NOT EXISTS users (
    -- Auto-incrementing unique integer ID (1, 2, 3...) that uniquely identifies each user row
    id SERIAL PRIMARY KEY,
    -- User's email address (max 255 characters), must be provided and cannot duplicate another account
    email VARCHAR(255) UNIQUE NOT NULL,
    -- Stores the salted cryptographic password hash (never plain text), required for every account
    password_hash TEXT NOT NULL,
    -- Automatically records the UTC timestamp when the account is created
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Stores each individual scan run and its overall security score
CREATE TABLE IF NOT EXISTS scans (
    -- Auto-incrementing unique ID for each scan run
    id SERIAL PRIMARY KEY,
    -- The website URL scanned during this run
    target_url TEXT NOT NULL,
    -- Numeric security score restricted to values from 0 through 100
    score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
    -- Letter grade summary (such as A, B, C, D, or F)
    grade VARCHAR(2) NOT NULL,
    -- Automatically records the UTC timestamp when the scan finishes
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Stores every specific issue or passed check found during a scan
CREATE TABLE IF NOT EXISTS findings (
    -- Auto-incrementing unique integer ID for each individual finding
    id SERIAL PRIMARY KEY,
    -- Links this finding to its parent scan in 'scans', deletes automatically if the scan is deleted
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    -- Risk level of the finding (for example: critical, high, medium, low, or passed)
    severity VARCHAR(20) NOT NULL,
    -- Security domain of the check (for example: headers, cookies, tls, secrets, or xss)
    category VARCHAR(50) NOT NULL,
    -- Short headline summarizing the check or issue
    title VARCHAR(255) NOT NULL,
    -- Detailed explanation of what failed or passed and why
    description TEXT NOT NULL,
    -- Optional copy-pasteable code snippet showing how to fix the issue
    fix_snippet TEXT
);

-- Stores each domain verification request
CREATE TABLE IF NOT EXISTS domain_checks (
    -- userid is allowed to be empty for now, until logins work
    -- numbers rows 1,2,3 by itself
    id SERIAL PRIMARY KEY,
    -- must match a real user, deleting the user deletes these rows
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    -- text can't be left empty
    domain TEXT NOT NULL,
    token TEXT NOT NULL,
    -- yes/no, starts as no
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    -- fills in the current time
    created_at TIMESTAMPTZ DEFAULT NOW()
);