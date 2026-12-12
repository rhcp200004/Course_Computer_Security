-- ============================================================
--  Communication_LTD  -  PostgreSQL schema
--  Create the DB once, then load this file into it:
--     createdb communication_ltd
--     psql -U postgres -d communication_ltd -f schema.sql
-- ============================================================

-- ---- clean slate (safe to re-run) --------------------------
DROP TABLE IF EXISTS password_resets CASCADE;
DROP TABLE IF EXISTS password_history CASCADE;
DROP TABLE IF EXISTS customers CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- ---- users -------------------------------------------------
CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(100) NOT NULL UNIQUE,
    email           VARCHAR(255) NOT NULL,
    password_hash   CHAR(64)     NOT NULL,   -- HMAC-SHA256 hex
    salt            CHAR(32)     NOT NULL,    -- 16 random bytes, hex
    failed_attempts INT          NOT NULL DEFAULT 0,
    is_locked       SMALLINT     NOT NULL DEFAULT 0,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ---- password history (policy: last N passwords) -----------
CREATE TABLE password_history (
    id            SERIAL PRIMARY KEY,
    user_id       INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash CHAR(64) NOT NULL,
    salt          CHAR(32) NOT NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ---- customers (Part A, section 4) -------------------------
CREATE TABLE customers (
    id         SERIAL PRIMARY KEY,
    name       VARCHAR(255) NOT NULL,
    email      VARCHAR(255),
    package    VARCHAR(100),
    sector     VARCHAR(100),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ---- forgot-password tokens (SHA-1) ------------------------
CREATE TABLE password_resets (
    id         SERIAL PRIMARY KEY,
    user_id    INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_sha1 CHAR(40) NOT NULL,   -- SHA-1 hex
    expires_at TIMESTAMP NOT NULL,
    used       SMALLINT NOT NULL DEFAULT 0
);

-- ============================================================
--  Stored routines  -  used by the SECURE version
--  (Part B, defense #4: "Parameters or Stored procedures")
--  In PostgreSQL a routine that returns rows is a FUNCTION;
--  parameters are bound, so these are injection-safe.
-- ============================================================

-- insert a customer, return the new id
CREATE OR REPLACE FUNCTION sp_add_customer(
    p_name    VARCHAR,
    p_email   VARCHAR,
    p_package VARCHAR,
    p_sector  VARCHAR
) RETURNS INTEGER AS $$
DECLARE
    new_id INTEGER;
BEGIN
    INSERT INTO customers (name, email, package, sector)
    VALUES (p_name, p_email, p_package, p_sector)
    RETURNING id INTO new_id;
    RETURN new_id;
END;
$$ LANGUAGE plpgsql;

-- fetch a user by username
CREATE OR REPLACE FUNCTION sp_get_user_by_username(p_username VARCHAR)
RETURNS SETOF users AS $$
BEGIN
    RETURN QUERY SELECT * FROM users WHERE username = p_username;
END;
$$ LANGUAGE plpgsql;
