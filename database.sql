-- =============================================
-- Secure Document Vault - Database Schema
-- =============================================

CREATE DATABASE IF NOT EXISTS secure_vault;
USE secure_vault;

-- =============================================
-- Roles Table
-- =============================================
CREATE TABLE IF NOT EXISTS roles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name ENUM('admin', 'manager', 'user') NOT NULL UNIQUE,
    description VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Insert default roles
INSERT IGNORE INTO roles (name, description) VALUES
    ('admin',   'Full system access - manage users and roles'),
    ('manager', 'Can review and verify documents'),
    ('user',    'Can upload and manage own documents');

-- =============================================
-- Users Table
-- =============================================
CREATE TABLE IF NOT EXISTS users (
    id            VARCHAR(36) PRIMARY KEY,
    username      VARCHAR(50) UNIQUE NOT NULL,
    email         VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255),                       -- NULL for OAuth users
    role_id       INT NOT NULL DEFAULT 3,             -- default: user
    is_active     BOOLEAN DEFAULT TRUE,
    is_verified   BOOLEAN DEFAULT FALSE,

    -- OAuth
    oauth_provider ENUM('local','github','google') DEFAULT 'local',
    oauth_id       VARCHAR(255),

    -- 2FA
    two_fa_secret  VARCHAR(255),                      -- encrypted TOTP secret
    two_fa_enabled BOOLEAN DEFAULT FALSE,

    -- Password policy
    failed_login_attempts INT DEFAULT 0,
    locked_until          TIMESTAMP NULL,
    last_login            TIMESTAMP NULL,
    password_changed_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (role_id) REFERENCES roles(id)
);

-- =============================================
-- Refresh Tokens Table
-- =============================================
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id         VARCHAR(36) PRIMARY KEY,
    user_id    VARCHAR(36) NOT NULL,
    token_hash VARCHAR(255) NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- =============================================
-- Documents Table
-- =============================================
CREATE TABLE IF NOT EXISTS documents (
    id               VARCHAR(36) PRIMARY KEY,
    owner_id         VARCHAR(36) NOT NULL,
    original_name    VARCHAR(255) NOT NULL,
    stored_name      VARCHAR(255) NOT NULL,           -- encrypted filename on disk
    mime_type        VARCHAR(100) NOT NULL,
    size_bytes       BIGINT NOT NULL,
    is_encrypted     BOOLEAN DEFAULT TRUE,
    encryption_iv    VARCHAR(64),                     -- AES IV (hex)

    -- Integrity
    sha256_hash      VARCHAR(64) NOT NULL,            -- hash of original file
    signature        TEXT,                            -- digital signature
    signature_key_id VARCHAR(36),                     -- which key was used

    is_deleted       BOOLEAN DEFAULT FALSE,
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

-- =============================================
-- Audit Log Table
-- =============================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id         INT PRIMARY KEY AUTO_INCREMENT,
    user_id    VARCHAR(36),
    action     VARCHAR(100) NOT NULL,
    resource   VARCHAR(100),
    resource_id VARCHAR(36),
    ip_address VARCHAR(45),
    user_agent TEXT,
    details    JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
