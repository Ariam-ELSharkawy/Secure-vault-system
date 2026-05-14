const bcrypt = require('bcryptjs');
const jwt    = require('jsonwebtoken');
const crypto = require('crypto');
require('dotenv').config();

// ── Password Policy ────────────────────────────────────────────────────────
const PASSWORD_RULES = {
    minLength:    8,
    maxLength:    128,
    requireUpper: true,   // at least one uppercase letter
    requireLower: true,   // at least one lowercase letter
    requireDigit: true,   // at least one digit
    requireSymbol: true,  // at least one special character
};

function validatePasswordPolicy(password) {
    const errors = [];

    if (password.length < PASSWORD_RULES.minLength)
        errors.push(`Password must be at least ${PASSWORD_RULES.minLength} characters long`);

    if (password.length > PASSWORD_RULES.maxLength)
        errors.push(`Password must be at most ${PASSWORD_RULES.maxLength} characters`);

    if (PASSWORD_RULES.requireUpper && !/[A-Z]/.test(password))
        errors.push('Password must contain at least one uppercase letter');

    if (PASSWORD_RULES.requireLower && !/[a-z]/.test(password))
        errors.push('Password must contain at least one lowercase letter');

    if (PASSWORD_RULES.requireDigit && !/\d/.test(password))
        errors.push('Password must contain at least one number');

    if (PASSWORD_RULES.requireSymbol && !/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password))
        errors.push('Password must contain at least one special character (!@#$%^&* ...)');

    return {
        valid: errors.length === 0,
        errors,
    };
}

// ── Bcrypt ─────────────────────────────────────────────────────────────────
const SALT_ROUNDS = 12;

async function hashPassword(password) {
    return bcrypt.hash(password, SALT_ROUNDS);
}

async function comparePassword(plainText, hash) {
    return bcrypt.compare(plainText, hash);
}

// ── JWT ────────────────────────────────────────────────────────────────────
function generateAccessToken(payload) {
    return jwt.sign(payload, process.env.JWT_SECRET, {
        expiresIn: process.env.JWT_EXPIRES_IN || '1h',
        issuer:    'secure-vault',
    });
}

function generateRefreshToken(payload) {
    return jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
        expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
        issuer:    'secure-vault',
    });
}

function verifyAccessToken(token) {
    return jwt.verify(token, process.env.JWT_SECRET, { issuer: 'secure-vault' });
}

function verifyRefreshToken(token) {
    return jwt.verify(token, process.env.JWT_REFRESH_SECRET, { issuer: 'secure-vault' });
}

function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

// ── Safe user object (strip sensitive fields) ──────────────────────────────
function sanitizeUser(user) {
    const { password_hash, two_fa_secret, oauth_id, ...safe } = user;
    return safe;
}

module.exports = {
    validatePasswordPolicy,
    hashPassword,
    comparePassword,
    generateAccessToken,
    generateRefreshToken,
    verifyAccessToken,
    verifyRefreshToken,
    hashToken,
    sanitizeUser,
};
