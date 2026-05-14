const UserModel  = require('../models/userModel');
const db         = require('../config/database');
const {
    validatePasswordPolicy,
    hashPassword,
    comparePassword,
    generateAccessToken,
    generateRefreshToken,
    verifyRefreshToken,
    hashToken,
    sanitizeUser,
} = require('../utils/authUtils');
const {
    generateTOTPSecret,
    generateQRCode,
    verifyTOTP,
} = require('../utils/twoFactorUtils');
const { v4: uuidv4 } = require('uuid');

// ── Register ───────────────────────────────────────────────────────────────
async function register(req, res) {
    try {
        const { username, email, password } = req.body;

        // 1. Validate required fields
        if (!username || !email || !password) {
            return res.status(400).json({ error: 'username, email, and password are required' });
        }

        // 2. Password policy
        const policy = validatePasswordPolicy(password);
        if (!policy.valid) {
            return res.status(400).json({ error: 'Password policy violation', details: policy.errors });
        }

        // 3. Check duplicates
        const existingEmail = await UserModel.findByEmail(email);
        if (existingEmail) return res.status(409).json({ error: 'Email already in use' });

        const existingUsername = await UserModel.findByUsername(username);
        if (existingUsername) return res.status(409).json({ error: 'Username already taken' });

        // 4. Hash and create
        const passwordHash = await hashPassword(password);
        const user = await UserModel.create({ username, email, passwordHash });

        return res.status(201).json({
            message: 'User registered successfully',
            user: { id: user.id, username: user.username, email: user.email },
        });
    } catch (err) {
        console.error('Register error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Login ──────────────────────────────────────────────────────────────────
async function login(req, res) {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required' });
        }

        // 1. Find user
        const user = await UserModel.findByEmail(email);
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // 2. Check if OAuth-only account
        if (!user.password_hash) {
            return res.status(401).json({ error: 'This account uses OAuth login. Please use GitHub or Google.' });
        }

        // 3. Check account lock
        const locked = await UserModel.isLocked(user.id);
        if (locked) {
            return res.status(423).json({ error: 'Account temporarily locked due to too many failed attempts. Try again in 15 minutes.' });
        }

        // 4. Verify password
        const valid = await comparePassword(password, user.password_hash);
        if (!valid) {
            await UserModel.incrementFailedAttempts(user.id);
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // 5. 2FA check
        if (user.two_fa_enabled) {
            // Return a short-lived partial token — 2FA must be completed
            const partial = generateAccessToken({ id: user.id, partial: true, twoFARequired: true });
            return res.status(200).json({
                message:      '2FA verification required',
                twoFARequired: true,
                partialToken: partial,
            });
        }

        // 6. Issue tokens
        await UserModel.updateLastLogin(user.id);
        const payload      = { id: user.id, email: user.email, role: user.role };
        const accessToken  = generateAccessToken(payload);
        const refreshToken = generateRefreshToken({ id: user.id });

        // Store hashed refresh token
        await db.execute(
            `INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 7 DAY))`,
            [uuidv4(), user.id, hashToken(refreshToken)]
        );

        return res.status(200).json({
            message:      'Login successful',
            accessToken,
            refreshToken,
            user:         sanitizeUser(user),
        });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Verify 2FA after login ─────────────────────────────────────────────────
async function verify2FALogin(req, res) {
    try {
        const { partialToken, token } = req.body;
        if (!partialToken || !token) {
            return res.status(400).json({ error: 'partialToken and token are required' });
        }

        let decoded;
        try {
            decoded = require('../utils/authUtils').verifyAccessToken(partialToken);
        } catch {
            return res.status(401).json({ error: 'Invalid or expired partial token' });
        }

        if (!decoded.partial || !decoded.twoFARequired) {
            return res.status(400).json({ error: 'Not a 2FA partial token' });
        }

        const user = await UserModel.findById(decoded.id);
        if (!user) return res.status(401).json({ error: 'User not found' });

        const valid = verifyTOTP(user.two_fa_secret, token);
        if (!valid) return res.status(401).json({ error: 'Invalid 2FA code' });

        await UserModel.updateLastLogin(user.id);
        const payload     = { id: user.id, email: user.email, role: user.role };
        const accessToken = generateAccessToken(payload);
        const refreshToken = generateRefreshToken({ id: user.id });

        await db.execute(
            `INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 7 DAY))`,
            [uuidv4(), user.id, hashToken(refreshToken)]
        );

        return res.status(200).json({
            message: '2FA verified. Login successful.',
            accessToken,
            refreshToken,
            user: sanitizeUser(user),
        });
    } catch (err) {
        console.error('2FA verify error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Refresh Access Token ───────────────────────────────────────────────────
async function refreshToken(req, res) {
    try {
        const { refreshToken: token } = req.body;
        if (!token) return res.status(400).json({ error: 'Refresh token required' });

        let decoded;
        try {
            decoded = verifyRefreshToken(token);
        } catch {
            return res.status(401).json({ error: 'Invalid or expired refresh token' });
        }

        // Check token is in DB (not revoked)
        const [rows] = await db.execute(
            `SELECT * FROM refresh_tokens
             WHERE user_id = ? AND token_hash = ? AND expires_at > NOW()`,
            [decoded.id, hashToken(token)]
        );
        if (!rows.length) return res.status(401).json({ error: 'Refresh token revoked or expired' });

        const user = await UserModel.findById(decoded.id);
        if (!user) return res.status(401).json({ error: 'User not found' });

        const newAccessToken = generateAccessToken({ id: user.id, email: user.email, role: user.role });
        return res.status(200).json({ accessToken: newAccessToken });
    } catch (err) {
        console.error('Refresh error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Logout ─────────────────────────────────────────────────────────────────
async function logout(req, res) {
    try {
        const { refreshToken: token } = req.body;
        if (token) {
            // Revoke the refresh token
            await db.execute(
                `DELETE FROM refresh_tokens WHERE user_id = ? AND token_hash = ?`,
                [req.user.id, hashToken(token)]
            );
        }
        return res.status(200).json({ message: 'Logged out successfully' });
    } catch (err) {
        console.error('Logout error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── OAuth Callback handler (used by both GitHub & Google) ─────────────────
function oauthCallback(req, res) {
    try {
        const user = req.user;
        const payload     = { id: user.id, email: user.email, role: user.role };
        const accessToken = generateAccessToken(payload);
        const refreshTok  = generateRefreshToken({ id: user.id });

        // Redirect to frontend with tokens in query params (frontend stores them)
        const redirectUrl = `${process.env.CLIENT_URL}/oauth/callback?accessToken=${accessToken}&refreshToken=${refreshTok}`;
        res.redirect(redirectUrl);
    } catch (err) {
        console.error('OAuth callback error:', err);
        res.redirect(`${process.env.CLIENT_URL}/login?error=oauth_failed`);
    }
}

// ── 2FA Setup (Enable) ─────────────────────────────────────────────────────
async function setup2FA(req, res) {
    try {
        const user   = req.user;
        const secret = generateTOTPSecret(user.username);
        const qr     = await generateQRCode(secret.otpauth);

        // Save encrypted secret (not enabled yet — user must verify first)
        await UserModel.save2FASecret(user.id, secret.encrypted);

        return res.status(200).json({
            message:   'Scan the QR code with Google Authenticator, then verify with a code',
            qrCode:    qr,           // data:image/png;base64,...
            manualKey: secret.base32, // for manual entry
        });
    } catch (err) {
        console.error('2FA setup error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── 2FA Verify & Activate ──────────────────────────────────────────────────
async function confirm2FA(req, res) {
    try {
        const { token } = req.body;
        if (!token) return res.status(400).json({ error: 'Token is required' });

        const user = await UserModel.findById(req.user.id);
        if (!user.two_fa_secret) {
            return res.status(400).json({ error: 'Please setup 2FA first' });
        }

        const valid = verifyTOTP(user.two_fa_secret, token);
        if (!valid) return res.status(400).json({ error: 'Invalid code. Try again.' });

        await UserModel.enable2FA(user.id);
        return res.status(200).json({ message: '2FA enabled successfully' });
    } catch (err) {
        console.error('2FA confirm error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── 2FA Disable ────────────────────────────────────────────────────────────
async function disable2FA(req, res) {
    try {
        const { token } = req.body;
        if (!token) return res.status(400).json({ error: 'Current 2FA token required to disable' });

        const user = await UserModel.findById(req.user.id);
        const valid = verifyTOTP(user.two_fa_secret, token);
        if (!valid) return res.status(401).json({ error: 'Invalid 2FA code' });

        await UserModel.disable2FA(user.id);
        return res.status(200).json({ message: '2FA disabled' });
    } catch (err) {
        console.error('2FA disable error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Get current user profile ───────────────────────────────────────────────
async function getProfile(req, res) {
    return res.status(200).json({ user: sanitizeUser(req.user) });
}

module.exports = {
    register,
    login,
    verify2FALogin,
    refreshToken,
    logout,
    oauthCallback,
    setup2FA,
    confirm2FA,
    disable2FA,
    getProfile,
};
