const { verifyAccessToken } = require('../utils/authUtils');
const UserModel = require('../models/userModel');

// ── Verify JWT ─────────────────────────────────────────────────────────────
async function authenticate(req, res, next) {
    try {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'No token provided' });
        }

        const token = authHeader.split(' ')[1];
        const decoded = verifyAccessToken(token);

        // Fetch fresh user from DB (in case role changed or user was deactivated)
        const user = await UserModel.findById(decoded.id);
        if (!user) {
            return res.status(401).json({ error: 'User not found or deactivated' });
        }

        req.user = user;
        next();
    } catch (err) {
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ error: 'Token expired', code: 'TOKEN_EXPIRED' });
        }
        return res.status(401).json({ error: 'Invalid token' });
    }
}

// ── RBAC: require specific roles ───────────────────────────────────────────
function requireRole(...roles) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({ error: 'Not authenticated' });
        }
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({
                error: 'Access denied',
                required: roles,
                current: req.user.role,
            });
        }
        next();
    };
}

// Convenience wrappers
const requireAdmin   = requireRole('admin');
const requireManager = requireRole('admin', 'manager');
const requireUser    = requireRole('admin', 'manager', 'user');

// ── Check 2FA completed in this session ───────────────────────────────────
function require2FA(req, res, next) {
    if (req.user.two_fa_enabled && !req.user._2fa_verified) {
        return res.status(403).json({
            error: '2FA verification required',
            code:  'REQUIRE_2FA',
        });
    }
    next();
}

module.exports = { authenticate, requireRole, requireAdmin, requireManager, requireUser, require2FA };
