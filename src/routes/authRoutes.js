const express    = require('express');
const passport   = require('../config/passport');
const router     = express.Router();
const controller = require('../controllers/authController');
const { authenticate } = require('../middleware/authMiddleware');
const rateLimit  = require('express-rate-limit');

// Rate limiter for auth endpoints
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10,
    message: { error: 'Too many attempts. Please try again later.' },
    standardHeaders: true,
    legacyHeaders:  false,
});

// ── Local Auth ──────────────────────────────────────────────────────────────
// POST /api/auth/register
router.post('/register', authLimiter, controller.register);

// POST /api/auth/login
router.post('/login', authLimiter, controller.login);

// POST /api/auth/login/2fa  (complete login with 2FA code)
router.post('/login/2fa', authLimiter, controller.verify2FALogin);

// POST /api/auth/refresh
router.post('/refresh', controller.refreshToken);

// POST /api/auth/logout  (requires valid access token)
router.post('/logout', authenticate, controller.logout);

// GET  /api/auth/profile
router.get('/profile', authenticate, controller.getProfile);

// ── 2FA Management (authenticated) ─────────────────────────────────────────
// POST /api/auth/2fa/setup   → returns QR code
router.post('/2fa/setup', authenticate, controller.setup2FA);

// POST /api/auth/2fa/confirm → verify and activate 2FA
router.post('/2fa/confirm', authenticate, controller.confirm2FA);

// POST /api/auth/2fa/disable → disable 2FA (needs current token)
router.post('/2fa/disable', authenticate, controller.disable2FA);

// ── GitHub OAuth ────────────────────────────────────────────────────────────
// GET /api/auth/github
router.get('/github', passport.authenticate('github', { session: false, scope: ['user:email'] }));

// GET /api/auth/github/callback
router.get('/github/callback',
    passport.authenticate('github', { session: false, failureRedirect: '/login?error=github_failed' }),
    controller.oauthCallback
);

// ── Google OAuth ────────────────────────────────────────────────────────────
// GET /api/auth/google
router.get('/google', passport.authenticate('google', { session: false, scope: ['profile', 'email'] }));

// GET /api/auth/google/callback
router.get('/google/callback',
    passport.authenticate('google', { session: false, failureRedirect: '/login?error=google_failed' }),
    controller.oauthCallback
);

module.exports = router;
