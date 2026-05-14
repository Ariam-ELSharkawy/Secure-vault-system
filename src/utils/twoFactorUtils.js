const speakeasy = require('speakeasy');
const qrcode    = require('qrcode');
const crypto    = require('crypto');
require('dotenv').config();

// AES-256 encryption for storing the 2FA secret safely in DB
const ALGO   = 'aes-256-cbc';
const ENC_KEY = Buffer.from(
    (process.env.ENCRYPTION_KEY || 'fallback_key_32_chars_long_here!').padEnd(32, '0').slice(0, 32)
);

function encryptSecret(text) {
    const iv         = crypto.randomBytes(16);
    const cipher     = crypto.createCipheriv(ALGO, ENC_KEY, iv);
    const encrypted  = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return iv.toString('hex') + ':' + encrypted.toString('hex');
}

function decryptSecret(encryptedText) {
    const [ivHex, dataHex] = encryptedText.split(':');
    const iv        = Buffer.from(ivHex, 'hex');
    const data      = Buffer.from(dataHex, 'hex');
    const decipher  = crypto.createDecipheriv(ALGO, ENC_KEY, iv);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
    return decrypted.toString('utf8');
}

// ── Generate a new TOTP secret ─────────────────────────────────────────────
function generateTOTPSecret(username) {
    const secret = speakeasy.generateSecret({
        name:   `${process.env.TOTP_ISSUER || 'SecureVault'} (${username})`,
        length: 20,
    });
    return {
        base32:    secret.base32,
        otpauth:   secret.otpauth_url,
        encrypted: encryptSecret(secret.base32),
    };
}

// ── Generate QR Code data URL ──────────────────────────────────────────────
async function generateQRCode(otpauthUrl) {
    return qrcode.toDataURL(otpauthUrl);
}

// ── Verify a TOTP token ────────────────────────────────────────────────────
function verifyTOTP(encryptedSecret, token) {
    try {
        const base32 = decryptSecret(encryptedSecret);
        return speakeasy.totp.verify({
            secret:   base32,
            encoding: 'base32',
            token:    token.toString(),
            window:   1,   // allow 1 step (30s) tolerance
        });
    } catch {
        return false;
    }
}

module.exports = { generateTOTPSecret, generateQRCode, verifyTOTP, encryptSecret, decryptSecret };
