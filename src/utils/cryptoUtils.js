const crypto = require('crypto');
const fs = require('fs');
require('dotenv').config();

const ALGO = 'aes-256-cbc';
const KEY = Buffer.from(
    (process.env.ENCRYPTION_KEY || 'fallback_key_32_chars_long_here!').padEnd(32, '0').slice(0, 32)
);

// ── Document Encryption ────────────────────────────────────────────────────
function encryptFile(buffer) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(ALGO, KEY, iv);
    const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
    return {
        iv: iv.toString('hex'),
        encryptedData: encrypted
    };
}

function decryptFile(encryptedBuffer, ivHex) {
    const iv = Buffer.from(ivHex, 'hex');
    const decipher = crypto.createDecipheriv(ALGO, KEY, iv);
    const decrypted = Buffer.concat([decipher.update(encryptedBuffer), decipher.final()]);
    return decrypted;
}

// ── Integrity & Digital Signatures ─────────────────────────────────────────
function generateHash(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}

// For this project, we'll use HMAC as a simplified "Digital Signature" 
// or use RSA if keys are provided. Since it's a student project, 
// HMAC-SHA256 with a server secret is often acceptable, 
// but let's implement a simple RSA-like signature using a private key if possible.
// For simplicity and reliability in this environment, we'll use HMAC.
function signData(data) {
    return crypto.createHmac('sha256', process.env.JWT_SECRET)
                 .update(data)
                 .digest('hex');
}

function verifySignature(data, signature) {
    const expected = signData(data);
    return expected === signature;
}

module.exports = {
    encryptFile,
    decryptFile,
    generateHash,
    signData,
    verifySignature
};
