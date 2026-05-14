const db   = require('../config/database');
const { v4: uuidv4 } = require('uuid');

class UserModel {

    // ── Create ──────────────────────────────────────────────────────
    static async create({ username, email, passwordHash, oauthProvider = 'local', oauthId = null }) {
        const id = uuidv4();
        const [result] = await db.execute(
            `INSERT INTO users (id, username, email, password_hash, oauth_provider, oauth_id, role_id)
             VALUES (?, ?, ?, ?, ?, ?, 3)`,
            [id, username, email, passwordHash, oauthProvider, oauthId]
        );
        return { id, username, email };
    }

    // ── Find ─────────────────────────────────────────────────────────
    static async findById(id) {
        const [rows] = await db.execute(
            `SELECT u.*, r.name AS role
             FROM users u JOIN roles r ON u.role_id = r.id
             WHERE u.id = ? AND u.is_active = TRUE`,
            [id]
        );
        return rows[0] || null;
    }

    static async findByEmail(email) {
        const [rows] = await db.execute(
            `SELECT u.*, r.name AS role
             FROM users u JOIN roles r ON u.role_id = r.id
             WHERE u.email = ? AND u.is_active = TRUE`,
            [email]
        );
        return rows[0] || null;
    }

    static async findByUsername(username) {
        const [rows] = await db.execute(
            `SELECT u.*, r.name AS role
             FROM users u JOIN roles r ON u.role_id = r.id
             WHERE u.username = ?`,
            [username]
        );
        return rows[0] || null;
    }

    static async findByOAuth(provider, oauthId) {
        const [rows] = await db.execute(
            `SELECT u.*, r.name AS role
             FROM users u JOIN roles r ON u.role_id = r.id
             WHERE u.oauth_provider = ? AND u.oauth_id = ? AND u.is_active = TRUE`,
            [provider, oauthId]
        );
        return rows[0] || null;
    }

    // ── Update ───────────────────────────────────────────────────────
    static async updateLastLogin(id) {
        await db.execute(
            `UPDATE users SET last_login = NOW(), failed_login_attempts = 0 WHERE id = ?`,
            [id]
        );
    }

    static async incrementFailedAttempts(id) {
        await db.execute(
            `UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = ?`,
            [id]
        );
        const user = await this.findById(id);
        // Lock after 5 failed attempts for 15 minutes
        if (user && user.failed_login_attempts >= 5) {
            await db.execute(
                `UPDATE users SET locked_until = DATE_ADD(NOW(), INTERVAL 15 MINUTE) WHERE id = ?`,
                [id]
            );
        }
    }

    static async isLocked(id) {
        const [rows] = await db.execute(
            `SELECT locked_until FROM users WHERE id = ? AND locked_until > NOW()`,
            [id]
        );
        return rows.length > 0;
    }

    static async save2FASecret(id, encryptedSecret) {
        await db.execute(
            `UPDATE users SET two_fa_secret = ?, two_fa_enabled = FALSE WHERE id = ?`,
            [encryptedSecret, id]
        );
    }

    static async enable2FA(id) {
        await db.execute(
            `UPDATE users SET two_fa_enabled = TRUE WHERE id = ?`,
            [id]
        );
    }

    static async disable2FA(id) {
        await db.execute(
            `UPDATE users SET two_fa_enabled = FALSE, two_fa_secret = NULL WHERE id = ?`,
            [id]
        );
    }

    static async updateRole(userId, roleId) {
        await db.execute(`UPDATE users SET role_id = ? WHERE id = ?`, [roleId, userId]);
    }

    static async updatePassword(id, newPasswordHash) {
        await db.execute(
            `UPDATE users SET password_hash = ?, password_changed_at = NOW() WHERE id = ?`,
            [newPasswordHash, id]
        );
    }

    // ── Admin queries ─────────────────────────────────────────────────
    static async getAllUsers() {
        const [rows] = await db.execute(
            `SELECT u.id, u.username, u.email, r.name AS role,
                    u.is_active, u.two_fa_enabled, u.last_login, u.created_at
             FROM users u JOIN roles r ON u.role_id = r.id
             ORDER BY u.created_at DESC`
        );
        return rows;
    }

    static async setActiveStatus(userId, isActive) {
        await db.execute(`UPDATE users SET is_active = ? WHERE id = ?`, [isActive, userId]);
    }
}

module.exports = UserModel;
