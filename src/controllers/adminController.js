const UserModel = require('../models/userModel');
const db        = require('../config/database');

// ── Get all users (admin only) ─────────────────────────────────────────────
async function getAllUsers(req, res) {
    try {
        const users = await UserModel.getAllUsers();
        return res.status(200).json({ users });
    } catch (err) {
        console.error('getAllUsers error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Change user role ───────────────────────────────────────────────────────
async function changeUserRole(req, res) {
    try {
        const { userId } = req.params;
        const { role }   = req.body;

        const roleMap = { admin: 1, manager: 2, user: 3 };
        if (!roleMap[role]) {
            return res.status(400).json({ error: 'Invalid role. Must be admin, manager, or user' });
        }

        // Prevent admin from demoting themselves
        if (userId === req.user.id && role !== 'admin') {
            return res.status(400).json({ error: 'Cannot change your own role' });
        }

        await UserModel.updateRole(userId, roleMap[role]);
        return res.status(200).json({ message: `User role updated to ${role}` });
    } catch (err) {
        console.error('changeRole error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Deactivate / Activate user ─────────────────────────────────────────────
async function toggleUserStatus(req, res) {
    try {
        const { userId } = req.params;
        const { active }  = req.body;

        if (userId === req.user.id) {
            return res.status(400).json({ error: 'Cannot deactivate your own account' });
        }

        await UserModel.setActiveStatus(userId, active);
        return res.status(200).json({ message: `User ${active ? 'activated' : 'deactivated'}` });
    } catch (err) {
        console.error('toggleStatus error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Get all roles ──────────────────────────────────────────────────────────
async function getRoles(req, res) {
    try {
        const [roles] = await db.execute('SELECT * FROM roles');
        return res.status(200).json({ roles });
    } catch (err) {
        res.status(500).json({ error: 'Internal server error' });
    }
}

// ── Audit log ──────────────────────────────────────────────────────────────
async function getAuditLogs(req, res) {
    try {
        const limit  = parseInt(req.query.limit)  || 50;
        const offset = parseInt(req.query.offset) || 0;

        const [logs] = await db.execute(
            `SELECT al.*, u.username, u.email
             FROM audit_logs al
             LEFT JOIN users u ON al.user_id = u.id
             ORDER BY al.created_at DESC
             LIMIT ? OFFSET ?`,
            [limit, offset]
        );
        return res.status(200).json({ logs });
    } catch (err) {
        console.error('auditLogs error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

module.exports = { getAllUsers, changeUserRole, toggleUserStatus, getRoles, getAuditLogs };
