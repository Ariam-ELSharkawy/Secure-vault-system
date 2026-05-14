const express    = require('express');
const router     = express.Router();
const controller = require('../controllers/adminController');
const { authenticate, requireAdmin } = require('../middleware/authMiddleware');

// All admin routes require authentication + admin role
router.use(authenticate, requireAdmin);

// GET  /api/admin/users
router.get('/users', controller.getAllUsers);

// PATCH /api/admin/users/:userId/role
router.patch('/users/:userId/role', controller.changeUserRole);

// PATCH /api/admin/users/:userId/status
router.patch('/users/:userId/status', controller.toggleUserStatus);

// GET  /api/admin/roles
router.get('/roles', controller.getRoles);

// GET  /api/admin/audit-logs
router.get('/audit-logs', controller.getAuditLogs);

module.exports = router;
