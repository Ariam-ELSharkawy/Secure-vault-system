const express = require('express');
const router = express.Router();
const multer = require('multer');
const controller = require('../controllers/documentController');
const { authenticate, requireRole } = require('../middleware/authMiddleware');

// Configure multer for memory storage (we encrypt before saving to disk)
const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024 }, // 10MB limit
    fileFilter: (req, file, cb) => {
        // Basic validation
        const allowedTypes = ['application/pdf', 'image/jpeg', 'image/png', 'text/plain', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
        if (allowedTypes.includes(file.mimetype)) {
            cb(null, true);
        } else {
            cb(new Error('Invalid file type'), false);
        }
    }
});

router.post('/upload', authenticate, upload.single('document'), controller.uploadDocument);
router.get('/my-documents', authenticate, controller.listMyDocuments);
router.get('/download/:id', authenticate, controller.downloadDocument);
router.get('/verify/:id', authenticate, controller.verifyDocument);
router.delete('/:id', authenticate, controller.deleteDocument);

// Manager/Admin can list all documents
router.get('/all', authenticate, requireRole('admin', 'manager'), async (req, res) => {
    const DocumentModel = require('../models/documentModel');
    try {
        const docs = await DocumentModel.findAll();
        res.json(docs);
    } catch (err) {
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
