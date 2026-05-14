const DocumentModel = require('../models/documentModel');
const { encryptFile, decryptFile, generateHash, signData, verifySignature } = require('../utils/cryptoUtils');
const fs = require('fs').promises;
const path = require('path');

const UPLOAD_DIR = path.join(__dirname, '../../uploads/documents');

async function uploadDocument(req, res) {
    try {
        if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

        const fileBuffer = req.file.buffer;
        const hash = generateHash(fileBuffer);
        const signature = signData(hash);
        
        const { iv, encryptedData } = encryptFile(fileBuffer);
        const storedName = `${Date.now()}-${req.file.originalname}.enc`;
        const filePath = path.join(UPLOAD_DIR, storedName);

        await fs.writeFile(filePath, encryptedData);

        const doc = await DocumentModel.create({
            ownerId: req.user.id,
            originalName: req.file.originalname,
            storedName: storedName,
            mimeType: req.file.mimetype,
            sizeBytes: req.file.size,
            iv: iv,
            hash: hash,
            signature: signature
        });

        res.status(201).json({ message: 'Document uploaded and encrypted successfully', document: doc });
    } catch (err) {
        console.error('Upload error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

async function listMyDocuments(req, res) {
    try {
        const docs = await DocumentModel.findByOwner(req.user.id);
        res.json(docs);
    } catch (err) {
        res.status(500).json({ error: 'Internal server error' });
    }
}

async function downloadDocument(req, res) {
    try {
        const doc = await DocumentModel.findById(req.params.id);
        if (!doc) return res.status(404).json({ error: 'Document not found' });
        
        // Check permission: owner or manager/admin
        if (doc.owner_id !== req.user.id && req.user.role === 'user') {
            return res.status(403).json({ error: 'Access denied' });
        }

        const filePath = path.join(UPLOAD_DIR, doc.stored_name);
        const encryptedData = await fs.readFile(filePath);
        const decryptedData = decryptFile(encryptedData, doc.encryption_iv);

        res.setHeader('Content-Type', doc.mime_type);
        res.setHeader('Content-Disposition', `attachment; filename="${doc.original_name}"`);
        res.send(decryptedData);
    } catch (err) {
        console.error('Download error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

async function verifyDocument(req, res) {
    try {
        const doc = await DocumentModel.findById(req.params.id);
        if (!doc) return res.status(404).json({ error: 'Document not found' });

        const filePath = path.join(UPLOAD_DIR, doc.stored_name);
        const encryptedData = await fs.readFile(filePath);
        const decryptedData = decryptFile(encryptedData, doc.encryption_iv);
        
        const currentHash = generateHash(decryptedData);
        const isHashValid = currentHash === doc.sha256_hash;
        const isSignatureValid = verifySignature(currentHash, doc.signature);

        res.json({
            documentId: doc.id,
            originalName: doc.original_name,
            integrity: isHashValid,
            authenticity: isSignatureValid,
            status: (isHashValid && isSignatureValid) ? 'Verified' : 'Tampered'
        });
    } catch (err) {
        console.error('Verify error:', err);
        res.status(500).json({ error: 'Internal server error' });
    }
}

async function deleteDocument(req, res) {
    try {
        await DocumentModel.delete(req.params.id, req.user.id);
        res.json({ message: 'Document deleted successfully' });
    } catch (err) {
        res.status(500).json({ error: 'Internal server error' });
    }
}

module.exports = {
    uploadDocument,
    listMyDocuments,
    downloadDocument,
    verifyDocument,
    deleteDocument
};
