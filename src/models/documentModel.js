const db = require('../config/database');
const { v4: uuidv4 } = require('uuid');

class DocumentModel {
    static async create({ ownerId, originalName, storedName, mimeType, sizeBytes, iv, hash, signature }) {
        const id = uuidv4();
        await db.execute(
            `INSERT INTO documents (id, owner_id, original_name, stored_name, mime_type, size_bytes, encryption_iv, sha256_hash, signature)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [id, ownerId, originalName, storedName, mimeType, sizeBytes, iv, hash, signature]
        );
        return { id, originalName };
    }

    static async findById(id) {
        const [rows] = await db.execute('SELECT * FROM documents WHERE id = ? AND is_deleted = FALSE', [id]);
        return rows[0];
    }

    static async findByOwner(ownerId) {
        const [rows] = await db.execute('SELECT * FROM documents WHERE owner_id = ? AND is_deleted = FALSE ORDER BY created_at DESC', [ownerId]);
        return rows;
    }

    static async findAll() {
        const [rows] = await db.execute(
            `SELECT d.*, u.username as owner_name 
             FROM documents d 
             JOIN users u ON d.owner_id = u.id 
             WHERE d.is_deleted = FALSE 
             ORDER BY d.created_at DESC`
        );
        return rows;
    }

    static async delete(id, ownerId) {
        await db.execute('UPDATE documents SET is_deleted = TRUE WHERE id = ? AND owner_id = ?', [id, ownerId]);
    }
}

module.exports = DocumentModel;
