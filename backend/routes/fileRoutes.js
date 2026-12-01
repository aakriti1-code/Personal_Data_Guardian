const fs = require('fs');
const path = require('path');
const express = require('express');
const db = require('../config/db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();
const ROOT_DIR = path.resolve(__dirname, '..', '..');
const QUARANTINE_DIR = path.join(ROOT_DIR, 'quarantine_vault');

if (!fs.existsSync(QUARANTINE_DIR)) {
  fs.mkdirSync(QUARANTINE_DIR, { recursive: true });
}

router.get('/files', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sessionId = req.query.sessionId ? Number(req.query.sessionId) : null;
    const search = (req.query.search || '').trim().toLowerCase();
    const severity = (req.query.severity || '').trim();

    let sql = `SELECT * FROM scanned_files WHERE 1=1`;
    const params = [];

    if (!isAdmin) {
      sql += ` AND user_id = ?`;
      params.push(req.user.id);
    }
    if (sessionId) {
      sql += ` AND session_id = ?`;
      params.push(sessionId);
    } else {
      // Latest session for user by default if no sessionId
      const latestSql = isAdmin
        ? 'SELECT id FROM scan_sessions ORDER BY id DESC LIMIT 1'
        : 'SELECT id FROM scan_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1';
      const latest = await db.query(latestSql, isAdmin ? [] : [req.user.id]);
      if (latest.length) {
        sql += ` AND session_id = ?`;
        params.push(latest[0].id);
      }
    }
    if (severity) {
      sql += ` AND severity = ?`;
      params.push(severity);
    }
    sql += ` ORDER BY risk_score DESC, id DESC LIMIT 250`;

    let files = await db.query(sql, params);
    if (search) {
      files = files.filter((f) =>
        (f.file_name || '').toLowerCase().includes(search) ||
        (f.file_path || '').toLowerCase().includes(search) ||
        (f.doc_category || '').toLowerCase().includes(search) ||
        (f.matched_keywords_json || '').toLowerCase().includes(search)
      );
    }
    res.json({ files });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/files/duplicates', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? `SELECT * FROM scanned_files WHERE is_duplicate = 1 ORDER BY id DESC LIMIT 100`
      : `SELECT * FROM scanned_files WHERE user_id = ? AND is_duplicate = 1 ORDER BY id DESC LIMIT 100`;
    const duplicates = await db.query(sql, isAdmin ? [] : [req.user.id]);
    res.json({ duplicates });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/files/:id/quarantine', requireAuth, async (req, res) => {
  try {
    const fileId = Number(req.params.id);
    const rows = await db.query('SELECT * FROM scanned_files WHERE id = ?', [fileId]);
    const fileRec = rows[0];
    if (!fileRec) return res.status(404).json({ error: 'File record not found.' });
    if (req.user.role !== 'admin' && fileRec.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (fileRec.status === 'quarantined') {
      return res.status(400).json({ error: 'File is already quarantined.' });
    }
    if (!fs.existsSync(fileRec.file_path)) {
      return res.status(404).json({ error: `Source file no longer exists on disk: ${fileRec.file_path}` });
    }

    const qName = `${Date.now()}_${fileId}_${path.basename(fileRec.file_path)}`;
    const destPath = path.join(QUARANTINE_DIR, qName);
    fs.renameSync(fileRec.file_path, destPath);

    const reason = (req.body?.reason || '').trim() || `High sensitivity risk (${fileRec.risk_score}/100, ${fileRec.severity})`;
    const qRes = await db.query(
      `INSERT INTO quarantine_items (user_id, file_id, original_path, quarantine_path, file_name, risk_score, reason, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'quarantined')`,
      [req.user.id, fileRec.id, fileRec.file_path, destPath, fileRec.file_name, fileRec.risk_score, reason]
    );
    await db.query(`UPDATE scanned_files SET status = 'quarantined' WHERE id = ?`, [fileRec.id]);
    await db.query(
      `INSERT INTO security_logs (user_id, event_type, severity, message, details_json)
       VALUES (?, 'FILE_QUARANTINED', 'warning', ?, ?)`,
      [
        req.user.id,
        `Quarantined ${fileRec.file_name} (risk ${fileRec.risk_score}/100)`,
        JSON.stringify({ fileId: fileRec.id, quarantineId: qRes.insertId, originalPath: fileRec.file_path })
      ]
    );

    res.json({ ok: true, quarantineId: qRes.insertId, quarantine_path: destPath });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/quarantine', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? `SELECT * FROM quarantine_items ORDER BY id DESC`
      : `SELECT * FROM quarantine_items WHERE user_id = ? ORDER BY id DESC`;
    const items = await db.query(sql, isAdmin ? [] : [req.user.id]);
    res.json({ items });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/quarantine/:id/restore', requireAuth, async (req, res) => {
  try {
    const qId = Number(req.params.id);
    const rows = await db.query('SELECT * FROM quarantine_items WHERE id = ?', [qId]);
    const item = rows[0];
    if (!item) return res.status(404).json({ error: 'Quarantine entry not found.' });
    if (req.user.role !== 'admin' && item.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (item.status !== 'quarantined') {
      return res.status(400).json({ error: `Item already ${item.status}.` });
    }
    if (!fs.existsSync(item.quarantine_path)) {
      return res.status(404).json({ error: 'Quarantined file missing from vault.' });
    }

    const parentDir = path.dirname(item.original_path);
    if (!fs.existsSync(parentDir)) fs.mkdirSync(parentDir, { recursive: true });
    fs.renameSync(item.quarantine_path, item.original_path);

    await db.query(`UPDATE quarantine_items SET status = 'restored', resolved_at = NOW() WHERE id = ?`, [qId]);
    if (item.file_id) {
      await db.query(`UPDATE scanned_files SET status = 'flagged' WHERE id = ?`, [item.file_id]);
    }
    await db.query(
      `INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, 'FILE_RESTORED', 'info', ?)`,
      [req.user.id, `Restored ${item.file_name} from quarantine to ${item.original_path}`]
    );
    res.json({ ok: true, restored_path: item.original_path });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.delete('/quarantine/:id', requireAuth, async (req, res) => {
  try {
    const qId = Number(req.params.id);
    const rows = await db.query('SELECT * FROM quarantine_items WHERE id = ?', [qId]);
    const item = rows[0];
    if (!item) return res.status(404).json({ error: 'Quarantine entry not found.' });
    if (req.user.role !== 'admin' && item.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (item.quarantine_path && fs.existsSync(item.quarantine_path)) {
      fs.unlinkSync(item.quarantine_path);
    }
    await db.query(`UPDATE quarantine_items SET status = 'deleted', resolved_at = NOW() WHERE id = ?`, [qId]);
    await db.query(
      `INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, 'FILE_DELETED', 'warning', ?)`,
      [req.user.id, `Permanently deleted quarantined file ${item.file_name}`]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
