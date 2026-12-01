const fs = require('fs');
const path = require('path');
const express = require('express');
const multer = require('multer');
const db = require('../config/db');
const { requireAuth } = require('../middleware/auth');
const { executeFullScan, runCppScanner } = require('../services/scannerService');
const { dispatchNotification } = require('../services/monitorService');

const router = express.Router();
const ROOT_DIR = path.resolve(__dirname, '..', '..');
const DEFAULT_SAMPLE_VAULT = path.join(ROOT_DIR, 'sample_vault');
const UPLOAD_DIR = path.join(ROOT_DIR, 'backend', 'uploads');

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, file, cb) => {
    const safeName = `${Date.now()}_${file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
    cb(null, safeName);
  }
});
const upload = multer({ storage, limits: { fileSize: 25 * 1024 * 1024 } });

router.post('/scan/run', requireAuth, async (req, res) => {
  try {
    const targetPath = (req.body?.targetPath || '').trim() || DEFAULT_SAMPLE_VAULT;
    const sortBy = ['risk', 'size', 'name'].includes(req.body?.sortBy) ? req.body.sortBy : 'risk';
    const result = await executeFullScan({
      userId: req.user.id,
      targetPath,
      triggerType: 'manual',
      sortBy,
      notifyFn: dispatchNotification
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/scan/upload', requireAuth, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded.' });
    }
    const result = await executeFullScan({
      userId: req.user.id,
      targetPath: req.file.path,
      triggerType: 'upload',
      sortBy: 'risk',
      notifyFn: dispatchNotification
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/scan/history', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? `SELECT s.*, u.username FROM scan_sessions s JOIN users u ON s.user_id = u.id ORDER BY s.id DESC LIMIT 50`
      : `SELECT s.*, u.username FROM scan_sessions s JOIN users u ON s.user_id = u.id WHERE s.user_id = ? ORDER BY s.id DESC LIMIT 50`;
    const sessions = await db.query(sql, isAdmin ? [] : [req.user.id]);
    res.json({ sessions, defaultTarget: DEFAULT_SAMPLE_VAULT });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/scan/session/:id', requireAuth, async (req, res) => {
  try {
    const sessionId = Number(req.params.id);
    const sessions = await db.query('SELECT * FROM scan_sessions WHERE id = ?', [sessionId]);
    const session = sessions[0];
    if (!session) return res.status(404).json({ error: 'Scan session not found.' });
    if (req.user.role !== 'admin' && session.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    const files = await db.query(
      'SELECT * FROM scanned_files WHERE session_id = ? ORDER BY risk_score DESC, id ASC',
      [sessionId]
    );
    res.json({ session, files });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/scan/dsa-search', requireAuth, async (req, res) => {
  try {
    const keyword = (req.query.q || '').trim();
    const targetPath = (req.query.targetPath || '').trim() || DEFAULT_SAMPLE_VAULT;
    if (!keyword) {
      return res.status(400).json({ error: 'Provide ?q=keyword for C++ Inverted Index search.' });
    }
    const cppResult = await runCppScanner(targetPath, 'risk', keyword);
    res.json({
      query: keyword,
      indexed_terms: cppResult.indexed_terms,
      matches: cppResult.search_matches || [],
      top_risky_files: cppResult.top_risky_files || [],
      exact_duplicate_groups: cppResult.exact_duplicate_groups || [],
      near_duplicate_pairs: cppResult.near_duplicate_pairs || []
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
