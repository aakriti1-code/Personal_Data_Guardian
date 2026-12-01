const fs = require('fs');
const express = require('express');
const db = require('../config/db');
const { requireAuth } = require('../middleware/auth');
const { generateSecurityReport } = require('../services/reportService');

const router = express.Router();

router.get('/reports', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? `SELECT r.*, u.username FROM reports r JOIN users u ON r.user_id = u.id ORDER BY r.id DESC`
      : `SELECT r.*, u.username FROM reports r JOIN users u ON r.user_id = u.id WHERE r.user_id = ? ORDER BY r.id DESC`;
    const reports = await db.query(sql, isAdmin ? [] : [req.user.id]);
    res.json({ reports });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/reports/export', requireAuth, async (req, res) => {
  try {
    const { sessionId, password } = req.body || {};
    const report = await generateSecurityReport({
      userId: req.user.id,
      username: req.user.username,
      sessionId: sessionId ? Number(sessionId) : null,
      password: password || ''
    });
    res.status(201).json({ report });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/reports/:id/download', requireAuth, async (req, res) => {
  try {
    const reportId = Number(req.params.id);
    const rows = await db.query('SELECT * FROM reports WHERE id = ?', [reportId]);
    const report = rows[0];
    if (!report) return res.status(404).json({ error: 'Report not found.' });
    if (req.user.role !== 'admin' && report.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (!fs.existsSync(report.file_path)) {
      return res.status(404).json({ error: 'Report file missing on disk.' });
    }
    res.download(report.file_path, report.file_name);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
