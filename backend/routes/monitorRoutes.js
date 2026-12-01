const fs = require('fs');
const path = require('path');
const express = require('express');
const db = require('../config/db');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const {
  attachWatcher,
  detachWatcher,
  getDefaultDownloadsFolder,
  getActiveWatcherIds
} = require('../services/monitorService');

const router = express.Router();

router.get('/monitor/folders', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? 'SELECT * FROM monitored_folders ORDER BY id DESC'
      : 'SELECT * FROM monitored_folders WHERE user_id = ? ORDER BY id DESC';
    const folders = await db.query(sql, isAdmin ? [] : [req.user.id]);
    const activeIds = new Set(getActiveWatcherIds());
    res.json({
      folders: folders.map((f) => ({ ...f, live_watching: activeIds.has(f.id) })),
      defaultDownloadsFolder: getDefaultDownloadsFolder()
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/monitor/folders', requireAuth, async (req, res) => {
  try {
    const folderPath = path.resolve((req.body?.folderPath || '').trim());
    const isDownloads = Boolean(req.body?.isDownloadsWatch);
    const autoQuarantine = Boolean(req.body?.autoQuarantine);

    if (!fs.existsSync(folderPath) || !fs.statSync(folderPath).isDirectory()) {
      return res.status(400).json({ error: `Directory does not exist: ${folderPath}` });
    }

    const existing = await db.query(
      'SELECT * FROM monitored_folders WHERE user_id = ? AND folder_path = ?',
      [req.user.id, folderPath]
    );
    if (existing.length) {
      await db.query('UPDATE monitored_folders SET active = 1 WHERE id = ?', [existing[0].id]);
      attachWatcher(existing[0]);
      return res.json({ folder: existing[0], live_watching: true });
    }

    const ins = await db.query(
      `INSERT INTO monitored_folders (user_id, folder_path, auto_scan, auto_quarantine, is_downloads_watch, active)
       VALUES (?, ?, 1, ?, ?, 1)`,
      [req.user.id, folderPath, autoQuarantine ? 1 : 0, isDownloads ? 1 : 0]
    );
    const created = (await db.query('SELECT * FROM monitored_folders WHERE id = ?', [ins.insertId]))[0];
    const watching = attachWatcher(created);

    await db.query(
      `INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, 'MONITOR_STARTED', 'info', ?)`,
      [req.user.id, `Real-time folder monitoring enabled for ${folderPath}`]
    );

    res.status(201).json({ folder: created, live_watching: watching });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/monitor/downloads/enable', requireAuth, async (req, res) => {
  try {
    const downloadsDir = getDefaultDownloadsFolder();
    if (!fs.existsSync(downloadsDir)) {
      return res.status(404).json({ error: `Downloads folder not found: ${downloadsDir}` });
    }
    const existing = await db.query(
      'SELECT * FROM monitored_folders WHERE user_id = ? AND folder_path = ?',
      [req.user.id, downloadsDir]
    );
    let record;
    if (existing.length) {
      await db.query('UPDATE monitored_folders SET active = 1, is_downloads_watch = 1 WHERE id = ?', [existing[0].id]);
      record = (await db.query('SELECT * FROM monitored_folders WHERE id = ?', [existing[0].id]))[0];
    } else {
      const ins = await db.query(
        `INSERT INTO monitored_folders (user_id, folder_path, auto_scan, auto_quarantine, is_downloads_watch, active)
         VALUES (?, ?, 1, 0, 1, 1)`,
        [req.user.id, downloadsDir]
      );
      record = (await db.query('SELECT * FROM monitored_folders WHERE id = ?', [ins.insertId]))[0];
    }
    const watching = attachWatcher(record);
    res.json({ folder: record, live_watching: watching });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.delete('/monitor/folders/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const rows = await db.query('SELECT * FROM monitored_folders WHERE id = ?', [id]);
    if (!rows.length) return res.status(404).json({ error: 'Monitor not found.' });
    if (req.user.role !== 'admin' && rows[0].user_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    detachWatcher(id);
    await db.query('DELETE FROM monitored_folders WHERE id = ?', [id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/notifications', requireAuth, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const sql = isAdmin
      ? 'SELECT * FROM notifications ORDER BY id DESC LIMIT 40'
      : 'SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 40';
    const notifications = await db.query(sql, isAdmin ? [] : [req.user.id]);
    res.json({ notifications });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/notifications/read-all', requireAuth, async (req, res) => {
  try {
    await db.query('UPDATE notifications SET is_read = 1 WHERE user_id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/admin/overview', requireAuth, requireAdmin, async (req, res) => {
  try {
    const [usersCount] = await db.query('SELECT COUNT(*) AS count FROM users');
    const [sessionsCount] = await db.query('SELECT COUNT(*) AS count FROM scan_sessions');
    const [filesCount] = await db.query('SELECT COUNT(*) AS count FROM scanned_files');
    const [sensitiveCount] = await db.query("SELECT COUNT(*) AS count FROM scanned_files WHERE ml_label = 'sensitive' OR risk_score >= 30");
    const [quarantineCount] = await db.query("SELECT COUNT(*) AS count FROM quarantine_items WHERE status = 'quarantined'");
    const [monitorsCount] = await db.query('SELECT COUNT(*) AS count FROM monitored_folders WHERE active = 1');
    const recentLogs = await db.query(
      'SELECT l.*, u.username FROM security_logs l LEFT JOIN users u ON l.user_id = u.id ORDER BY l.id DESC LIMIT 50'
    );
    const dbStatus = db.getDbStatus();

    res.json({
      stats: {
        users: Number(usersCount?.count || 0),
        scan_sessions: Number(sessionsCount?.count || 0),
        scanned_files: Number(filesCount?.count || 0),
        sensitive_files: Number(sensitiveCount?.count || 0),
        quarantined_files: Number(quarantineCount?.count || 0),
        active_monitors: Number(monitorsCount?.count || 0)
      },
      database: dbStatus,
      logs: recentLogs
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/admin/logs', requireAuth, requireAdmin, async (req, res) => {
  const logs = await db.query(
    'SELECT l.*, u.username FROM security_logs l LEFT JOIN users u ON l.user_id = u.id ORDER BY l.id DESC LIMIT 100'
  );
  res.json({ logs });
});

module.exports = router;
