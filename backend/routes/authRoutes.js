const express = require('express');
const db = require('../config/db');
const { signToken, requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();

router.post('/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body || {};
    if (!username || !email || !password || password.length < 6) {
      return res.status(400).json({ error: 'Username, valid email, and password (min 6 chars) are required.' });
    }
    const existing = await db.query('SELECT id FROM users WHERE email = ? OR username = ?', [email.trim(), username.trim()]);
    if (existing.length) {
      return res.status(409).json({ error: 'Username or email already registered.' });
    }
    const result = await db.query(
      'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
      [username.trim(), email.trim().toLowerCase(), db.hashPassword(password), 'user']
    );
    const user = { id: result.insertId, username: username.trim(), email: email.trim().toLowerCase(), role: 'user' };
    await db.query(
      'INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, ?, ?, ?)',
      [user.id, 'USER_REGISTER', 'info', `New user registered: ${user.username}`]
    );
    const token = signToken(user);
    res.status(201).json({ token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/auth/login', async (req, res) => {
  try {
    const { identifier, email, password } = req.body || {};
    const loginId = (identifier || email || '').trim();
    if (!loginId || !password) {
      return res.status(400).json({ error: 'Email/username and password are required.' });
    }
    const rows = await db.query(
      'SELECT * FROM users WHERE email = ? OR username = ? LIMIT 1',
      [loginId.toLowerCase(), loginId]
    );
    const found = rows[0];
    if (!found || !db.verifyPassword(password, found.password_hash)) {
      await db.query(
        'INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, ?, ?, ?)',
        [found ? found.id : null, 'LOGIN_FAILED', 'warning', `Failed login attempt for ${loginId}`]
      );
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    if (!found.is_active) {
      return res.status(403).json({ error: 'Account is deactivated. Contact administrator.' });
    }
    const user = { id: found.id, username: found.username, email: found.email, role: found.role };
    await db.query(
      'INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, ?, ?, ?)',
      [user.id, 'USER_LOGIN', 'info', `User logged in: ${user.username}`]
    );
    const token = signToken(user);
    res.json({ token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/auth/me', requireAuth, async (req, res) => {
  const rows = await db.query(
    'SELECT id, username, email, role, is_active, created_at FROM users WHERE id = ?',
    [req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'User not found' });
  res.json({ user: rows[0] });
});

router.get('/users', requireAuth, requireAdmin, async (req, res) => {
  const users = await db.query(
    'SELECT id, username, email, role, is_active, created_at FROM users ORDER BY id ASC'
  );
  res.json({ users });
});

router.patch('/users/:id', requireAuth, requireAdmin, async (req, res) => {
  const targetId = Number(req.params.id);
  const { role, is_active } = req.body || {};
  if (role && !['user', 'admin'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role.' });
  }
  const rows = await db.query('SELECT * FROM users WHERE id = ?', [targetId]);
  if (!rows.length) return res.status(404).json({ error: 'User not found.' });

  const newRole = role || rows[0].role;
  const newActive = typeof is_active === 'boolean' ? (is_active ? 1 : 0) : rows[0].is_active;
  await db.query('UPDATE users SET role = ?, is_active = ? WHERE id = ?', [newRole, newActive, targetId]);
  await db.query(
    'INSERT INTO security_logs (user_id, event_type, severity, message) VALUES (?, ?, ?, ?)',
    [req.user.id, 'USER_UPDATED', 'info', `Admin updated user #${targetId} (role=${newRole}, active=${newActive})`]
  );
  res.json({ ok: true });
});

module.exports = router;
