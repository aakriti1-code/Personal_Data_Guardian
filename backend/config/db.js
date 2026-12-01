const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const mysql = require('mysql2/promise');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
const SQLITE_PATH = path.join(DATA_DIR, 'pdg.db');

let mode = 'sqlite'; // 'mysql' | 'sqlite'
let mysqlPool = null;
let sqliteDb = null;

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expected] = parts;
  const derived = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(derived, 'hex'), Buffer.from(expected, 'hex'));
}

const SQLITE_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
  )`,
  `CREATE TABLE IF NOT EXISTS scan_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    target_path TEXT NOT NULL,
    trigger_type TEXT NOT NULL DEFAULT 'manual',
    total_files INTEGER NOT NULL DEFAULT 0,
    sensitive_files INTEGER NOT NULL DEFAULT 0,
    duplicate_groups INTEGER NOT NULL DEFAULT 0,
    avg_risk_score REAL NOT NULL DEFAULT 0,
    max_risk_score INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS scanned_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_type TEXT NOT NULL,
    extension TEXT DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    content_hash TEXT DEFAULT '',
    simhash TEXT DEFAULT '',
    entropy REAL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'Safe',
    ml_label TEXT NOT NULL DEFAULT 'non-sensitive',
    ml_confidence REAL NOT NULL DEFAULT 0,
    doc_category TEXT DEFAULT 'General',
    findings_json TEXT,
    matched_keywords_json TEXT,
    ocr_used INTEGER NOT NULL DEFAULT 0,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    duplicate_of TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'clean',
    scanned_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    details_json TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  )`,
  `CREATE TABLE IF NOT EXISTS quarantine_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    file_id INTEGER,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'quarantined',
    quarantined_at TEXT DEFAULT (datetime('now')),
    resolved_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS monitored_folders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    folder_path TEXT NOT NULL,
    auto_scan INTEGER NOT NULL DEFAULT 1,
    auto_quarantine INTEGER NOT NULL DEFAULT 0,
    is_downloads_watch INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    last_event_at TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    channel TEXT NOT NULL DEFAULT 'in_app',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'warning',
    is_read INTEGER NOT NULL DEFAULT 0,
    delivery_status TEXT NOT NULL DEFAULT 'delivered',
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    session_id INTEGER,
    report_type TEXT NOT NULL DEFAULT 'pdf',
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    is_password_protected INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`
];

async function initMySQL() {
  const host = process.env.DB_HOST || '127.0.0.1';
  const port = Number(process.env.DB_PORT || 3306);
  const user = process.env.DB_USER || 'root';
  const password = process.env.DB_PASSWORD || '';
  const database = process.env.DB_NAME || 'personal_data_guardian';

  const conn = await mysql.createConnection({ host, port, user, password, connectTimeout: 2500 });
  await conn.query(`CREATE DATABASE IF NOT EXISTS \`${database}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
  await conn.end();

  mysqlPool = mysql.createPool({
    host,
    port,
    user,
    password,
    database,
    waitForConnections: true,
    connectionLimit: 10,
    multipleStatements: true
  });

  const schemaPath = path.join(__dirname, '..', '..', 'database', 'schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8')
    .replace(/CREATE DATABASE[\s\S]*?;\s*/i, '')
    .replace(/USE\s+personal_data_guardian\s*;\s*/i, '');
  await mysqlPool.query(schemaSql);
  mode = 'mysql';
}

function initSQLite() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  sqliteDb = new DatabaseSync(SQLITE_PATH);
  sqliteDb.exec('PRAGMA foreign_keys = ON;');
  for (const stmt of SQLITE_SCHEMA_STATEMENTS) {
    sqliteDb.exec(stmt);
  }
  mode = 'sqlite';
}

async function query(sql, params = []) {
  if (mode === 'mysql') {
    const [rows] = await mysqlPool.execute(sql, params);
    return rows;
  }
  const normalized = sql.replace(/NOW\(\)/gi, "datetime('now')");
  const trimmed = normalized.trim().toUpperCase();
  const stmt = sqliteDb.prepare(normalized);
  if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
    return stmt.all(...params);
  }
  const info = stmt.run(...params);
  return {
    insertId: Number(info.lastInsertRowid || 0),
    affectedRows: Number(info.changes || 0)
  };
}

async function seedDefaultUsers() {
  const existingAdmin = await query('SELECT id FROM users WHERE email = ?', ['admin@pdg.local']);
  if (!existingAdmin.length) {
    await query(
      'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
      ['admin', 'admin@pdg.local', hashPassword('Admin@123'), 'admin']
    );
  }
  const existingUser = await query('SELECT id FROM users WHERE email = ?', ['user@pdg.local']);
  if (!existingUser.length) {
    await query(
      'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
      ['guardian_user', 'user@pdg.local', hashPassword('User@123'), 'user']
    );
  }
}

async function initDatabase() {
  const requestedMode = (process.env.DB_MODE || 'auto').toLowerCase();
  if (requestedMode === 'sqlite') {
    initSQLite();
  } else if (requestedMode === 'mysql') {
    await initMySQL();
  } else {
    try {
      await initMySQL();
    } catch (err) {
      console.log(`[DB] MySQL unavailable (${err.code || err.message}); using embedded SQLite fallback at ${SQLITE_PATH}`);
      initSQLite();
    }
  }
  await seedDefaultUsers();
  return getDbStatus();
}

function getDbStatus() {
  return {
    engine: mode === 'mysql' ? 'MySQL 8.0' : 'SQLite (MySQL-compatible fallback)',
    mode,
    sqlitePath: mode === 'sqlite' ? SQLITE_PATH : null
  };
}

module.exports = {
  initDatabase,
  query,
  getDbStatus,
  hashPassword,
  verifyPassword
};
