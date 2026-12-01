const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const db = require('../config/db');
const { resolvePythonBin } = require('./scannerService');

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(__dirname, '..', '..');
const REPORT_PY = path.join(ROOT_DIR, 'ai_engine', 'report_generator.py');
const REPORTS_DIR = path.join(ROOT_DIR, 'reports_output');

async function generateSecurityReport({ userId, username, sessionId = null, password = '' }) {
  if (!fs.existsSync(REPORTS_DIR)) {
    fs.mkdirSync(REPORTS_DIR, { recursive: true });
  }

  let session;
  if (sessionId) {
    const rows = await db.query('SELECT * FROM scan_sessions WHERE id = ?', [sessionId]);
    session = rows[0];
  } else {
    const rows = await db.query('SELECT * FROM scan_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1', [userId]);
    session = rows[0];
  }

  if (!session) {
    throw new Error('No scan session found to generate report. Run a scan first.');
  }

  const files = await db.query(
    'SELECT * FROM scanned_files WHERE session_id = ? ORDER BY risk_score DESC, file_name ASC',
    [session.id]
  );

  // Build duplicate group list
  const dupGroupsMap = new Map();
  for (const f of files) {
    if (f.is_duplicate && f.duplicate_of) {
      const grp = dupGroupsMap.get(f.duplicate_of) || [f.duplicate_of];
      grp.push(f.file_path);
      dupGroupsMap.set(f.duplicate_of, grp);
    }
  }

  const payload = {
    username,
    summary: {
      target_path: session.target_path,
      total_files: session.total_files,
      sensitive_files: session.sensitive_files,
      duplicate_groups: session.duplicate_groups,
      avg_risk_score: session.avg_risk_score,
      max_risk_score: session.max_risk_score
    },
    files: files.map((f) => ({
      file_name: f.file_name,
      file_path: f.file_path,
      risk_score: f.risk_score,
      severity: f.severity,
      ml_label: f.ml_label,
      doc_category: f.doc_category,
      findings: f.findings_json ? JSON.parse(f.findings_json) : []
    })),
    duplicates: Array.from(dupGroupsMap.values())
  };

  const tmpJson = path.join(os.tmpdir(), `pdg_report_${Date.now()}.json`);
  fs.writeFileSync(tmpJson, JSON.stringify(payload), 'utf8');

  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const isProtected = Boolean(password && password.trim().length > 0);
  const fileName = `pdg_security_report_${session.id}_${isProtected ? 'protected_' : ''}${timestamp}.pdf`;
  const outputPath = path.join(REPORTS_DIR, fileName);

  try {
    const pythonBin = resolvePythonBin();
    const args = [REPORT_PY, '--input-json', tmpJson, '--output', outputPath];
    if (isProtected) {
      args.push('--password', password.trim());
    }
    await execFileAsync(pythonBin, args, { timeout: 60000 });
  } finally {
    try { fs.unlinkSync(tmpJson); } catch (_) {}
  }

  const reportType = isProtected ? 'encrypted_pdf' : 'pdf';
  const res = await db.query(
    `INSERT INTO reports (user_id, session_id, report_type, file_name, file_path, is_password_protected)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [userId, session.id, reportType, fileName, outputPath, isProtected ? 1 : 0]
  );

  await db.query(
    `INSERT INTO security_logs (user_id, event_type, severity, message, details_json)
     VALUES (?, 'REPORT_EXPORT', 'info', ?, ?)`,
    [
      userId,
      `Exported ${isProtected ? 'password-protected ' : ''}PDF security report (${fileName})`,
      JSON.stringify({ reportId: res.insertId, sessionId: session.id, isProtected })
    ]
  );

  return {
    id: res.insertId,
    session_id: session.id,
    report_type: reportType,
    file_name: fileName,
    file_path: outputPath,
    is_password_protected: isProtected
  };
}

module.exports = {
  generateSecurityReport
};
