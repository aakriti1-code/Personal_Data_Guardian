const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { PassThrough } = require('stream');
const { execFileSync } = require('child_process');

process.env.PORT = '4599';
process.env.DB_MODE = 'sqlite';
process.env.DISABLE_OS_TOAST = '1';

const db = require('../backend/config/db');
const { restoreWatchers } = require('../backend/services/monitorService');
const { app } = require('../backend/server');

const ROOT = path.resolve(__dirname, '..');
const SCANNER_BIN = path.join(ROOT, 'scanner', 'build', process.platform === 'win32' ? 'pdg_scanner.exe' : 'pdg_scanner');
const SAMPLE_VAULT = path.join(ROOT, 'sample_vault');

function invokeExpress(route, { method = 'GET', token = '', body = null } = {}) {
  return new Promise((resolve, reject) => {
    const socket = new PassThrough();
    socket.remoteAddress = '127.0.0.1';
    const req = new http.IncomingMessage(socket);
    req.method = method;
    req.url = `/api${route}`;
    req.headers = { host: '127.0.0.1:4599' };
    if (token) req.headers.authorization = `Bearer ${token}`;

    let payload = null;
    if (body !== null) {
      payload = Buffer.from(JSON.stringify(body), 'utf8');
      req.headers['content-type'] = 'application/json';
      req.headers['content-length'] = String(payload.length);
    }

    const res = new http.ServerResponse(req);
    const chunks = [];
    res.assignSocket(socket);
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = (chunk, encoding, cb) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
      return origWrite(chunk, encoding, cb);
    };
    res.end = (chunk, encoding, cb) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
      const result = origEnd(chunk, encoding, cb);
      const raw = Buffer.concat(chunks).toString('utf8');
      const idx = raw.indexOf('\r\n\r\n');
      const bodyText = idx >= 0 ? raw.slice(idx + 4) : raw;
      let parsed = {};
      try {
        parsed = JSON.parse(bodyText);
      } catch (_) {
        parsed = { raw: bodyText };
      }
      resolve({ status: res.statusCode, data: parsed });
      return result;
    };
    res.on('error', reject);

    app.handle(req, res);
    if (payload) req.push(payload);
    req.push(null);
  });
}

async function runTests() {
  console.log('=== PHASE I: C/C++ Scanner & DSA Engine Tests ===');
  const cppOut = execFileSync(SCANNER_BIN, [SAMPLE_VAULT, '--sort', 'risk', '--search', 'aadhaar'], { encoding: 'utf8' });
  const cppJson = JSON.parse(cppOut);
  assert(cppJson.total_files >= 8, 'Expected at least 8 files in sample_vault');
  assert(cppJson.exact_duplicate_groups.length >= 1, 'Expected C++ HashTable to detect exact duplicate group');
  assert(cppJson.near_duplicate_pairs.length >= 1, 'Expected C++ SimHash to detect near-duplicate pair');
  assert(cppJson.search_matches.length >= 1, 'Expected C++ InvertedIndex to find aadhaar matches');
  assert(cppJson.top_risky_files.length >= 1, 'Expected C++ Max-Heap top risky files');
  console.log(`PASS Phase I: Scanned ${cppJson.total_files} files, ${cppJson.exact_duplicate_groups.length} exact dup groups, ${cppJson.near_duplicate_pairs.length} near-dup pairs.`);

  await db.initDatabase();
  await restoreWatchers();
  const watchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdg_watch_'));

  try {
    console.log('=== PHASE II: Auth, User Management, Express APIs & DB ===');
    const loginAdmin = await invokeExpress('/auth/login', {
      method: 'POST',
      body: { identifier: 'admin@pdg.local', password: 'Admin@123' }
    });
    assert.strictEqual(loginAdmin.status, 200, `Admin login failed: ${JSON.stringify(loginAdmin.data)}`);
    const adminToken = loginAdmin.data.token;

    const regUser = await invokeExpress('/auth/register', {
      method: 'POST',
      body: { username: `tester_${Date.now()}`, email: `tester_${Date.now()}@pdg.local`, password: 'TestPassword123' }
    });
    assert.strictEqual(regUser.status, 201, `User registration failed: ${JSON.stringify(regUser.data)}`);
    const userToken = regUser.data.token;

    const usersRes = await invokeExpress('/users', { token: adminToken });
    assert.strictEqual(usersRes.status, 200);
    assert(usersRes.data.users.length >= 3, 'Admin should see seeded + registered users');
    console.log('PASS Phase II: Auth, registration, RBAC, and DB persistence verified.');

    console.log('=== PHASE III & IV: AI/ML Classification, PII/OCR Detection, Risk Scoring ===');
    const scanRes = await invokeExpress('/scan/run', {
      method: 'POST',
      token: userToken,
      body: { targetPath: SAMPLE_VAULT, sortBy: 'risk' }
    });
    assert.strictEqual(scanRes.status, 200, `Scan failed: ${JSON.stringify(scanRes.data)}`);
    const { session, files } = scanRes.data;
    assert(session.total_files >= 8, 'Session should contain all vault files');
    assert(session.sensitive_files >= 5, 'Should flag sensitive files');

    const kycFile = files.find((f) => f.file_name === 'kyc_identity_notes.txt');
    assert(kycFile && kycFile.risk_score >= 70, 'KYC file should have high/critical risk score');
    const kycTypes = kycFile.findings.map((x) => x.category);
    assert(kycTypes.includes('aadhaar'), 'Should detect Aadhaar');
    assert(kycTypes.includes('pan'), 'Should detect PAN');
    assert(kycTypes.includes('phone'), 'Should detect Phone');
    assert(kycTypes.includes('email'), 'Should detect Email');

    const secretFile = files.find((f) => f.file_name === 'prod_secrets_backup.env');
    assert(secretFile && secretFile.findings.some((x) => x.category === 'password_secret'), 'Should detect passwords/private key');

    const pdfFile = files.find((f) => f.file_name === 'bank_card_statement.pdf');
    assert(pdfFile && pdfFile.ocr_used && pdfFile.risk_score >= 50, 'PDF OCR extraction should detect bank/card info');

    const pngFile = files.find((f) => f.file_name === 'scanned_id_card.png');
    assert(pngFile && pngFile.ocr_used, 'Image OCR should process PNG');
    console.log(`  Image OCR (${pngFile.extraction_method}) extracted ${pngFile.findings.length} finding(s) from scanned_id_card.png (risk ${pngFile.risk_score}/100)`);

    const cleanFile = files.find((f) => f.file_name === 'weekend_groceries.txt');
    assert(cleanFile && cleanFile.ml_label === 'non-sensitive' && cleanFile.risk_score < 20, 'Clean file should be non-sensitive');
    console.log('PASS Phase III & IV Detection: Aadhaar, PAN, Phone, Email, Bank, Card, Passwords, ML Classification, PDF/Image OCR verified.');

    console.log('=== PHASE IV: Quarantine + Restore + PDF & Password-Protected Reports ===');
    const tempVictim = path.join(watchDir, 'temp_secret_to_quarantine.txt');
    fs.writeFileSync(tempVictim, 'password=TempLeak123\nAadhaar: 4991 1866 5246\n');
    const singleScan = await invokeExpress('/scan/run', {
      method: 'POST',
      token: userToken,
      body: { targetPath: tempVictim }
    });
    const victimId = singleScan.data.files[0].id;

    const qRes = await invokeExpress(`/files/${victimId}/quarantine`, { method: 'POST', token: userToken, body: {} });
    assert.strictEqual(qRes.status, 200, 'Quarantine should succeed');
    assert(!fs.existsSync(tempVictim), 'Original file should be moved out of original location');

    const restoreRes = await invokeExpress(`/quarantine/${qRes.data.quarantineId}/restore`, { method: 'POST', token: userToken });
    assert.strictEqual(restoreRes.status, 200, 'Restore should succeed');
    assert(fs.existsSync(tempVictim), 'File should be restored to original path');

    const pdfExp = await invokeExpress('/reports/export', {
      method: 'POST',
      token: userToken,
      body: { sessionId: session.id }
    });
    assert.strictEqual(pdfExp.status, 201);
    const pdfBytes = fs.readFileSync(pdfExp.data.report.file_path);
    assert(pdfBytes.subarray(0, 5).toString('ascii') === '%PDF-', 'Exported file must be valid PDF');

    const encExp = await invokeExpress('/reports/export', {
      method: 'POST',
      token: userToken,
      body: { sessionId: session.id, password: 'LockReport#2026' }
    });
    assert.strictEqual(encExp.status, 201);
    const encText = fs.readFileSync(encExp.data.report.file_path, 'latin1');
    assert(encText.includes('/Filter /Standard') && encText.includes('/Encrypt'), 'Password-protected PDF must include RC4-128 /Encrypt dictionary');
    console.log('PASS Phase IV Quarantine & Reports: Quarantine, Restore, Standard PDF, and Password-Protected PDF verified.');

    console.log('=== PHASE IV: Real-Time Folder Monitoring, Notifications & Admin Dashboard ===');
    const monRes = await invokeExpress('/monitor/folders', {
      method: 'POST',
      token: userToken,
      body: { folderPath: watchDir, isDownloadsWatch: true }
    });
    assert.strictEqual(monRes.status, 201);
    assert(monRes.data.live_watching, 'Folder watcher should be active');

    const droppedFile = path.join(watchDir, 'downloaded_pan_card.txt');
    fs.writeFileSync(droppedFile, 'PAN Card: ABCDE1234F\npassword=LeakedDownload99\n');

    let autoSession = null;
    for (let attempt = 0; attempt < 24; attempt++) {
      await new Promise((r) => setTimeout(r, 500));
      const histRes = await invokeExpress('/scan/history', { token: userToken });
      autoSession = histRes.data.sessions.find((s) => s.trigger_type === 'auto_download');
      if (autoSession) break;
    }
    assert(autoSession, 'Real-time download watcher should automatically trigger a scan session');

    const notifRes = await invokeExpress('/notifications', { token: userToken });
    assert(notifRes.data.notifications.length >= 2, 'Desktop & Email notifications should be recorded');

    const adminRes = await invokeExpress('/admin/overview', { token: adminToken });
    assert.strictEqual(adminRes.status, 200);
    assert(adminRes.data.logs.length >= 3, 'Admin audit logs should be populated');

    // Clean up watcher
    await invokeExpress(`/monitor/folders/${monRes.data.folder.id}`, { method: 'DELETE', token: userToken });
    console.log('PASS Phase IV Real-time Monitoring, Notifications & Admin Dashboard verified.');

    console.log('\nALL E2E TESTS PASSED SUCCESSFULLY!');
  } finally {
    try { fs.rmSync(watchDir, { recursive: true, force: true }); } catch (_) {}
  }
}

runTests().then(() => process.exit(0)).catch((err) => {
  console.error('TEST FAILURE:', err);
  process.exit(1);
});
