const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const db = require('../config/db');

const execFileAsync = promisify(execFile);

const ROOT_DIR = path.resolve(__dirname, '..', '..');
const SCANNER_BIN = process.platform === 'win32'
  ? path.join(ROOT_DIR, 'scanner', 'build', 'pdg_scanner.exe')
  : path.join(ROOT_DIR, 'scanner', 'build', 'pdg_scanner');
const ANALYZER_PY = path.join(ROOT_DIR, 'ai_engine', 'analyzer.py');

function resolvePythonBin() {
  if (process.env.PYTHON_BIN && fs.existsSync(process.env.PYTHON_BIN)) {
    return process.env.PYTHON_BIN;
  }
  const candidates = [
    path.join(os.homedir(), 'AppData', 'Local', 'Programs', 'Python', 'Python314', 'python.exe'),
    path.join(os.homedir(), 'AppData', 'Local', 'Programs', 'Python', 'Python312', 'python.exe'),
    'python3',
    'python'
  ];
  for (const c of candidates) {
    if (!c.includes(path.sep) || fs.existsSync(c)) {
      return c;
    }
  }
  return 'python';
}

async function runCppScanner(targetPath, sortBy = 'risk', searchQuery = '') {
  if (!fs.existsSync(SCANNER_BIN)) {
    throw new Error(`Compiled C/C++ scanner not found at ${SCANNER_BIN}`);
  }
  const args = [targetPath, '--sort', sortBy];
  if (searchQuery) {
    args.push('--search', searchQuery);
  }
  const { stdout } = await execFileAsync(SCANNER_BIN, args, { maxBuffer: 20 * 1024 * 1024 });
  return JSON.parse(stdout);
}

async function runPythonAnalyzerOnScannerJson(scannerResult) {
  const pythonBin = resolvePythonBin();
  const tmpFile = path.join(os.tmpdir(), `pdg_scan_${Date.now()}_${Math.random().toString(16).slice(2)}.json`);
  fs.writeFileSync(tmpFile, JSON.stringify(scannerResult), 'utf8');
  try {
    const { stdout } = await execFileAsync(pythonBin, [ANALYZER_PY, '--scanner-json', tmpFile], {
      maxBuffer: 20 * 1024 * 1024,
      timeout: 120000
    });
    return JSON.parse(stdout);
  } finally {
    try { fs.unlinkSync(tmpFile); } catch (_) {}
  }
}

async function executeFullScan({ userId, targetPath, triggerType = 'manual', sortBy = 'risk', notifyFn = null }) {
  const resolvedTarget = path.resolve(targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${resolvedTarget}`);
  }

  const startedAt = Date.now();
  const cppData = await runCppScanner(resolvedTarget, sortBy);
  const pyData = await runPythonAnalyzerOnScannerJson(cppData);

  const pyMap = new Map();
  for (const f of pyData.files || []) {
    pyMap.set(path.normalize(f.path), f);
  }

  // Build duplicate map from C++ Hash Table output
  const duplicateOfMap = new Map();
  for (const group of cppData.exact_duplicate_groups || []) {
    if (group.length > 1) {
      const primary = group[0];
      for (let i = 1; i < group.length; i++) {
        duplicateOfMap.set(path.normalize(group[i]), primary);
      }
    }
  }

  const mergedFiles = (cppData.files || []).map((cf) => {
    const norm = path.normalize(cf.path);
    const pf = pyMap.get(norm) || {};
    const dupOf = duplicateOfMap.get(norm) || '';
    const riskScore = Number(pf.risk_score ?? 0);
    const severity = pf.severity || 'Safe';
    const isSensitive = (pf.ml_label === 'sensitive') || riskScore >= 30;
    return {
      file_name: cf.name,
      file_path: cf.path,
      file_type: cf.file_type,
      extension: cf.extension,
      size_bytes: cf.size_bytes,
      content_hash: cf.content_hash,
      simhash: cf.simhash,
      entropy: cf.entropy,
      risk_score: riskScore,
      severity,
      ml_label: pf.ml_label || 'non-sensitive',
      ml_confidence: Number(pf.ml_confidence ?? 0.5),
      doc_category: pf.doc_category || 'General',
      findings: pf.findings || [],
      matched_keywords: pf.matched_keywords || cf.matched_keywords || [],
      warnings: pf.warnings || [],
      ocr_used: Boolean(pf.ocr_used),
      extraction_method: pf.extraction_method || 'direct',
      is_duplicate: Boolean(dupOf),
      duplicate_of: dupOf,
      status: isSensitive ? 'flagged' : 'clean'
    };
  });

  const totalFiles = mergedFiles.length;
  const sensitiveFiles = mergedFiles.filter((f) => f.risk_score >= 30 || f.ml_label === 'sensitive').length;
  const duplicateGroups = (cppData.exact_duplicate_groups || []).length;
  const avgRisk = totalFiles
    ? Number((mergedFiles.reduce((acc, f) => acc + f.risk_score, 0) / totalFiles).toFixed(2))
    : 0;
  const maxRisk = totalFiles ? Math.max(...mergedFiles.map((f) => f.risk_score)) : 0;
  const durationMs = Date.now() - startedAt;

  const sessionRes = await db.query(
    `INSERT INTO scan_sessions
      (user_id, target_path, trigger_type, total_files, sensitive_files, duplicate_groups, avg_risk_score, max_risk_score, duration_ms, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed')`,
    [userId, resolvedTarget, triggerType, totalFiles, sensitiveFiles, duplicateGroups, avgRisk, maxRisk, durationMs]
  );
  const sessionId = sessionRes.insertId;

  for (const f of mergedFiles) {
    const fileRes = await db.query(
      `INSERT INTO scanned_files
        (session_id, user_id, file_name, file_path, file_type, extension, size_bytes, content_hash, simhash, entropy,
         risk_score, severity, ml_label, ml_confidence, doc_category, findings_json, matched_keywords_json,
         ocr_used, is_duplicate, duplicate_of, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        sessionId, userId, f.file_name, f.file_path, f.file_type, f.extension, f.size_bytes,
        f.content_hash, f.simhash, f.entropy, f.risk_score, f.severity, f.ml_label, f.ml_confidence,
        f.doc_category, JSON.stringify(f.findings), JSON.stringify(f.matched_keywords),
        f.ocr_used ? 1 : 0, f.is_duplicate ? 1 : 0, f.duplicate_of, f.status
      ]
    );
    f.id = fileRes.insertId;
  }

  await db.query(
    `INSERT INTO security_logs (user_id, event_type, severity, message, details_json)
     VALUES (?, ?, ?, ?, ?)`,
    [
      userId,
      triggerType === 'manual' ? 'MANUAL_SCAN' : 'AUTO_SCAN',
      maxRisk >= 55 ? 'warning' : 'info',
      `Scanned ${totalFiles} file(s) in ${resolvedTarget}; ${sensitiveFiles} sensitive file(s) detected (max risk ${maxRisk}/100).`,
      JSON.stringify({ sessionId, totalFiles, sensitiveFiles, duplicateGroups, maxRisk, durationMs })
    ]
  );

  // Dispatch alerts if high/critical risk detected
  const highRiskFiles = mergedFiles.filter((f) => f.risk_score >= 55);
  if (highRiskFiles.length > 0 && notifyFn) {
    await notifyFn({
      userId,
      title: `Sensitive Data Alert (${highRiskFiles.length} high-risk file${highRiskFiles.length > 1 ? 's' : ''})`,
      message: `${highRiskFiles.map((x) => `${x.file_name} (${x.risk_score}/100)`).slice(0, 3).join(', ')} triggered ${triggerType} alert.`,
      severity: maxRisk >= 80 ? 'critical' : 'warning'
    });
  }

  return {
    session: {
      id: sessionId,
      target_path: resolvedTarget,
      trigger_type: triggerType,
      total_files: totalFiles,
      sensitive_files: sensitiveFiles,
      duplicate_groups: duplicateGroups,
      avg_risk_score: avgRisk,
      max_risk_score: maxRisk,
      duration_ms: durationMs
    },
    dsa_metrics: {
      indexed_terms: cppData.indexed_terms,
      cpp_duration_ms: cppData.scan_duration_ms,
      top_risky_files: cppData.top_risky_files || [],
      exact_duplicate_groups: cppData.exact_duplicate_groups || [],
      near_duplicate_pairs: cppData.near_duplicate_pairs || []
    },
    files: mergedFiles
  };
}

module.exports = {
  resolvePythonBin,
  runCppScanner,
  executeFullScan
};
