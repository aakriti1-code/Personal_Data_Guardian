let cachedFiles = [];
let latestDsaMetrics = null;

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function setupNavigation() {
  const buttons = document.querySelectorAll('.nav-item');
  const sections = document.querySelectorAll('.page-section');
  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      buttons.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const targetId = btn.dataset.section;
      sections.forEach((sec) => sec.classList.toggle('hidden', sec.id !== targetId));
      if (targetId === 'adminSection' && typeof window.loadAdminDashboard === 'function') {
        window.loadAdminDashboard();
      }
    });
  });
}

function updateSecurityBanner(session, files) {
  const banner = document.getElementById('securityStatusBanner');
  const pill = document.getElementById('securityStatusPill');
  const text = document.getElementById('securityStatusText');
  const meta = document.getElementById('scanMetaText');
  const warnBox = document.getElementById('warningMessagesBox');

  banner.classList.remove('status-safe', 'status-warn', 'status-danger');
  if (!session) {
    banner.classList.add('status-safe');
    pill.textContent = 'STATUS: READY';
    text.textContent = 'Click "Scan Now" to scan sample_vault or any local folder.';
    warnBox.classList.add('hidden');
    return;
  }

  const maxRisk = Number(session.max_risk_score || 0);
  if (maxRisk >= 55) {
    banner.classList.add('status-danger');
    pill.textContent = 'STATUS: CRITICAL EXPOSURE';
    text.textContent = `${session.sensitive_files} sensitive file(s) detected. Immediate quarantine recommended.`;
  } else if (maxRisk >= 30) {
    banner.classList.add('status-warn');
    pill.textContent = 'STATUS: WARNING';
    text.textContent = `${session.sensitive_files} file(s) contain moderate personal data risks.`;
  } else {
    banner.classList.add('status-safe');
    pill.textContent = 'STATUS: PROTECTED';
    text.textContent = 'No high-risk sensitive exposures detected in the latest scan.';
  }
  meta.textContent = `Target: ${session.target_path} (${session.duration_ms} ms)`;

  const warnings = [];
  for (const f of files) {
    if (f.risk_score >= 30) {
      let findings = [];
      try {
        findings = typeof f.findings === 'object' ? f.findings : JSON.parse(f.findings_json || '[]');
      } catch (_) {}
      const labels = [...new Set((findings || []).map((x) => x.type))];
      if (labels.length) {
        warnings.push(`${f.file_name} (${f.risk_score}/100): ${labels.join(', ')}`);
      }
    }
  }

  if (warnings.length) {
    warnBox.innerHTML = `<strong>Warning Messages:</strong><br/>${warnings.slice(0, 6).map(escapeHtml).join('<br/>')}`;
    warnBox.classList.remove('hidden');
  } else {
    warnBox.classList.add('hidden');
  }
}

function renderOverview(session, files) {
  document.getElementById('kpiTotalFiles').textContent = session ? session.total_files : files.length;
  document.getElementById('kpiSensitiveFiles').textContent = session
    ? session.sensitive_files
    : files.filter((f) => f.risk_score >= 30).length;
  document.getElementById('kpiRiskScore').textContent = session
    ? `${session.max_risk_score} / ${session.avg_risk_score}`
    : '0 / 0';
  document.getElementById('kpiDuplicates').textContent = session ? session.duplicate_groups : 0;

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Safe: 0 };
  for (const f of files) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  const total = files.length || 1;
  const colors = { Critical: '#dc2626', High: '#ea580c', Medium: '#eab308', Low: '#3b82f6', Safe: '#10b981' };
  const barsHtml = Object.entries(counts)
    .map(([sev, n]) => {
      const pct = Math.round((n / total) * 100);
      return `
        <div class="bar-row">
          <span>${sev}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${colors[sev]}"></div></div>
          <span>${n}</span>
        </div>`;
    })
    .join('');
  document.getElementById('severityBars').innerHTML = barsHtml;
}

function renderFilesTable() {
  const q = document.getElementById('fileFilterInput').value.trim().toLowerCase();
  const sev = document.getElementById('severityFilterSelect').value;

  const filtered = cachedFiles.filter((f) => {
    if (sev && f.severity !== sev) return false;
    if (q) {
      const hay = `${f.file_name} ${f.file_path} ${f.doc_category} ${JSON.stringify(f.matched_keywords || f.matched_keywords_json || '')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const tbody = document.getElementById('filesTableBody');
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">No matching files found.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered
    .map((f) => {
      let findings = [];
      try {
        findings = Array.isArray(f.findings) ? f.findings : JSON.parse(f.findings_json || '[]');
      } catch (_) {}
      const findingTags = findings.slice(0, 4).map((x) => `${escapeHtml(x.type)} (${escapeHtml(x.masked_value)})`).join('<br/>') || '<span class="muted">None</span>';
      const ocrTag = f.ocr_used ? '<span class="chip">OCR</span>' : '';
      const dupTag = f.is_duplicate ? '<span class="chip">Duplicate</span>' : '';
      const qBtn = f.status !== 'quarantined'
        ? `<button class="btn btn-danger btn-xs" onclick="quarantineFile(${f.id})">Quarantine</button>`
        : '<span class="muted">Isolated</span>';

      return `
        <tr>
          <td>
            <strong>${escapeHtml(f.file_name)}</strong> ${ocrTag} ${dupTag}<br/>
            <small class="muted">${escapeHtml(f.file_path)}</small>
          </td>
          <td>
            <strong>${f.risk_score}</strong>/100<br/>
            <span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          </td>
          <td>
            <strong>${escapeHtml(f.ml_label)}</strong> (${Math.round((f.ml_confidence || 0) * 100)}%)<br/>
            <small class="muted">${escapeHtml(f.doc_category)}</small>
          </td>
          <td>${findingTags}</td>
          <td>${escapeHtml(f.status)}</td>
          <td>${qBtn}</td>
        </tr>`;
    })
    .join('');
}

function renderDuplicates() {
  const container = document.getElementById('duplicatesContainer');
  const exact = latestDsaMetrics?.exact_duplicate_groups || [];
  const near = latestDsaMetrics?.near_duplicate_pairs || [];

  let html = '';
  if (exact.length) {
    html += '<h4>Exact Duplicate Groups (C++ Hash Table)</h4>';
    html += exact.map((grp, i) => `<div class="feed-item"><div><strong>Group #${i + 1}</strong><br/><small class="muted">${grp.map(escapeHtml).join('<br/>')}</small></div></div>`).join('');
  }
  if (near.length) {
    html += '<h4 style="margin-top:14px;">Near-Duplicate / Similar Files (SimHash Hamming Distance)</h4>';
    html += near.map((p) => `<div class="feed-item"><div><strong>Hamming Distance: ${p.hamming_distance} bits</strong><br/><small class="muted">${escapeHtml(p.file_a)} &harr; ${escapeHtml(p.file_b)}</small></div></div>`).join('');
  }
  if (!html) {
    const dbDups = cachedFiles.filter((f) => f.is_duplicate);
    if (dbDups.length) {
      html = dbDups.map((f) => `<div class="feed-item"><div><strong>${escapeHtml(f.file_name)}</strong><br/><small class="muted">Duplicate of ${escapeHtml(f.duplicate_of)}</small></div></div>`).join('');
    } else {
      html = '<p class="muted">No exact or near-duplicate files detected in the current scan.</p>';
    }
  }
  container.innerHTML = html;
}

async function quarantineFile(fileId) {
  try {
    await PDG_API.request(`/files/${fileId}/quarantine`, { method: 'POST', body: JSON.stringify({}) });
    showToast('File moved to quarantine vault.');
    await refreshLatestData();
  } catch (err) {
    showToast(err.message);
  }
}

async function restoreQuarantine(id) {
  try {
    await PDG_API.request(`/quarantine/${id}/restore`, { method: 'POST' });
    showToast('File restored to original path.');
    await refreshLatestData();
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteQuarantine(id) {
  try {
    await PDG_API.request(`/quarantine/${id}`, { method: 'DELETE' });
    showToast('Quarantined file permanently deleted.');
    await loadQuarantine();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadQuarantine() {
  const { items } = await PDG_API.request('/quarantine');
  const tbody = document.getElementById('quarantineTableBody');
  if (!items.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">Quarantine vault is empty.</td></tr>';
    return;
  }
  tbody.innerHTML = items
    .map((q) => `
      <tr>
        <td><strong>${escapeHtml(q.file_name)}</strong></td>
        <td><small class="muted">${escapeHtml(q.original_path)}</small></td>
        <td>${q.risk_score}/100</td>
        <td>${escapeHtml(q.reason)}</td>
        <td>${escapeHtml(q.status)}</td>
        <td>
          ${q.status === 'quarantined'
            ? `<button class="btn btn-secondary btn-xs" onclick="restoreQuarantine(${q.id})">Restore</button>
               <button class="btn btn-danger btn-xs" onclick="deleteQuarantine(${q.id})">Delete</button>`
            : '<span class="muted">Resolved</span>'}
        </td>
      </tr>`)
    .join('');
}

async function loadMonitors() {
  const { folders, defaultDownloadsFolder } = await PDG_API.request('/monitor/folders');
  const inp = document.getElementById('monitorFolderInput');
  if (!inp.placeholder.includes(defaultDownloadsFolder)) {
    inp.placeholder = `Folder path (e.g. ${defaultDownloadsFolder})`;
  }
  const tbody = document.getElementById('monitorsTableBody');
  if (!folders.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">No folders currently watched.</td></tr>';
    return;
  }
  tbody.innerHTML = folders
    .map((m) => `
      <tr>
        <td>${escapeHtml(m.folder_path)}</td>
        <td>${m.is_downloads_watch ? 'Downloads Auto-Scan' : 'Real-Time Folder'}</td>
        <td>${m.live_watching ? '<span class="sev-badge sev-Safe">ACTIVE</span>' : '<span class="sev-badge sev-Medium">PAUSED</span>'}</td>
        <td><small class="muted">${escapeHtml(m.last_event_at || 'No events yet')}</small></td>
        <td><button class="btn btn-danger btn-xs" onclick="removeMonitor(${m.id})">Stop</button></td>
      </tr>`)
    .join('');
}

async function removeMonitor(id) {
  await PDG_API.request(`/monitor/folders/${id}`, { method: 'DELETE' });
  showToast('Folder monitor stopped.');
  await loadMonitors();
}

async function loadHistoryAndReports() {
  const [{ sessions, defaultTarget }, { reports }] = await Promise.all([
    PDG_API.request('/scan/history'),
    PDG_API.request('/reports')
  ]);

  const targetInp = document.getElementById('scanTargetInput');
  if (!targetInp.value && defaultTarget) {
    targetInp.placeholder = `Default: ${defaultTarget}`;
  }

  const sel = document.getElementById('reportSessionSelect');
  sel.innerHTML = sessions.length
    ? sessions.map((s) => `<option value="${s.id}">#${s.id} — ${escapeHtml(s.target_path)} (${s.sensitive_files}/${s.total_files} sensitive)</option>`).join('')
    : '<option value="">No scan sessions available</option>';

  const histBody = document.getElementById('historyTableBody');
  histBody.innerHTML = sessions.length
    ? sessions.map((s) => `
      <tr>
        <td>#${s.id}</td>
        <td><small>${escapeHtml(s.target_path)}</small></td>
        <td>${escapeHtml(s.trigger_type)}</td>
        <td>${s.total_files}</td>
        <td>${s.sensitive_files}</td>
        <td>${s.max_risk_score}/100</td>
        <td><small class="muted">${escapeHtml(s.created_at)}</small></td>
        <td><button class="btn btn-ghost btn-xs" onclick="loadSessionIntoView(${s.id})">View</button></td>
      </tr>`).join('')
    : '<tr><td colspan="8" class="muted">No scan history yet.</td></tr>';

  const repList = document.getElementById('reportsList');
  repList.innerHTML = reports.length
    ? reports.map((r) => `
      <div class="feed-item">
        <div>
          <strong>${escapeHtml(r.file_name)}</strong>
          ${r.is_password_protected ? '<span class="chip">Password Protected</span>' : '<span class="chip">PDF</span>'}<br/>
          <small class="muted">Session #${r.session_id} &bull; ${escapeHtml(r.created_at)}</small>
        </div>
        <a class="btn btn-secondary btn-xs" href="${PDG_API.downloadUrl(`/reports/${r.id}/download`)}">Download PDF</a>
      </div>`).join('')
    : '<p class="muted">No PDF reports generated yet.</p>';

  return sessions[0] || null;
}

async function loadSessionIntoView(sessionId) {
  const { session, files } = await PDG_API.request(`/scan/session/${sessionId}`);
  cachedFiles = files;
  updateSecurityBanner(session, files);
  renderOverview(session, files);
  renderFilesTable();
  renderDuplicates();
  document.querySelector('[data-section="filesSection"]').click();
}

async function loadNotifications() {
  const { notifications } = await PDG_API.request('/notifications');
  const unread = notifications.filter((n) => !n.is_read).length;
  document.getElementById('unreadBadge').textContent = unread;

  const feed = document.getElementById('notificationsFeed');
  feed.innerHTML = notifications.length
    ? notifications.slice(0, 12).map((n) => `
      <div class="feed-item">
        <div>
          <strong>[${escapeHtml(n.channel.toUpperCase())}] ${escapeHtml(n.title)}</strong><br/>
          <small class="muted">${escapeHtml(n.message)}</small>
        </div>
        <span class="sev-badge sev-${n.severity === 'critical' ? 'Critical' : 'Medium'}">${escapeHtml(n.delivery_status)}</span>
      </div>`).join('')
    : '<p class="muted">No alerts triggered yet.</p>';
}

async function refreshLatestData() {
  const [health, latestSession, filesRes] = await Promise.all([
    PDG_API.request('/health'),
    loadHistoryAndReports(),
    PDG_API.request('/files'),
    loadQuarantine(),
    loadMonitors(),
    loadNotifications()
  ]);

  document.getElementById('dbBadge').textContent = health.database?.engine || 'DB Ready';
  cachedFiles = filesRes.files || [];
  updateSecurityBanner(latestSession, cachedFiles);
  renderOverview(latestSession, cachedFiles);
  renderFilesTable();
  renderDuplicates();
}

window.initDashboard = async function () {
  setupNavigation();

  document.getElementById('scanNowBtn').addEventListener('click', async () => {
    const btn = document.getElementById('scanNowBtn');
    btn.disabled = true;
    btn.textContent = 'Scanning...';
    try {
      const targetPath = document.getElementById('scanTargetInput').value.trim();
      const sortBy = document.getElementById('scanSortSelect').value;
      const result = await PDG_API.request('/scan/run', {
        method: 'POST',
        body: JSON.stringify({ targetPath, sortBy })
      });
      latestDsaMetrics = result.dsa_metrics;
      cachedFiles = result.files;
      updateSecurityBanner(result.session, cachedFiles);
      renderOverview(result.session, cachedFiles);
      renderFilesTable();
      renderDuplicates();

      if (result.dsa_metrics?.top_risky_files?.length) {
        document.getElementById('dsaResultBox').innerHTML = result.dsa_metrics.top_risky_files
          .map((t, i) => `<div class="feed-item"><span>#${i + 1} ${escapeHtml(t.name)}</span><strong>Trie Score: ${t.keyword_score}</strong></div>`)
          .join('');
      }
      await Promise.all([loadHistoryAndReports(), loadNotifications()]);
      showToast(`Scan complete: ${result.session.total_files} files analyzed in ${result.session.duration_ms} ms.`);

      if (Notification.permission === 'granted' && result.session.sensitive_files > 0) {
        new Notification('Personal Data Guardian Alert', {
          body: `${result.session.sensitive_files} sensitive file(s) detected (max risk ${result.session.max_risk_score}/100).`
        });
      }
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Scan Now';
    }
  });

  document.getElementById('uploadFileInput').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    showToast(`Uploading & scanning ${file.name}...`);
    try {
      const result = await PDG_API.request('/scan/upload', { method: 'POST', body: fd });
      latestDsaMetrics = result.dsa_metrics;
      cachedFiles = result.files;
      updateSecurityBanner(result.session, cachedFiles);
      renderOverview(result.session, cachedFiles);
      renderFilesTable();
      await Promise.all([loadHistoryAndReports(), loadNotifications()]);
      showToast(`Scanned ${file.name}: risk ${result.session.max_risk_score}/100`);
    } catch (err) {
      showToast(err.message);
    }
    e.target.value = '';
  });

  document.getElementById('dsaSearchBtn').addEventListener('click', async () => {
    const q = document.getElementById('dsaSearchInput').value.trim();
    const targetPath = document.getElementById('scanTargetInput').value.trim();
    if (!q) return;
    try {
      const res = await PDG_API.request(`/scan/dsa-search?q=${encodeURIComponent(q)}&targetPath=${encodeURIComponent(targetPath)}`);
      document.getElementById('dsaResultBox').innerHTML = res.matches.length
        ? `<p><strong>Inverted Index Matches for "${escapeHtml(q)}" (${res.matches.length}):</strong></p>` +
          res.matches.map((m) => `<div class="feed-item"><small>${escapeHtml(m)}</small></div>`).join('')
        : `<p class="muted">No indexed keyword matches for "${escapeHtml(q)}".</p>`;
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('fileFilterInput').addEventListener('input', renderFilesTable);
  document.getElementById('severityFilterSelect').addEventListener('change', renderFilesTable);
  document.getElementById('refreshQuarantineBtn').addEventListener('click', loadQuarantine);
  document.getElementById('refreshReportsBtn').addEventListener('click', loadHistoryAndReports);

  document.getElementById('addMonitorBtn').addEventListener('click', async () => {
    const folderPath = document.getElementById('monitorFolderInput').value.trim();
    if (!folderPath) return;
    try {
      await PDG_API.request('/monitor/folders', { method: 'POST', body: JSON.stringify({ folderPath }) });
      document.getElementById('monitorFolderInput').value = '';
      showToast('Real-time folder monitoring activated.');
      await loadMonitors();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('watchDownloadsBtn').addEventListener('click', async () => {
    try {
      await PDG_API.request('/monitor/downloads/enable', { method: 'POST' });
      showToast('Downloads auto-scan enabled.');
      await loadMonitors();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('exportPdfBtn').addEventListener('click', async () => {
    try {
      const sessionId = document.getElementById('reportSessionSelect').value;
      const password = document.getElementById('reportPasswordInput').value;
      const { report } = await PDG_API.request('/reports/export', {
        method: 'POST',
        body: JSON.stringify({ sessionId: sessionId || null, password })
      });
      document.getElementById('reportPasswordInput').value = '';
      await loadHistoryAndReports();
      showToast(`Report generated: ${report.file_name}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('markAllReadBtn').addEventListener('click', async () => {
    await PDG_API.request('/notifications/read-all', { method: 'POST' });
    await loadNotifications();
  });

  document.getElementById('enableDesktopNotifyBtn').addEventListener('click', async () => {
    if ('Notification' in window) {
      const perm = await Notification.requestPermission();
      showToast(`Browser desktop notifications: ${perm}`);
    }
  });

  document.getElementById('notifyBellBtn').addEventListener('click', () => {
    document.querySelector('[data-section="overviewSection"]').click();
  });

  await refreshLatestData();
};
