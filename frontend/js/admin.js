window.loadAdminDashboard = async function () {
  if (!window.PDG_USER || window.PDG_USER.role !== 'admin') return;
  try {
    const [overview, usersRes] = await Promise.all([
      PDG_API.request('/admin/overview'),
      PDG_API.request('/users')
    ]);

    const s = overview.stats;
    document.getElementById('admUsers').textContent = s.users;
    document.getElementById('admSessions').textContent = s.scan_sessions;
    document.getElementById('admSensitive').textContent = s.sensitive_files;
    document.getElementById('admQuarantine').textContent = `${s.quarantined_files} / ${s.active_monitors}`;

    const uBody = document.getElementById('adminUsersBody');
    uBody.innerHTML = usersRes.users
      .map((u) => `
        <tr>
          <td>#${u.id}</td>
          <td>${escapeHtml(u.username)}</td>
          <td>${escapeHtml(u.email)}</td>
          <td>${escapeHtml(u.role)}</td>
          <td>${u.is_active ? 'Active' : 'Disabled'}</td>
          <td>
            <button class="btn btn-secondary btn-xs" onclick="toggleUserActive(${u.id}, ${!u.is_active})">
              ${u.is_active ? 'Disable' : 'Enable'}
            </button>
          </td>
        </tr>`)
      .join('');

    const lBody = document.getElementById('adminLogsBody');
    lBody.innerHTML = overview.logs
      .map((l) => `
        <tr>
          <td><small class="muted">${escapeHtml(l.created_at)}</small></td>
          <td>${escapeHtml(l.username || 'system')}</td>
          <td><strong>${escapeHtml(l.event_type)}</strong></td>
          <td><span class="sev-badge sev-${l.severity === 'warning' ? 'High' : 'Low'}">${escapeHtml(l.severity)}</span></td>
          <td>${escapeHtml(l.message)}</td>
        </tr>`)
      .join('');
  } catch (err) {
    showToast(err.message);
  }
};

window.toggleUserActive = async function (userId, nextState) {
  try {
    await PDG_API.request(`/users/${userId}`, {
      method: 'PATCH',
      body: JSON.stringify({ is_active: nextState })
    });
    showToast('User status updated.');
    await window.loadAdminDashboard();
  } catch (err) {
    showToast(err.message);
  }
};
