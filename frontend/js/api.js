const PDG_API = {
  getToken() {
    return localStorage.getItem('pdg_token') || '';
  },
  setToken(token) {
    if (token) localStorage.setItem('pdg_token', token);
    else localStorage.removeItem('pdg_token');
  },
  async request(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    const token = this.getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
    if (!(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(`/api${path}`, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  },
  downloadUrl(path) {
    const token = encodeURIComponent(this.getToken());
    return `/api${path}${path.includes('?') ? '&' : '?'}token=${token}`;
  }
};

function showToast(msg) {
  const box = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}
