(function initAuth() {
  const authView = document.getElementById('authView');
  const appView = document.getElementById('appView');
  const tabLogin = document.getElementById('tabLogin');
  const tabRegister = document.getElementById('tabRegister');
  const loginForm = document.getElementById('loginForm');
  const registerForm = document.getElementById('registerForm');
  const authError = document.getElementById('authError');

  function showError(msg) {
    authError.textContent = msg;
    authError.classList.remove('hidden');
  }
  function clearError() {
    authError.classList.add('hidden');
  }

  tabLogin.addEventListener('click', () => {
    clearError();
    tabLogin.classList.add('active');
    tabRegister.classList.remove('active');
    loginForm.classList.remove('hidden');
    registerForm.classList.add('hidden');
  });

  tabRegister.addEventListener('click', () => {
    clearError();
    tabRegister.classList.add('active');
    tabLogin.classList.remove('active');
    registerForm.classList.remove('hidden');
    loginForm.classList.add('hidden');
  });

  document.getElementById('fillAdminBtn').addEventListener('click', () => {
    document.getElementById('loginIdentifier').value = 'admin@pdg.local';
    document.getElementById('loginPassword').value = 'Admin@123';
  });

  document.getElementById('fillUserBtn').addEventListener('click', () => {
    document.getElementById('loginIdentifier').value = 'user@pdg.local';
    document.getElementById('loginPassword').value = 'User@123';
  });

  async function enterApp(user) {
    window.PDG_USER = user;
    authView.classList.add('hidden');
    appView.classList.remove('hidden');
    document.getElementById('currentUserName').textContent = user.username;
    document.getElementById('currentUserRole').textContent = user.role;
    const adminBtn = document.getElementById('navAdminBtn');
    if (user.role === 'admin') adminBtn.classList.remove('hidden');
    else adminBtn.classList.add('hidden');

    if (typeof window.initDashboard === 'function') {
      await window.initDashboard();
    }
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError();
    try {
      const identifier = document.getElementById('loginIdentifier').value.trim();
      const password = document.getElementById('loginPassword').value;
      const data = await PDG_API.request('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ identifier, password })
      });
      PDG_API.setToken(data.token);
      await enterApp(data.user);
    } catch (err) {
      showError(err.message);
    }
  });

  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError();
    try {
      const username = document.getElementById('regUsername').value.trim();
      const email = document.getElementById('regEmail').value.trim();
      const password = document.getElementById('regPassword').value;
      const data = await PDG_API.request('/auth/register', {
        method: 'POST',
        body: JSON.stringify({ username, email, password })
      });
      PDG_API.setToken(data.token);
      await enterApp(data.user);
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById('logoutBtn').addEventListener('click', () => {
    PDG_API.setToken('');
    window.PDG_USER = null;
    appView.classList.add('hidden');
    authView.classList.remove('hidden');
  });

  // Restore session on reload
  if (PDG_API.getToken()) {
    PDG_API.request('/auth/me')
      .then((res) => enterApp(res.user))
      .catch(() => PDG_API.setToken(''));
  }
})();
