import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import Keycloak from 'keycloak-js';
import './style.css';

const api = async (url, opts = {}) => {
  const res = await fetch(url, { ...opts, headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || res.statusText);
  return data;
};

const decodeJwt = (token) => {
  try {
    if (!token) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(payload));
  } catch {
    return null;
  }
};

function LoginCard({ mode, onPamLogin, onEmergencyLogin, error }) {
  const [username, setUsername] = useState(mode === 'emergency-pam' ? 'emergencyadmin' : 'admin');
  const [password, setPassword] = useState(mode === 'emergency-pam' ? 'admin123' : 'password');
  const submit = (e) => {
    e.preventDefault();
    mode === 'emergency-pam' ? onEmergencyLogin(username, password) : onPamLogin(username, password);
  };
  return <div className="page"><div className="card login">
    <h1>{mode === 'emergency-pam' ? 'Emergency PAM Login' : 'Initial Device Setup - PAM Login'}</h1>
    <p>Auth Mode: <b>{mode}</b></p>
    <form onSubmit={submit}>
      <input value={username} onChange={e=>setUsername(e.target.value)} placeholder="username" autoComplete="username" />
      <input value={password} onChange={e=>setPassword(e.target.value)} placeholder="password" type="password" autoComplete="current-password" />
      <button type="submit">Login</button>
    </form>
    {mode === 'pam' && <p className="hint">Phase 0: any non-empty username/password is accepted for demo PAM.</p>}
    {mode === 'emergency-pam' && <p className="warn">Keycloak was healthy before but is now down. Only emergencyadmin/admin123 is allowed.</p>}
    {error && <p className="error">{error}</p>}
  </div></div>;
}

function Dashboard({ authMode, phase, token, user, authorization, keycloak, onLogout, onRefresh }) {
  const [validation, setValidation] = useState(null);
  const decoded = useMemo(() => decodeJwt(token), [token]);
  const validate = async () => {
    try {
      const r = await api('/api/auth/validate', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
      setValidation(r);
    } catch (e) { setValidation({ valid: false, error: e.message }); }
  };
  return <div className="page"><div className="card wide">
    <h1>Dashboard</h1>
    <div className="grid">
      <div><b>Auth Mode</b><br />{authMode}</div>
      <div><b>Phase</b><br />{phase}</div>
      <div><b>User</b><br />{user?.preferred_username || decoded?.preferred_username || '-'}</div>
      <div><b>Email</b><br />{user?.email || decoded?.email || '-'}</div>
      <div><b>security_level</b><br />{decoded?.security_level || user?.security_level || '-'}</div>
      <div><b>Mapped Role</b><br />{authorization?.mappedRole || '-'}</div>
    </div>
    <div className="actions">
      {authMode === 'keycloak' && <button onClick={onRefresh}>Refresh Token</button>}
      <button onClick={validate}>Validate Token With BFF</button>
      <button onClick={onLogout}>Logout</button>
    </div>
    <h2>Decoded Token</h2>
    <pre>{JSON.stringify(decoded, null, 2)}</pre>
    <h2>BFF Validation Result</h2>
    <pre>{JSON.stringify(validation, null, 2)}</pre>
    <h2>Keycloak Client</h2>
    <pre>{JSON.stringify(keycloak, null, 2)}</pre>
  </div></div>;
}

function App() {
  const [cfg, setCfg] = useState(null);
  const [token, setToken] = useState(localStorage.getItem('edge_token'));
  const [user, setUser] = useState(null);
  const [authorization, setAuthorization] = useState(null);
  const [kc, setKc] = useState(null);
  const [error, setError] = useState('');

  const loadMe = async (t) => {
    if (!t) return;
    const me = await api('/api/user/me', { headers: { Authorization: `Bearer ${t}` } });
    setUser(me.user); setAuthorization(me.authorization);
  };

  useEffect(() => {
    (async () => {
      const c = await api('/api/auth/config');
      setCfg(c);
      if (token) { try { await loadMe(token); return; } catch { localStorage.removeItem('edge_token'); setToken(null); } }
      if (c.authMode === 'keycloak') {
        const k = new Keycloak({ url: c.keycloak.url, realm: c.keycloak.realm, clientId: c.keycloak.clientId });
        setKc(k);
        const ok = await k.init({ onLoad: 'login-required', pkceMethod: 'S256', checkLoginIframe: false });
        if (ok) {
          localStorage.setItem('edge_token', k.token);
          setToken(k.token);
          await loadMe(k.token);
        }
      }
    })().catch(e => setError(e.message));
  }, []);

  const pamLogin = async (username, password) => {
    setError('');
    try {
      const r = await api('/api/auth/pam/login', { method: 'POST', body: JSON.stringify({ username, password }) });
      localStorage.setItem('edge_token', r.token); setToken(r.token); setUser(r.user); setAuthorization(r.authorization);
    } catch (e) { setError(e.message); }
  };
  const emergencyLogin = async (username, password) => {
    setError('');
    try {
      const r = await api('/api/auth/emergency/login', { method: 'POST', body: JSON.stringify({ username, password }) });
      localStorage.setItem('edge_token', r.token); setToken(r.token); setUser(r.user); setAuthorization(r.authorization);
    } catch (e) { setError(e.message); }
  };
  const logout = () => {
    localStorage.removeItem('edge_token');
    if (kc?.authenticated) kc.logout({ redirectUri: window.location.origin });
    else window.location.href = '/';
  };
  const refresh = async () => {
    if (!kc) return alert('Refresh is only for Keycloak mode.');
    await kc.updateToken(30);
    localStorage.setItem('edge_token', kc.token);
    setToken(kc.token);
    await loadMe(kc.token);
  };

  if (!cfg) return <div className="page"><div className="card">Loading...</div></div>;
  if (!token && (cfg.authMode === 'pam' || cfg.authMode === 'emergency-pam')) return <LoginCard mode={cfg.authMode} onPamLogin={pamLogin} onEmergencyLogin={emergencyLogin} error={error} />;
  if (!token && cfg.authMode === 'keycloak') return <div className="page"><div className="card">Redirecting to Keycloak...</div></div>;
  return <Dashboard authMode={cfg.authMode} phase={cfg.phase} token={token} user={user} authorization={authorization} keycloak={cfg.keycloak} onLogout={logout} onRefresh={refresh} />;
}

createRoot(document.getElementById('root')).render(<App />);
