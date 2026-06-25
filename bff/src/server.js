import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import jwksClient from 'jwks-rsa';
import fs from 'fs';
import path from 'path';

const app = express();
app.use(express.json());
app.use(cors({ origin: ['http://localhost:5173'], credentials: true }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'edge-dev-secret';
const KC_PUBLIC = process.env.KEYCLOAK_PUBLIC_URL || 'http://localhost:8080';
const KC_INTERNAL = process.env.KEYCLOAK_INTERNAL_URL || 'http://keycloak:8080';
const KC_REALM = process.env.KEYCLOAK_REALM || 'edge';
const KC_CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID || 'react-client';
const KC_ISSUER = `${KC_PUBLIC}/realms/${KC_REALM}`;
const KC_DISCOVERY_INTERNAL = `${KC_INTERNAL}/realms/${KC_REALM}/.well-known/openid-configuration`;
const KC_JWKS_INTERNAL = `${KC_INTERNAL}/realms/${KC_REALM}/protocol/openid-connect/certs`;

const DATA_DIR = '/app/data';
const STATE_FILE = path.join(DATA_DIR, 'state.json');
fs.mkdirSync(DATA_DIR, { recursive: true });

const defaultState = { keycloakEverHealthy: false, lastMode: 'pam', lastHealthyAt: null };
function readState() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); } catch { return defaultState; }
}
function writeState(state) { fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2)); }

const roleMappings = {
  DEVICE_OPS_MANAGER: ['mngr', 'admin'],
  DEVICE_OPS_VIEWER: ['engr', 'oper']
};

async function isKeycloakReady() {
  try {
    const res = await fetch(KC_DISCOVERY_INTERNAL, { signal: AbortSignal.timeout(2500) });
    return res.ok;
  } catch {
    return false;
  }
}

async function computeAuthConfig() {
  const state = readState();
  const keycloakAvailable = await isKeycloakReady();

  if (keycloakAvailable) {
    const next = { ...state, keycloakEverHealthy: true, lastMode: 'keycloak', lastHealthyAt: new Date().toISOString() };
    writeState(next);
    return {
      authMode: 'keycloak',
      phase: 'KEYCLOAK_MODE',
      keycloakAvailable: true,
      keycloakEverHealthy: true,
      keycloak: { url: KC_PUBLIC, realm: KC_REALM, clientId: KC_CLIENT_ID, issuer: KC_ISSUER }
    };
  }

  if (!state.keycloakEverHealthy) {
    return {
      authMode: 'pam',
      phase: 'PHASE_0_INITIAL_SETUP',
      keycloakAvailable: false,
      keycloakEverHealthy: false,
      keycloak: { url: KC_PUBLIC, realm: KC_REALM, clientId: KC_CLIENT_ID, issuer: KC_ISSUER }
    };
  }

  return {
    authMode: 'emergency-pam',
    phase: 'KEYCLOAK_DOWN_EMERGENCY_ONLY',
    keycloakAvailable: false,
    keycloakEverHealthy: true,
    keycloak: { url: KC_PUBLIC, realm: KC_REALM, clientId: KC_CLIENT_ID, issuer: KC_ISSUER }
  };
}

function mapApplicationRole(claims) {
  const roleClaimAttribute = 'security_level';
  const claimValue = claims?.[roleClaimAttribute];
  const mappedRole = Object.entries(roleMappings).find(([_, values]) => values.includes(claimValue))?.[0] || null;
  return { roleClaimAttribute, claimValue, mappedRole, roleMappings };
}

function makePamToken({ username, emergency = false }) {
  const security_level = emergency ? 'admin' : 'mngr';
  return jwt.sign({
    auth_type: emergency ? 'emergency-pam' : 'pam',
    preferred_username: username,
    email: `${username}@local`,
    security_level,
    emergency
  }, JWT_SECRET, { expiresIn: '30m', issuer: 'edge-bff' });
}

const jwks = jwksClient({ jwksUri: KC_JWKS_INTERNAL, timeout: 3000, cache: true, cacheMaxEntries: 5, cacheMaxAge: 600000 });
function getSigningKey(header, cb) {
  jwks.getSigningKey(header.kid, (err, key) => {
    if (err) return cb(err);
    cb(null, key.getPublicKey());
  });
}
function verifyKeycloak(token) {
  return new Promise((resolve, reject) => {
    jwt.verify(token, getSigningKey, { issuer: KC_ISSUER }, (err, decoded) => err ? reject(err) : resolve({ ...decoded, auth_type: 'keycloak' }));
  });
}
function verifyPam(token) {
  return new Promise((resolve, reject) => {
    jwt.verify(token, JWT_SECRET, { issuer: 'edge-bff' }, (err, decoded) => err ? reject(err) : resolve(decoded));
  });
}
async function requireAuth(req, res, next) {
  try {
    const h = req.headers.authorization || '';
    if (!h.startsWith('Bearer ')) return res.status(401).json({ message: 'Missing bearer token' });
    const token = h.slice('Bearer '.length);
    let decoded;
    try { decoded = await verifyKeycloak(token); } catch { decoded = await verifyPam(token); }
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ message: 'Invalid token', error: err.message });
  }
}

app.get('/api/auth/config', async (req, res) => res.json(await computeAuthConfig()));
app.get('/api/auth/keycloak/status', async (req, res) => res.json({ available: await isKeycloakReady(), issuer: KC_ISSUER }));

app.post('/api/auth/pam/login', async (req, res) => {
  const cfg = await computeAuthConfig();
  if (cfg.authMode !== 'pam') return res.status(403).json({ message: 'PAM login disabled. Use Keycloak or emergency login.' });
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(401).json({ message: 'Username and password required' });
  const token = makePamToken({ username });
  const decoded = jwt.decode(token);
  res.json({ token, user: decoded, authorization: mapApplicationRole(decoded) });
});

app.post('/api/auth/emergency/login', async (req, res) => {
  const cfg = await computeAuthConfig();
  if (cfg.authMode !== 'emergency-pam') return res.status(403).json({ message: 'Emergency PAM is only available when Keycloak is down after being healthy.' });
  const { username, password } = req.body || {};
  // Dev emergency allowlist. Replace this with Linux group check: edge-emergency-admins.
  if (username !== 'emergencyadmin' || password !== 'admin123') return res.status(401).json({ message: 'Invalid emergency admin credentials' });
  const token = makePamToken({ username, emergency: true });
  const decoded = jwt.decode(token);
  res.json({ token, user: decoded, authorization: mapApplicationRole(decoded) });
});

app.get('/api/user/me', requireAuth, (req, res) => res.json({ user: req.user, authorization: mapApplicationRole(req.user) }));

app.post('/api/auth/validate', requireAuth, (req, res) => res.json({ valid: true, user: req.user, authorization: mapApplicationRole(req.user) }));

app.post('/api/admin/reset-state', (req, res) => {
  writeState(defaultState);
  res.json({ ok: true, state: defaultState });
});

app.listen(PORT, () => {
  console.log(`BFF listening on ${PORT}`);
  console.log(`KC issuer ${KC_ISSUER}`);
  console.log(`KC discovery internal ${KC_DISCOVERY_INTERNAL}`);
});
