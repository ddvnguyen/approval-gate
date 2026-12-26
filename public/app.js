// Approval Gate - Owner PWA client
// Handles passkey registration, login, push subscription, and approval actions.

const API = {
  registerBegin: '/api/webauthn/register/begin',
  registerFinish: '/api/webauthn/register/finish',
  loginBegin: '/api/webauthn/login/begin',
  loginFinish: '/api/webauthn/login/finish',
  challenge: (requestId) => `/api/requests/${requestId}/challenge`,
  verify: (requestId) => `/api/requests/${requestId}/verify`,
  request: (requestId) => `/api/requests/${requestId}`,
  pushSubscribe: '/api/push/subscribe',
};

let bootstrapToken = '';
let ownerSessionToken = '';

function getBootstrapToken() {
  const params = new URLSearchParams(window.location.search);
  return params.get('bootstrap') || '';
}

function base64UrlDecode(str) {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = base64.length % 4;
  if (pad) base64 += '='.repeat(4 - pad);
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function base64UrlEncode(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function startRegistration() {
  const resp = await fetch(API.registerBegin, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bootstrap-Token': bootstrapToken,
    },
  });
  if (!resp.ok) throw new Error('register/begin failed: ' + resp.status);
  const rawOpts = await resp.json();
  const opts = rawOpts.publicKey || rawOpts;
  const sessionId = resp.headers.get('X-Session-ID');
  if (!sessionId) throw new Error('no session ID');

  const publicKey = {
    challenge: base64UrlDecode(opts.challenge),
    rp: opts.rp,
    user: {
      id: base64UrlDecode(opts.user.id),
      name: opts.user.name,
      displayName: opts.user.displayName,
    },
    pubKeyCredParams: opts.pubKeyCredParams,
    timeout: opts.timeout || 60000,
    attestation: opts.attestation || 'none',
    authenticatorSelection: opts.authenticatorSelection,
    excludeCredentials: (opts.excludeCredentials || []).map(c => ({
      type: c.type,
      id: base64UrlDecode(c.id),
    })),
  };

  const credential = await navigator.credentials.create({ publicKey });
  const attestationResponse = {
    id: credential.id,
    rawId: base64UrlEncode(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: base64UrlEncode(credential.response.attestationObject),
      clientDataJSON: base64UrlEncode(credential.response.clientDataJSON),
    },
  };

  const finishResp = await fetch(API.registerFinish, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Session-ID': sessionId,
      'X-Bootstrap-Token': bootstrapToken,
    },
    body: JSON.stringify(attestationResponse),
  });
  if (!finishResp.ok) throw new Error('register/finish failed: ' + finishResp.status);
  return await finishResp.json();
}

async function startLogin() {
  const resp = await fetch(API.loginBegin, { method: 'POST' });
  if (!resp.ok) throw new Error('login/begin failed: ' + resp.status);
  const rawOpts = await resp.json();
  const opts = rawOpts.publicKey || rawOpts;
  const sessionId = resp.headers.get('X-Session-ID');
  if (!sessionId) throw new Error('no session ID');

  const publicKey = {
    challenge: base64UrlDecode(opts.challenge),
    timeout: opts.timeout || 60000,
    userVerification: opts.userVerification || 'required',
    rpId: opts.rpId,
    allowCredentials: (opts.allowCredentials || []).map(c => ({
      type: c.type,
      id: base64UrlDecode(c.id),
    })),
  };

  const credential = await navigator.credentials.get({ publicKey });
  const assertionResponse = {
    id: credential.id,
    rawId: base64UrlEncode(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: base64UrlEncode(credential.response.authenticatorData),
      clientDataJSON: base64UrlEncode(credential.response.clientDataJSON),
      signature: base64UrlEncode(credential.response.signature),
      userHandle: credential.response.userHandle ? base64UrlEncode(credential.response.userHandle) : null,
    },
  };

  const finishResp = await fetch(API.loginFinish, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Session-ID': sessionId,
    },
    body: JSON.stringify(assertionResponse),
  });
  if (!finishResp.ok) throw new Error('login/finish failed: ' + finishResp.status);
  const result = await finishResp.json();
  if (result.sessionToken) {
    ownerSessionToken = result.sessionToken;
  }
  return result;
}

async function approveRequest(requestId) {
  const chResp = await fetch(API.challenge(requestId), {
    method: 'POST',
    headers: ownerSessionToken ? { 'X-Owner-Session': ownerSessionToken } : {},
  });
  if (!chResp.ok) throw new Error('challenge failed: ' + chResp.status);
  const rawCh = await chResp.json();
  const chOpts = rawCh.publicKey || rawCh;
  const sessionId = chResp.headers.get('X-Session-ID');
  if (!sessionId) throw new Error('no session ID');

  const publicKey = {
    challenge: base64UrlDecode(chOpts.challenge),
    timeout: chOpts.timeout || 60000,
    userVerification: chOpts.userVerification || 'required',
    rpId: chOpts.rpId,
    allowCredentials: (chOpts.allowCredentials || []).map(c => ({
      type: c.type,
      id: base64UrlDecode(c.id),
    })),
  };

  const credential = await navigator.credentials.get({ publicKey });
  const assertionResponse = {
    id: credential.id,
    rawId: base64UrlEncode(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: base64UrlEncode(credential.response.authenticatorData),
      clientDataJSON: base64UrlEncode(credential.response.clientDataJSON),
      signature: base64UrlEncode(credential.response.signature),
      userHandle: credential.response.userHandle ? base64UrlEncode(credential.response.userHandle) : null,
    },
  };

  const headers = { 'Content-Type': 'application/json', 'X-Session-ID': sessionId };
  if (ownerSessionToken) headers['X-Owner-Session'] = ownerSessionToken;
  const resp = await fetch(API.verify(requestId), {
    method: 'POST',
    headers,
    body: JSON.stringify(assertionResponse),
  });
  if (!resp.ok) throw new Error('verify failed: ' + resp.status);
  return await resp.json();
}

function setStatus(msg) {
  const el = document.getElementById('status');
  if (el) el.textContent = msg;
}

async function fetchRequest(requestId) {
  const headers = ownerSessionToken ? { 'X-Owner-Session': ownerSessionToken } : {};
  const resp = await fetch(API.request(requestId), { headers });
  if (!resp.ok) throw new Error('request lookup failed: ' + resp.status);
  const req = await resp.json();
  const details = document.getElementById('request-details');
  if (!details) return;
  details.style.display = 'block';
  // Show the vault phase next to the request status: the page must not look
  // approved when the vault apply failed (vaultStatus: error).
  const statusText = req.vaultStatus ? `${req.status} (vault: ${req.vaultStatus})` : req.status;
  details.textContent =
    `Request ${req.requestId}: ${req.agentId} -> ${req.targetHost} (${req.scope}), TTL ${req.ttl}s; status: ${statusText}`;
  // Vault metadata: show the owner exactly what they are about to grant —
  // message, services and credential KEY NAMES (never the values).
  const vaultBits = [];
  if (req.vaultMessage) vaultBits.push(`Vault message: ${req.vaultMessage}`);
  // Services are objects {action, name, host, auth{type, token}}; show the
  // owner what they are granting: "set vault @ db.internal using bearer key
  // DB_PASSWORD". auth.token is the vault key NAME the service gets bound to —
  // key names are not secrets; the values live in Agent Vault and are never
  // rendered here.
  if (req.vaultServices && req.vaultServices.length) vaultBits.push(`Services: ${req.vaultServices.map((s) => `${s.action} ${s.name}${s.host ? ' @ ' + s.host : ''}` + (s.auth?.token ? ` using ${s.auth.type} key ${s.auth.token}` : '')).join(', ')}`);
  if (req.vaultKeyNames && req.vaultKeyNames.length) vaultBits.push(`Credential keys: ${req.vaultKeyNames.join(', ')}`);
  if (req.vaultPayloadDigest) vaultBits.push(`Payload digest: ${req.vaultPayloadDigest}`);
  if (vaultBits.length) {
    const vaultLine = document.createElement('div');
    vaultLine.textContent = vaultBits.join(' · ');
    details.appendChild(vaultLine);
  }
  if (req.status === 'pending' && !details.querySelector('button')) {
    const btn = document.createElement('button');
    btn.textContent = 'Approve';
    btn.addEventListener('click', () => {
      setStatus('Approving...');
      approveRequest(req.requestId)
        .then(() => { setStatus('Request approved.'); return fetchRequest(requestId); })
        .catch((err) => setStatus('Approve failed: ' + err.message));
    });
    details.appendChild(document.createElement('br'));
    details.appendChild(btn);
  }
}

async function subscribePush() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    throw new Error('Push not supported');
  }
  // The service worker is served at /sw.js (root scope); /public/sw.js 404s.
  const reg = await navigator.serviceWorker.register('/sw.js');
  await navigator.serviceWorker.ready;
  const vapidPublicKey = document.querySelector('meta[name="vapid-public-key"]')?.content;
  if (!vapidPublicKey) throw new Error('no VAPID public key');

  const subscription = await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: base64UrlDecode(vapidPublicKey),
  });

  const headers = { 'Content-Type': 'application/json' };
  if (ownerSessionToken) {
    headers['X-Owner-Session'] = ownerSessionToken;
  }
  const resp = await fetch(API.pushSubscribe, {
    method: 'POST',
    headers,
    body: JSON.stringify(subscription.toJSON()),
  });
  if (!resp.ok) throw new Error('push subscribe failed: ' + resp.status);
  return await resp.json();
}

// Initialize
document.addEventListener('DOMContentLoaded', () => {
  bootstrapToken = getBootstrapToken();
  if (bootstrapToken) {
    const btn = document.getElementById('register-passkey');
    if (btn) btn.style.display = 'block';
  }
  const requestId = new URLSearchParams(window.location.search).get('request');
  const bind = (id, label, action) => {
    const btn = document.getElementById(id);
    if (btn) btn.addEventListener('click', () => action().catch((err) => setStatus(label + ' failed: ' + err.message)));
  };
  bind('register-passkey', 'Registration', () => startRegistration().then(() => setStatus('Passkey registered.')));
  bind('login-passkey', 'Login', () => startLogin().then(() => {
    setStatus('Logged in.');
    if (requestId) return fetchRequest(requestId);
  }));
  bind('enable-push', 'Push subscription', () => subscribePush().then(() => setStatus('Push enabled.')));
  if (requestId) setStatus('Log in to view this request.');
});
