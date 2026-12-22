// Approval Gate - Owner PWA client
// Handles passkey registration, login, push subscription, and approval actions.

const API = {
  registerBegin: '/api/webauthn/register/begin',
  registerFinish: '/api/webauthn/register/finish',
  loginBegin: '/api/webauthn/login/begin',
  loginFinish: '/api/webauthn/login/finish',
  challenge: (requestId) => `/api/requests/${requestId}/challenge`,
  verify: (requestId) => `/api/requests/${requestId}/verify`,
  pushSubscribe: '/api/push/subscribe',
};

let bootstrapToken = '';
let ownerSessionToken = '';

function getBootstrapToken() {
  const params = new URLSearchParams(window.location.search);
  return params.get('bootstrap') || '';
}

function base64UrlDecode(str) {
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = base64.length % 4;
  if (pad) return base64 + '='.repeat(4 - pad);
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
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bootstrap: bootstrapToken }),
  });
  if (!resp.ok) throw new Error('register/begin failed: ' + resp.status);
  const opts = await resp.json();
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
    rawId: base64UrlEncode(credential.getRawClientData ? credential.response.clientDataJSON : credential.response.clientDataJSON),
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
  const opts = await resp.json();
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
    rawId: base64UrlEncode(credential.response.clientDataJSON),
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

async function approveRequest(requestId, challenge) {
  const headers = { 'Content-Type': 'application/json' };
  if (ownerSessionToken) {
    headers['X-Owner-Session'] = ownerSessionToken;
  }
  const resp = await fetch(API.verify(requestId), {
    method: 'POST',
    headers,
    body: JSON.stringify({ challenge }),
  });
  if (!resp.ok) throw new Error('verify failed: ' + resp.status);
  return await resp.json();
}

async function subscribePush() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    throw new Error('Push not supported');
  }
  const reg = await navigator.serviceWorker.register('/public/sw.js');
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
});