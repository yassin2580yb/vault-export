'use strict';
/* ============================================================
   Yassin Library - personal work vault (local, encrypted)
   ============================================================ */
const VAPID_PUBLIC = 'BNRqdpaKAGtNEm-7qvAO7lndyZ8-Stuzdmx6IrU-3ni59pZN3rbAYJK0CnHSuch-3HNcakBaMTy0CAYvg_Edtbc';
const GH = { owner: 'yassin2580yb', data: 'vault-data', branch: 'main', workflow: 'reminders.yml' };
const VERSION = '1.0.0';
const PBKDF2_ITER = 600000;
const AUTO_LOCK_MS = 5 * 60 * 1000;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64u = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => unb64(String(s).replace(/-/g, '+').replace(/_/g, '/'));
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : 'id-' + Math.random().toString(36).slice(2) + Date.now().toString(36));
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));

let toastTimer = null;
function toast(msg) {
  const t = $('#toast'); if (!t) return;
  t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), 2200);
}

/* ---------------- IndexedDB ---------------- */
let DB = null;
function db() {
  if (DB) return Promise.resolve(DB);
  return new Promise((res, rej) => {
    const r = indexedDB.open('yassin-library', 1);
    r.onupgradeneeded = () => { const d = r.result; if (!d.objectStoreNames.contains('kv')) d.createObjectStore('kv'); };
    r.onsuccess = () => { DB = r.result; res(DB); };
    r.onerror = () => rej(r.error);
  });
}
async function idbGet(k) {
  const d = await db();
  return new Promise((res, rej) => {
    const q = d.transaction('kv', 'readonly').objectStore('kv').get(k);
    q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error);
  });
}
async function idbSet(k, v) {
  const d = await db();
  return new Promise((res, rej) => {
    const q = d.transaction('kv', 'readwrite').objectStore('kv').put(v, k);
    q.onsuccess = () => res(); q.onerror = () => rej(q.error);
  });
}
async function idbDel(k) {
  const d = await db();
  return new Promise((res, rej) => {
    const q = d.transaction('kv', 'readwrite').objectStore('kv').delete(k);
    q.onsuccess = () => res(); q.onerror = () => rej(q.error);
  });
}

/* ---------------- crypto ---------------- */
async function deriveKek(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function hkdf(bytes, salt) {
  const base = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('yassin-library-bio') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function aesEnc(key, bytes) {
  const iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return { iv: b64(iv), ct: b64(ct) };
}
async function aesDec(key, rec) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.iv) }, key, unb64(rec.ct));
  return new Uint8Array(pt);
}
const importAes = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

/* ---------------- session state ---------------- */
let KEY = null;          // AES-GCM CryptoKey for vault data
let MASTER = null;       // raw master key bytes (memory only, for re-wrap)
let DATA = null;         // decrypted vault payload
let TAB = 'sites';
let hiddenAt = 0;
const SYNC = { status: 'idle', at: 0, msg: '' };

const emptyData = () => ({ v: 1, sites: [], payments: [], push: { subs: [] }, sync: { token: '' }, createdAt: Date.now() });

async function getRec() { return idbGet('vault'); }

async function persist() {
  if (!KEY || !DATA) return;
  const rec = await getRec(); if (!rec) return;
  rec.vault = await aesEnc(KEY, enc.encode(JSON.stringify(DATA)));
  rec.updatedAt = Date.now();
  await idbSet('vault', rec);
  scheduleSync();
}

async function createVault(pass) {
  const salt = rand(16);
  const kek = await deriveKek(pass, salt, PBKDF2_ITER);
  const master = rand(32);
  const rec = {
    v: 2, iter: PBKDF2_ITER, salt: b64(salt),
    passWrap: await aesEnc(kek, master),
    vault: null, bio: null, updatedAt: Date.now()
  };
  KEY = await importAes(master); MASTER = master; DATA = emptyData();
  rec.vault = await aesEnc(KEY, enc.encode(JSON.stringify(DATA)));
  await idbSet('vault', rec);
  return true;
}

async function unlockWithPass(pass) {
  const rec = await getRec();
  if (!rec) throw new Error('no-vault');
  const kek = await deriveKek(pass, unb64(rec.salt), rec.iter || PBKDF2_ITER);
  let master;
  try { master = await aesDec(kek, rec.passWrap); } catch (e) { throw new Error('bad-pass'); }
  KEY = await importAes(master); MASTER = master;
  DATA = JSON.parse(dec.decode(await aesDec(KEY, rec.vault)));
  DATA.sites = DATA.sites || []; DATA.payments = DATA.payments || [];
  DATA.push = DATA.push || { subs: [] }; DATA.sync = DATA.sync || { token: '' };
  return true;
}

async function changePassphrase(next) {
  const rec = await getRec();
  const salt = rand(16);
  const kek = await deriveKek(next, salt, PBKDF2_ITER);
  rec.iter = PBKDF2_ITER; rec.salt = b64(salt);
  rec.passWrap = await aesEnc(kek, MASTER);
  rec.vault = await aesEnc(KEY, enc.encode(JSON.stringify(DATA)));
  rec.updatedAt = Date.now();
  await idbSet('vault', rec);
}

/* ---------------- WebAuthn (Face ID) ---------------- */
const RP_ID = location.hostname;
const rpName = 'Yassin Library';

async function platformAvailable() {
  try {
    if (!window.PublicKeyCredential) return false;
    if (!PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch (e) { return false; }
}

async function bioAssert(credId, prfSalt) {
  const pk = {
    challenge: rand(32),
    rpId: RP_ID,
    allowCredentials: credId ? [{ id: unb64u(credId), type: 'public-key' }] : [],
    userVerification: 'required',
    timeout: 60000
  };
  if (prfSalt) pk.extensions = { prf: { eval: { first: prfSalt } } };
  return navigator.credentials.get({ publicKey: pk });
}

async function enrollFaceId() {
  if (!(await platformAvailable())) throw new Error('no-platform');
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: rand(32),
      rp: { id: RP_ID, name: rpName },
      user: { id: enc.encode('yassin-library-owner'), name: 'yassin', displayName: 'Yassin' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000,
      attestation: 'none',
      extensions: { prf: {} }
    }
  });
  if (!cred) throw new Error('cancelled');
  const credId = b64u(new Uint8Array(cred.rawId));
  let prfEnabled = false;
  try {
    const ext = cred.getClientExtensionResults();
    prfEnabled = !!(ext && ext.prf && ext.prf.enabled);
  } catch (e) { prfEnabled = false; }

  const salt = rand(32);
  let kekBytes = null, mode = 'gate';
  if (prfEnabled) {
    const as = await bioAssert(credId, salt);
    const ext = as && as.getClientExtensionResults ? as.getClientExtensionResults() : null;
    const out = ext && ext.prf && ext.prf.results && ext.prf.results.first;
    if (out) { kekBytes = new Uint8Array(out); mode = 'prf'; }
  }
  if (!kekBytes) { kekBytes = rand(32); await idbSet('bios', kekBytes); mode = 'gate'; }
  const kek = await hkdf(kekBytes, salt);
  const rec = await getRec();
  rec.bio = { mode, credId, salt: b64(salt), wrap: await aesEnc(kek, MASTER), at: Date.now() };
  await idbSet('vault', rec);
  return mode;
}

async function unlockWithFaceId() {
  const rec = await getRec();
  if (!rec || !rec.bio) throw new Error('not-enrolled');
  const salt = unb64(rec.bio.salt);
  const as = await bioAssert(rec.bio.credId, rec.bio.mode === 'prf' ? salt : null);
  if (!as) throw new Error('cancelled');
  let kekBytes = null;
  if (rec.bio.mode === 'prf') {
    const ext = as.getClientExtensionResults ? as.getClientExtensionResults() : null;
    const out = ext && ext.prf && ext.prf.results && ext.prf.results.first;
    if (out) kekBytes = new Uint8Array(out);
  }
  if (!kekBytes) {
    kekBytes = await idbGet('bios');
    if (!kekBytes) throw new Error('no-secret');
  }
  const kek = await hkdf(kekBytes, salt);
  let master;
  try { master = await aesDec(kek, rec.bio.wrap); } catch (e) { throw new Error('bio-mismatch'); }
  KEY = await importAes(master); MASTER = master;
  DATA = JSON.parse(dec.decode(await aesDec(KEY, rec.vault)));
  DATA.sites = DATA.sites || []; DATA.payments = DATA.payments || [];
  DATA.push = DATA.push || { subs: [] }; DATA.sync = DATA.sync || { token: '' };
  return true;
}

async function disableFaceId() {
  const rec = await getRec();
  if (rec) { rec.bio = null; await idbSet('vault', rec); }
  await idbDel('bios');
}

/* ---------------- formatting ---------------- */
const MONTHS = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
function parseDate(s) { const [y, m, d] = String(s || '').split('-').map(Number); return new Date(y, (m || 1) - 1, d || 1); }
function daysUntil(s) {
  const due = parseDate(s);
  const n = new Date();
  const today = new Date(n.getFullYear(), n.getMonth(), n.getDate());
  return Math.round((due - today) / 86400000);
}
function fmtMoney(n) {
  const v = Number(n) || 0;
  return v.toLocaleString('en-US', { maximumFractionDigits: 2 });
}
function hostOf(u) {
  try { return new URL(/^https?:\/\//i.test(u) ? u : 'https://' + u).hostname.replace(/^www\./, ''); }
  catch (e) { return String(u || '').replace(/^https?:\/\//, '').replace(/\/.*$/, ''); }
}
function safeHref(u) {
  if (!u) return '';
  const s = /^https?:\/\//i.test(u) ? u : 'https://' + u;
  return /^https?:\/\//i.test(s) ? s : '';
}
function relWhen(ts) {
  if (!ts) return '';
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}
function initials(name) {
  const s = String(name || '').trim();
  return (s[0] || '#').toUpperCase();
}

/* ---------------- push state ---------------- */
let PUSH = { supported: false, subscribed: false, perm: 'default', standalone: false };
let BIO = { enrolled: false, mode: '' };
function isStandalone() {
  return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || navigator.standalone === true;
}
async function refreshPush() {
  PUSH.standalone = isStandalone();
  PUSH.supported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  PUSH.perm = ('Notification' in window) ? Notification.permission : 'unsupported';
  PUSH.subscribed = false;
  if (PUSH.supported) {
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg) { const sub = await reg.pushManager.getSubscription(); PUSH.subscribed = !!sub; }
    } catch (e) { /* ignore */ }
  }
  return PUSH;
}

/* ---------------- views ---------------- */
async function render() {
  const v = $('#view'); if (!v || !DATA) return;
  $$('#tabs .tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === TAB));
  if (TAB === 'sites') { v.innerHTML = viewSites(); return; }
  if (TAB === 'payments') { v.innerHTML = viewPayments(); return; }
  const rec = await getRec();
  BIO = { enrolled: !!(rec && rec.bio), mode: (rec && rec.bio && rec.bio.mode) || '' };
  await refreshPush();
  v.innerHTML = viewSettings();
}

function viewSites() {
  const sites = DATA.sites.slice().sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const head = `
    <div class="view-head">
      <div><div class="eyebrow">${sites.length} ${sites.length === 1 ? 'site' : 'sites'}</div><h2>Sites</h2></div>
      <button class="add-btn" data-act="newSite"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>Site</button>
    </div>`;
  if (!sites.length) {
    return head + `<div class="empty"><div class="e1">No sites yet</div><div class="e2">Add every site you build, with the accounts and passwords that go with it.</div></div>`;
  }
  const cards = sites.map((s) => {
    const n = s.accounts ? s.accounts.length : 0;
    const sub = n ? (n === 1 ? (s.accounts[0].email || '1 account') : n + ' accounts') : (hostOf(s.url) || 'No accounts yet');
    return `<button class="card" data-act="openSite" data-id="${esc(s.id)}">
      <div class="mono">${esc(initials(s.name))}</div>
      <div class="meta"><div class="name">${esc(s.name)}</div><div class="line2">${esc(sub)}</div></div>
      <svg class="chev" viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg>
    </button>`;
  }).join('');
  return head + cards;
}

function payRow(p, paid) {
  const d = parseDate(p.dueDate);
  const n = daysUntil(p.dueDate);
  let chip = '';
  if (paid) chip = `<span class="chip ok">Collected</span>`;
  else if (n < 0) chip = `<span class="chip late">${-n === 1 ? '1 day late' : -n + ' days late'}</span>`;
  else if (n === 0) chip = `<span class="chip soon">Due today</span>`;
  else if (n === 1) chip = `<span class="chip soon">Tomorrow</span>`;
  else if (n <= 7) chip = `<span class="chip soon">In ${n} days</span>`;
  else chip = `<span class="chip">In ${n} days</span>`;
  return `<button class="pay ${paid ? 'paid' : ''}" data-act="openPay" data-id="${esc(p.id)}">
    <div class="date"><div class="d">${d.getDate()}</div><div class="m">${MONTHS[d.getMonth()]}</div></div>
    <div class="body">
      <div class="t">${esc(p.title || 'Payment')}</div>
      <div class="c">${esc(p.client || 'No client')}</div>
      ${chip}
    </div>
    <div class="amt"><div class="v">${fmtMoney(p.amount)}</div><div class="u">EGP</div></div>
  </button>`;
}

function viewPayments() {
  const open = DATA.payments.filter((p) => !p.collectedAt).sort((a, b) => a.dueDate.localeCompare(b.dueDate));
  const done = DATA.payments.filter((p) => p.collectedAt).sort((a, b) => (b.collectedAt || 0) - (a.collectedAt || 0));
  const total = open.reduce((s, p) => s + (Number(p.amount) || 0), 0);
  const head = `
    <div class="view-head">
      <div><div class="eyebrow">${open.length} outstanding</div><h2>Payments</h2></div>
      <button class="add-btn" data-act="newPay"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>Payment</button>
    </div>`;
  if (!DATA.payments.length) {
    return head + `<div class="empty"><div class="e1">No payment dates yet</div><div class="e2">Add what a client owes you, when it is due, and how early you want to be reminded.</div></div>`;
  }
  let html = head;
  if (open.length) {
    html += `<div class="sect"><span>Outstanding</span><span class="tot">EGP ${fmtMoney(total)}</span></div>`;
    html += open.map((p) => payRow(p, false)).join('');
  } else {
    html += `<div class="empty" style="margin-top:6px"><div class="e1">All collected</div><div class="e2">Nothing outstanding right now.</div></div>`;
  }
  if (done.length) {
    html += `<div class="sect"><span>Collected</span></div>`;
    html += done.slice(0, 30).map((p) => payRow(p, true)).join('');
  }
  return html;
}

function viewSettings() {
  const bioOn = BIO.enrolled;
  const sync = DATA.sync && DATA.sync.token;
  const notifRow = PUSH.subscribed
    ? `<div class="srow"><span class="k">Notifications</span><span class="v" style="color:var(--green)">On for this device</span></div>`
    : `<div class="srow"><span class="k">Notifications</span><span class="v">${PUSH.perm === 'denied' ? 'Blocked in iOS Settings' : 'Off'}</span></div>`;
  const notifActions = PUSH.subscribed
    ? `<button class="srow tap" data-act="testPush"><span class="k">Send a test notification</span><span class="v">›</span></button>
       <button class="srow tap" data-act="disablePush"><span class="k">Turn off on this device</span><span class="v">›</span></button>`
    : `<button class="srow tap" data-act="enablePush"><span class="k">Turn on notifications</span><span class="v">›</span></button>`;
  const installNote = (!PUSH.standalone && PUSH.supported)
    ? `<div class="note">Notifications only work once Yassin Library is on your Home Screen. <b><a href="#" data-act="install" style="color:var(--accent);text-decoration:none">How to add it</a></b></div>` : '';
  const syncRow = sync
    ? `<div class="srow"><span class="k">Reminder sync</span><span class="v" style="color:${SYNC.status === 'error' ? 'var(--red)' : 'var(--green)'}">${SYNC.status === 'error' ? 'Needs attention' : (SYNC.at ? 'Synced ' + relWhen(SYNC.at) : 'Connected')}</span></div>`
    : `<div class="srow"><span class="k">Reminder sync</span><span class="v">Not connected</span></div>`;
  const syncActions = sync
    ? `<button class="srow tap" data-act="syncNow"><span class="k">Sync now</span><span class="v">›</span></button>
       <button class="srow tap" data-act="disconnectSync"><span class="k">Disconnect sync</span><span class="v">›</span></button>`
    : `<button class="srow tap" data-act="connectSync"><span class="k">Connect reminders</span><span class="v">›</span></button>`;
  const bioRow = bioOn
    ? `<div class="srow"><span class="k">Face ID unlock</span><span class="v" style="color:var(--green)">On</span></div>
       <button class="srow tap" data-act="reEnroll"><span class="k">Set up Face ID again</span><span class="v">›</span></button>
       <button class="srow tap" data-act="disableBio"><span class="k">Turn off Face ID</span><span class="v">›</span></button>`
    : `<button class="srow tap" data-act="enableBio"><span class="k">Turn on Face ID unlock</span><span class="v">›</span></button>`;
  return `
    <div class="view-head"><div><div class="eyebrow">Settings</div><h2>Yassin Library</h2></div></div>
    <div class="sgroup">
      <div class="gt">Reminders</div>
      ${notifRow}
      ${notifActions}
      ${installNote}
    </div>
    <div class="sgroup">
      <div class="gt">Payment reminders</div>
      ${syncRow}
      ${syncActions}
      <div class="note">Only payment titles, clients, amounts and due dates leave this phone, so a reminder can reach you while the app is closed. Passwords and site data never leave.</div>
    </div>
    <div class="sgroup">
      <div class="gt">Security</div>
      ${bioRow}
      <button class="srow tap" data-act="changePass"><span class="k">Change passphrase</span><span class="v">›</span></button>
      <button class="srow tap" data-act="exportBackup"><span class="k">Create encrypted backup</span><span class="v">›</span></button>
      <button class="srow tap" data-act="restoreBackup"><span class="k">Restore from backup</span><span class="v">›</span></button>
      <button class="srow tap" data-act="lock"><span class="k">Lock now</span><span class="v">›</span></button>
    </div>
    <div class="note">Everything is encrypted on this device with your passphrase. Passwords are never uploaded.</div>
    <div class="note" style="text-align:center;padding-top:4px">Version ${VERSION}</div>`;
}

/* ---------------- sheets ---------------- */
let sheetCloseTimer = null;
function openSheet(html, onMount) {
  const wrap = $('#sheetWrap'), sheet = $('#sheet');
  clearTimeout(sheetCloseTimer);
  sheet.innerHTML = '<div class="grab"></div>' + html;
  wrap.hidden = false;
  sheet.scrollTop = 0;
  requestAnimationFrame(() => wrap.classList.add('open'));
  if (onMount) onMount(sheet);
}
function closeSheet() {
  const wrap = $('#sheetWrap');
  if (!wrap || wrap.hidden) return;
  wrap.classList.remove('open');
  clearTimeout(sheetCloseTimer);
  sheetCloseTimer = setTimeout(() => {
    if (!wrap.classList.contains('open')) { wrap.hidden = true; $('#sheet').innerHTML = ''; }
  }, 400);
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (err) { /* ignore */ }
    ta.remove();
  }
  toast(label || 'Copied');
}

function openSite(id) {
  const s = DATA.sites.find((x) => x.id === id); if (!s) return;
  const accounts = s.accounts || [];
  const accHtml = accounts.length
    ? accounts.map((a) => `<div class="acc">
        <div class="who" data-act="editAccount" data-id="${esc(s.id)}" data-aid="${esc(a.id)}">
          ${a.platform ? `<div class="pf">${esc(a.platform)}</div>` : ''}
          <div class="em">${esc(a.email || 'No email saved')}</div>
          <div class="pw" data-pw="${esc(a.id)}">${'••••••••••••'}</div>
        </div>
        <button class="mini" data-act="showPw" data-id="${esc(s.id)}" data-aid="${esc(a.id)}">Show</button>
        <button class="mini" data-act="copyPw" data-id="${esc(s.id)}" data-aid="${esc(a.id)}">Copy</button>
      </div>`).join('')
    : `<div class="hintline">No accounts saved for this site yet.</div>`;
  openSheet(`
    <div class="head"><h3>${esc(s.name)}</h3><div class="sub">${esc(hostOf(s.url) || 'No link saved')}</div></div>
    ${s.url ? `<div class="linkbox"><a href="${esc(safeHref(s.url))}" target="_blank" rel="noopener">${esc(hostOf(s.url))}</a><button class="mini" data-act="openLink" data-id="${esc(s.id)}">Open</button></div>` : ''}
    ${accHtml}
    <div class="actrow"><button class="btn" data-act="newAccount" data-id="${esc(s.id)}">Add account</button></div>
    <div class="actrow">
      <button class="btn ghost" data-act="editSite" data-id="${esc(s.id)}">Edit site</button>
      <button class="btn ghost" data-act="deleteSite" data-id="${esc(s.id)}" style="color:var(--red)">Delete</button>
    </div>
    ${accounts.length ? `<div class="hintline" style="margin-top:12px;text-align:center">Tap an account to edit or remove it.</div>` : ''}
  `);
}

function formSite(id) {
  const s = id ? DATA.sites.find((x) => x.id === id) : null;
  openSheet(`
    <div class="head"><h3>${s ? 'Edit site' : 'New site'}</h3><div class="sub">${s ? 'Change the name or the link.' : 'A site you built, and the accounts that go with it.'}</div></div>
    <form id="siteForm" class="form">
      <label class="f"><span>Site name</span><input class="field" name="name" required value="${esc(s ? s.name : '')}" placeholder="Client or project" autocapitalize="words"></label>
      <label class="f"><span>Link</span><input class="field" name="url" value="${esc(s ? s.url : '')}" placeholder="https://" inputmode="url" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <button class="btn primary" type="submit">${s ? 'Save changes' : 'Add site'}</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    const f = $('#siteForm', sheet);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = f.name.value.trim();
      if (!name) { toast('Give the site a name'); return; }
      let siteId = id;
      if (s) { s.name = name; s.url = f.url.value.trim(); }
      else { const site = { id: uid(), name, url: f.url.value.trim(), accounts: [], createdAt: Date.now() }; DATA.sites.push(site); siteId = site.id; }
      await persist(); await render(); closeSheet();
      toast(s ? 'Saved' : 'Site added');
      if (!s) setTimeout(() => openSite(siteId), 280);
    });
  });
}

function formAccount(siteId, accId) {
  const s = DATA.sites.find((x) => x.id === siteId); if (!s) return;
  const a = accId ? (s.accounts || []).find((x) => x.id === accId) : null;
  openSheet(`
    <div class="head"><h3>${a ? 'Edit account' : 'Add account'}</h3><div class="sub">${esc(s.name)}</div></div>
    <form id="accForm" class="form">
      <label class="f"><span>Platform</span><input class="field" name="platform" value="${esc(a ? (a.platform || '') : '')}" placeholder="GitHub, Supabase, Vercel" autocapitalize="words"></label>
      <label class="f"><span>Email</span><input class="field" name="email" value="${esc(a ? a.email : '')}" placeholder="name@email.com" inputmode="email" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <label class="f"><span>Password</span><input class="field" name="password" value="${esc(a ? a.password : '')}" placeholder="Password" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <div class="hintline">Stored encrypted on this phone only. It is never uploaded.</div>
      <button class="btn primary" type="submit">${a ? 'Save' : 'Add account'}</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
      ${a ? `<button class="btn ghost" type="button" data-act="deleteAccount" data-id="${siteId}" data-aid="${a.id}" style="color:var(--red)">Remove this account</button>` : ''}
    </form>`, (sheet) => {
    const f = $('#accForm', sheet);
    setTimeout(() => { try { f.password.focus(); } catch (e) {} }, 300);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const platform = f.platform.value.trim();
      const email = f.email.value.trim();
      const password = f.password.value;
      if (!email && !password) { toast('Add an email or a password'); return; }
      s.accounts = s.accounts || [];
      if (a) { a.platform = platform; a.email = email; a.password = password; }
      else s.accounts.push({ id: uid(), platform, email, password, createdAt: Date.now() });
      await persist(); await render(); closeSheet();
      toast(a ? 'Saved' : 'Account added');
      setTimeout(() => openSite(siteId), 280);
    });
  });
}

function formPay(id) {
  const p = id ? DATA.payments.find((x) => x.id === id) : null;
  const today = new Date();
  const iso = today.getFullYear() + '-' + String(today.getMonth() + 1).padStart(2, '0') + '-' + String(today.getDate()).padStart(2, '0');
  openSheet(`
    <div class="head"><h3>${p ? 'Edit payment' : 'New payment'}</h3><div class="sub">${p ? 'Change the amount or the date.' : 'What a client owes you, and when.'}</div></div>
    <form id="payForm" class="form">
      <label class="f"><span>What for</span><input class="field" name="title" required value="${esc(p ? p.title : '')}" placeholder="Website build" autocapitalize="sentences"></label>
      <label class="f"><span>Client</span><input class="field" name="client" value="${esc(p ? p.client : '')}" placeholder="Client name" autocapitalize="words"></label>
      <div class="row2">
        <label class="f"><span>Amount (EGP)</span><input class="field" name="amount" inputmode="decimal" value="${p ? esc(String(p.amount)) : ''}" placeholder="0"></label>
        <label class="f"><span>Due date</span><input class="field" name="dueDate" type="date" required value="${esc(p ? p.dueDate : iso)}"></label>
      </div>
      <label class="f"><span>Remind me</span>
        <select class="field" name="leadDays">
          <option value="1"${p && p.leadDays === 1 ? ' selected' : ''}>1 day before</option>
          <option value="3"${!p || p.leadDays === 3 ? ' selected' : ''}>3 days before</option>
          <option value="7"${p && p.leadDays === 7 ? ' selected' : ''}>1 week before</option>
        </select>
      </label>
      <button class="btn primary" type="submit">${p ? 'Save changes' : 'Add payment'}</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    const f = $('#payForm', sheet);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const title = f.title.value.trim();
      const dueDate = f.dueDate.value;
      if (!title || !dueDate) { toast('Add what it is for and when it is due'); return; }
      const payload = {
        title, client: f.client.value.trim(),
        amount: Number(String(f.amount.value).replace(/[^0-9.]/g, '')) || 0,
        dueDate, leadDays: Number(f.leadDays.value) || 3
      };
      if (p) Object.assign(p, payload);
      else DATA.payments.push(Object.assign({ id: uid(), currency: 'EGP', collectedAt: null, createdAt: Date.now() }, payload));
      await persist(); await render(); closeSheet();
      toast(p ? 'Saved' : 'Payment added');
    });
  });
}

function openPay(id) {
  const p = DATA.payments.find((x) => x.id === id); if (!p) return;
  const n = daysUntil(p.dueDate);
  const when = p.collectedAt ? 'Collected' : n < 0 ? (-n === 1 ? '1 day late' : -n + ' days late') : n === 0 ? 'Due today' : n === 1 ? 'Due tomorrow' : 'Due in ' + n + ' days';
  openSheet(`
    <div class="head"><h3>${esc(p.title || 'Payment')}</h3><div class="sub">${esc(when)}</div></div>
    <div class="kv"><span class="k">Client</span><span class="v">${esc(p.client || '—')}</span></div>
    <div class="kv"><span class="k">Amount</span><span class="v">EGP ${fmtMoney(p.amount)}</span></div>
    <div class="kv"><span class="k">Due date</span><span class="v">${esc(relDate(p.dueDate))}</span></div>
    <div class="kv"><span class="k">Reminder</span><span class="v">${p.leadDays === 7 ? '1 week' : p.leadDays === 1 ? '1 day' : (p.leadDays || 3) + ' days'} before</span></div>
    <div class="actrow"><button class="btn ${p.collectedAt ? '' : 'primary'}" data-act="toggleCollected" data-id="${esc(p.id)}">${p.collectedAt ? 'Mark as not collected' : 'Mark as collected'}</button></div>
    <div class="actrow">
      <button class="btn ghost" data-act="editPay" data-id="${esc(p.id)}">Edit</button>
      <button class="btn ghost" data-act="deletePay" data-id="${esc(p.id)}" style="color:var(--red)">Delete</button>
    </div>
  `);
}

function sheetSync() {
  const token = (DATA.sync && DATA.sync.token) || '';
  openSheet(`
    <div class="head"><h3>Connect reminders</h3><div class="sub">One-time setup so a reminder can reach you when the app is closed.</div></div>
    <form id="syncForm" class="form">
      <label class="f"><span>Sync key</span><input class="field" name="token" value="${esc(token)}" placeholder="github_pat_…" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <div class="hintline">This key is stored inside your encrypted library and only lets the app write your payment dates to your private reminder repository. Nothing else can be read or changed with it.</div>
      <button class="btn primary" type="submit">Save and sync</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    const f = $('#syncForm', sheet);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      DATA.sync.token = f.token.value.trim();
      await persist(); closeSheet();
      const ok = await syncNow(true);
      toast(ok ? 'Reminders connected' : 'Could not connect — check the key');
      await render();
    });
  });
}

function sheetInstall() {
  openSheet(`
    <div class="head"><h3>Add to Home Screen</h3><div class="sub">iPhone and iPad, in Safari</div></div>
    <div class="kv"><span class="k">1</span><span class="v">Open this page in Safari</span></div>
    <div class="kv"><span class="k">2</span><span class="v">Tap the Share button</span></div>
    <div class="kv"><span class="k">3</span><span class="v">Choose “Add to Home Screen”</span></div>
    <div class="kv"><span class="k">4</span><span class="v">Tap “Add”, then open it from the icon</span></div>
    <div class="hintline" style="margin-top:14px">Notifications only arrive when the app is opened from its Home Screen icon.</div>
    <button class="btn" data-act="closeSheet">Got it</button>
  `);
}

function sheetChangePass() {
  openSheet(`
    <div class="head"><h3>Change passphrase</h3><div class="sub">The whole library is re-encrypted with the new one.</div></div>
    <form id="cpForm" class="form">
      <label class="f"><span>New passphrase</span><input class="field" name="p1" type="password" autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <label class="f"><span>Repeat it</span><input class="field" name="p2" type="password" autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <div class="hintline">If you use Face ID, it keeps working — it is re-linked to the new key automatically.</div>
      <button class="btn primary" type="submit">Change passphrase</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    const f = $('#cpForm', sheet);
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const p1 = f.p1.value, p2 = f.p2.value;
      if (!p1) { toast('Enter a passphrase'); return; }
      if (p1 !== p2) { toast('The two passphrases do not match'); return; }
      await changePassphrase(p1);
      closeSheet(); toast('Passphrase changed');
    });
  });
}

/* ---------------- search ---------------- */
function searchResults(term) {
  if (!term) return `<div class="hintline">Type a site, an email, a client, or part of a name.</div>`;
  const t = term.toLowerCase();
  const sites = DATA.sites.filter((s) => (s.name || '').toLowerCase().includes(t) || (s.url || '').toLowerCase().includes(t) || (s.accounts || []).some((a) => (a.email || '').toLowerCase().includes(t) || (a.platform || '').toLowerCase().includes(t)));
  const pays = DATA.payments.filter((p) => (p.title || '').toLowerCase().includes(t) || (p.client || '').toLowerCase().includes(t));
  let html = '';
  html += sites.map((s) => `<button class="sres" data-act="openSite" data-id="${esc(s.id)}"><span class="k">Site</span><div class="meta"><div class="name" style="font-size:14.5px">${esc(s.name)}</div><div class="line2" style="font-size:12px;color:var(--muted)">${esc(hostOf(s.url))}</div></div></button>`).join('');
  html += pays.map((p) => `<button class="sres" data-act="openPay" data-id="${esc(p.id)}"><span class="k">Payment</span><div class="meta"><div class="name" style="font-size:14.5px">${esc(p.title)}</div><div class="line2" style="font-size:12px;color:var(--muted)">${esc(p.client || 'No client')} · EGP ${fmtMoney(p.amount)}</div></div></button>`).join('');
  return html || `<div class="hintline">Nothing matches “${esc(term)}”.</div>`;
}
function openSearch() {
  openSheet(`
    <div class="searchbox"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4"/></svg>
      <input id="q" placeholder="Search everything" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="search"></div>
    <div id="qres"></div>`, (sheet) => {
    const q = $('#q', sheet);
    const run = () => { $('#qres', sheet).innerHTML = searchResults(q.value.trim()); };
    q.addEventListener('input', run);
    run();
    setTimeout(() => { try { q.focus(); } catch (e) {} }, 260);
  });
}

/* ---------------- sync ---------------- */
let syncTimer = null;
function ghHeaders(token) {
  return { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
}
function syncPayload() {
  const reminders = DATA.payments.filter((p) => !p.collectedAt).map((p) => ({
    id: p.id, title: p.title || 'Payment', client: p.client || '', amount: Number(p.amount) || 0,
    currency: p.currency || 'EGP', dueDate: p.dueDate, leadDays: p.leadDays || 3
  }));
  return { v: 1, updatedAt: new Date().toISOString(), subscriptions: (DATA.push && DATA.push.subs) || [], reminders };
}
function scheduleSync() {
  if (!DATA || !DATA.sync || !DATA.sync.token) return;
  clearTimeout(syncTimer);
  syncTimer = setTimeout(() => { syncNow().catch(() => {}); }, 1500);
}
let syncInFlight = null;
function syncNow() {
  if (syncInFlight) return syncInFlight;
  syncInFlight = doSync().finally(() => { syncInFlight = null; });
  return syncInFlight;
}
async function doSync() {
  const token = DATA && DATA.sync && DATA.sync.token;
  if (!token) return false;
  const api = 'https://api.github.com/repos/' + GH.owner + '/' + GH.data + '/contents/sync.json';
  const body = { message: 'library: sync reminders', content: b64(enc.encode(JSON.stringify(syncPayload(), null, 1))), branch: GH.branch };
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      let sha = null;
      const g = await fetch(api + '?ref=' + GH.branch, { headers: ghHeaders(token), cache: 'no-store' });
      if (g.ok) { const j = await g.json(); sha = j.sha; }
      else if (g.status !== 404) throw new Error('read ' + g.status);
      const req = Object.assign({}, body);
      if (sha) req.sha = sha;
      const r = await fetch(api, { method: 'PUT', headers: Object.assign({ 'Content-Type': 'application/json' }, ghHeaders(token)), body: JSON.stringify(req) });
      if (r.status === 409 || r.status === 422) { await new Promise((res) => setTimeout(res, 400)); continue; }
      if (!r.ok) throw new Error('write ' + r.status);
      SYNC.status = 'ok'; SYNC.at = Date.now(); SYNC.msg = '';
      if (TAB === 'settings') render();
      return true;
    }
    throw new Error('write 409');
  } catch (err) {
    SYNC.status = 'error'; SYNC.msg = String((err && err.message) || err);
    if (TAB === 'settings') render();
    return false;
  }
}

/* ---------------- push ---------------- */
function urlB64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
async function enablePush() {
  if (!PUSH.supported) { toast('This browser cannot show notifications'); return; }
  if (!isStandalone()) { sheetInstall(); return; }
  let perm;
  try { perm = await Notification.requestPermission(); } catch (e) { perm = 'denied'; }
  if (perm !== 'granted') { toast(perm === 'denied' ? 'Notifications are blocked in iOS Settings' : 'Notifications were not allowed'); return; }
  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlB64ToUint8Array(VAPID_PUBLIC) });
    const j = sub.toJSON();
    DATA.push = DATA.push || { subs: [] };
    DATA.push.subs = (DATA.push.subs || []).filter((x) => x.endpoint !== j.endpoint);
    DATA.push.subs.push({ endpoint: j.endpoint, keys: j.keys, at: Date.now() });
    await persist();
    await refreshPush(); await render();
    const ok = await syncNow();
    toast(ok ? 'Notifications are on' : 'Notifications on — connect reminders to get them while closed');
  } catch (err) {
    toast('Could not turn on notifications');
  }
}
async function disablePush() {
  try {
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    if (sub) {
      const ep = sub.endpoint;
      await sub.unsubscribe();
      if (DATA.push && DATA.push.subs) DATA.push.subs = DATA.push.subs.filter((x) => x.endpoint !== ep);
      await persist();
    }
  } catch (e) { /* ignore */ }
  await refreshPush(); await render();
  toast('Notifications off on this device');
}
async function testPush() {
  const token = DATA.sync && DATA.sync.token;
  if (!token) { toast('Connect reminders first'); return; }
  try {
    const url = 'https://api.github.com/repos/' + GH.owner + '/' + GH.data + '/actions/workflows/' + GH.workflow + '/dispatches';
    const r = await fetch(url, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' }, ghHeaders(token)), body: JSON.stringify({ ref: GH.branch, inputs: { test: 'true' } }) });
    toast(r.ok || r.status === 204 ? 'Test sent — it can take a minute' : 'Could not send the test');
  } catch (e) { toast('Could not send the test'); }
}

/* ---------------- actions ---------------- */
document.addEventListener('click', async (e) => {
  const t = e.target.closest('[data-act]');
  if (!t) return;
  const act = t.dataset.act;
  const id = t.dataset.id, aid = t.dataset.aid;
  if (act !== 'openLink') e.preventDefault();
  const site = id ? DATA.sites.find((x) => x.id === id) : null;
  const pay = id ? DATA.payments.find((x) => x.id === id) : null;
  try {
    switch (act) {
      case 'closeSheet': closeSheet(); break;
      case 'lock': lockNow(); break;
      case 'search': openSearch(); break;
      case 'install': sheetInstall(); break;
      case 'newSite': formSite(); break;
      case 'openSite': openSite(id); break;
      case 'editSite': formSite(id); break;
      case 'openLink': { const href = site && safeHref(site.url); if (href) window.open(href, '_blank', 'noopener'); break; }
      case 'newAccount': formAccount(id); break;
      case 'editAccount': formAccount(id, aid); break;
      case 'copyPw': { const a = site && (site.accounts || []).find((x) => x.id === aid); if (a) await copyText(a.password || '', 'Password copied'); break; }
      case 'showPw': {
        const a = site && (site.accounts || []).find((x) => x.id === aid);
        const box = $('[data-pw="' + aid + '"]', $('#sheet'));
        if (a && box) { const shown = box.classList.toggle('shown'); box.textContent = shown ? (a.password || '—') : '••••••••••••'; t.textContent = shown ? 'Hide' : 'Show'; }
        break;
      }
      case 'deleteAccount': {
        const a = site && (site.accounts || []).find((x) => x.id === aid);
        if (!a) break;
        sheetConfirm('Remove this account?', 'The email and password are deleted from this phone.', 'Remove', async () => {
          site.accounts = (site.accounts || []).filter((x) => x.id !== aid);
          await persist(); await render(); openSite(site.id);
        });
        break;
      }
      case 'deleteSite': {
        if (!site) break;
        sheetConfirm('Delete ' + site.name + '?', 'Its accounts and passwords are deleted from this phone.', 'Delete site', async () => {
          DATA.sites = DATA.sites.filter((x) => x.id !== id);
          await persist(); await render(); closeSheet();
          toast('Site deleted');
        });
        break;
      }
      case 'newPay': formPay(); break;
      case 'openPay': openPay(id); break;
      case 'editPay': formPay(id); break;
      case 'deletePay': {
        if (!pay) break;
        sheetConfirm('Delete this payment?', 'It stops appearing in your reminders.', 'Delete', async () => {
          DATA.payments = DATA.payments.filter((x) => x.id !== id);
          await persist(); await render(); closeSheet();
          toast('Payment deleted');
        });
        break;
      }
      case 'toggleCollected': {
        if (!pay) break;
        pay.collectedAt = pay.collectedAt ? null : Date.now();
        await persist(); await render(); closeSheet();
        toast(pay.collectedAt ? 'Marked as collected' : 'Marked as not collected');
        break;
      }
      case 'enablePush': await enablePush(); break;
      case 'disablePush': await disablePush(); break;
      case 'testPush': await testPush(); break;
      case 'connectSync': sheetSync(); break;
      case 'syncNow': { const ok = await syncNow(); toast(ok ? 'Synced' : 'Sync failed'); break; }
      case 'disconnectSync': {
        sheetConfirm('Disconnect reminders?', 'Payment reminders stop arriving while the app is closed. Nothing is deleted.', 'Disconnect', async () => {
          DATA.sync.token = ''; await persist(); await render(); toast('Reminders disconnected');
        });
        break;
      }
      case 'enableBio':
      case 'reEnroll': {
        toast('Follow the Face ID prompt');
        try {
          await enrollFaceId();
          await render();
          toast('Face ID is on');
        } catch (err) {
          toast(err && err.message === 'no-platform' ? 'Face ID is not available in this browser' : 'Face ID setup did not finish');
        }
        break;
      }
      case 'disableBio': await disableFaceId(); await render(); toast('Face ID is off'); break;
      case 'changePass': sheetChangePass(); break;
      case 'exportBackup': sheetExport(); break;
      case 'restoreBackup': sheetRestore(); break;
      default: break;
    }
  } catch (err) {
    toast('Something went wrong');
  }
});

function sheetConfirm(title, sub, yes, onYes) {
  openSheet(`
    <div class="head"><h3>${esc(title)}</h3><div class="sub">${esc(sub)}</div></div>
    <button class="btn danger" id="confirmYes">${esc(yes)}</button>
    <button class="btn ghost" data-act="closeSheet">Cancel</button>`, (sheet) => {
    $('#confirmYes', sheet).addEventListener('click', async () => { closeSheet(); await onYes(); });
  });
}

document.addEventListener('click', (e) => {
  const tab = e.target.closest('#tabs .tab');
  if (!tab || !DATA) return;
  TAB = tab.dataset.tab;
  window.scrollTo(0, 0);
  render();
});

/* ---------------- lock / unlock ---------------- */
function showLock(rec) {
  const lock = $('#lock');
  lock.hidden = false;
  lock.classList.remove('leaving');
  const first = !rec;
  $('#pass2').hidden = !first;
  $('#lockHint').textContent = first ? 'Create a passphrase' : 'Enter your passphrase';
  $('#lockBtn').textContent = first ? 'Create library' : 'Unlock';
  $('#lockNote').innerHTML = first
    ? 'This passphrase encrypts everything on this phone. It is never stored or sent anywhere, and it cannot be recovered — so use one you will remember.'
    : '';
  $('#bioBtn').hidden = !(rec && rec.bio);
  const rb = $('#restoreBtn');
  if (rb) rb.hidden = !first;
  $('#pass').value = ''; $('#pass2').value = '';
}

async function enterApp() {
  const lock = $('#lock');
  lock.classList.add('leaving');
  $('#app').hidden = false;
  TAB = 'sites';
  await render();
  setTimeout(() => { lock.hidden = true; lock.classList.remove('leaving'); }, 380);
  refreshPush();
  if (DATA.sync && DATA.sync.token) syncNow();
}

function lockNow() {
  KEY = null; DATA = null;
  if (MASTER) { MASTER.fill(0); MASTER = null; }
  closeSheet();
  $('#app').hidden = true;
  getRec().then((rec) => showLock(rec));
}

async function onLockSubmit(e) {
  e.preventDefault();
  const pass = $('#pass').value;
  if (!pass) return;
  const rec = await getRec();
  const btn = $('#lockBtn');
  btn.disabled = true;
  try {
    if (!rec) {
      if (pass !== $('#pass2').value) throw new Error('match');
      await createVault(pass);
    } else {
      await unlockWithPass(pass);
    }
    btn.disabled = false;
    await enterApp();
  } catch (err) {
    btn.disabled = false;
    $('#lockHint').textContent = err.message === 'match' ? 'The two passphrases do not match' : err.message === 'bad-pass' ? 'Wrong passphrase' : 'Could not unlock';
    const f = $('#lockForm');
    f.classList.add('shake');
    setTimeout(() => f.classList.remove('shake'), 450);
    if (navigator.vibrate) { try { navigator.vibrate(25); } catch (e2) {} }
  }
}

async function onBioUnlock() {
  const btn = $('#bioBtn');
  btn.disabled = true;
  try {
    await unlockWithFaceId();
    btn.disabled = false;
    await enterApp();
  } catch (err) {
    btn.disabled = false;
    toast('Face ID did not work — use your passphrase');
    $('#pass').focus();
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (hiddenAt && KEY && Date.now() - hiddenAt > AUTO_LOCK_MS) lockNow();
  hiddenAt = 0;
});


/* ---------------- encrypted backup ---------------- */
async function verifyPassphrase(pass) {
  const rec = await getRec();
  if (!rec) throw new Error('no-vault');
  const kek = await deriveKek(pass, unb64(rec.salt), rec.iter || PBKDF2_ITER);
  await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.passWrap.iv) }, kek, unb64(rec.passWrap.ct));
  return true;
}

async function exportBackup(pass) {
  await verifyPassphrase(pass);
  const salt = rand(16);
  const key = await deriveKek(pass, salt, PBKDF2_ITER);
  const payload = JSON.stringify({ app: 'yassin-library', v: 1, exportedAt: new Date().toISOString(), data: DATA });
  const body = await aesEnc(key, enc.encode(payload));
  const file = { app: 'yassin-library-backup', v: 1, kdf: { salt: b64(salt), iter: PBKDF2_ITER }, iv: body.iv, ct: body.ct };
  const name = 'yassin-library-' + new Date().toISOString().slice(0, 10) + '.json';
  const blob = new Blob([JSON.stringify(file)], { type: 'application/json' });
  const f = new File([blob], name, { type: 'application/json' });
  try {
    if (navigator.canShare && navigator.canShare({ files: [f] })) {
      await navigator.share({ files: [f], title: 'Yassin Library backup' });
      return true;
    }
  } catch (e) { /* fall through to download */ }
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  return true;
}

async function restoreBackup(file, pass) {
  const obj = JSON.parse(await file.text());
  if (!obj || obj.app !== 'yassin-library-backup' || !obj.kdf || !obj.ct) throw new Error('not-a-backup');
  const key = await deriveKek(pass, unb64(obj.kdf.salt), obj.kdf.iter || PBKDF2_ITER);
  const pt = await aesDec(key, obj);
  const parsed = JSON.parse(dec.decode(pt));
  const data = parsed.data;
  if (!data || !Array.isArray(data.sites)) throw new Error('bad-data');
  const salt = rand(16);
  const kek = await deriveKek(pass, salt, PBKDF2_ITER);
  const master = rand(32);
  const rec = { v: 2, iter: PBKDF2_ITER, salt: b64(salt), passWrap: await aesEnc(kek, master), vault: null, bio: null, updatedAt: Date.now() };
  KEY = await importAes(master); MASTER = master; DATA = data;
  DATA.sites = DATA.sites || []; DATA.payments = DATA.payments || [];
  DATA.push = DATA.push || { subs: [] }; DATA.sync = DATA.sync || { token: '' };
  rec.vault = await aesEnc(KEY, enc.encode(JSON.stringify(DATA)));
  await idbSet('vault', rec);
  await idbDel('bios');
  return true;
}

function sheetExport() {
  openSheet(`
    <div class="head"><h3>Encrypted backup</h3><div class="sub">Every site, account and payment date, locked with your passphrase.</div></div>
    <form id="exForm" class="form">
      <label class="f"><span>Your passphrase</span><input class="field" name="p" type="password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <div class="hintline">The backup file is useless without this passphrase, so keep both somewhere safe. Save it to Files or send it to yourself.</div>
      <button class="btn primary" type="submit">Create backup</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    $('#exForm', sheet).addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = e.target.p.value;
      if (!pass) { toast('Enter your passphrase'); return; }
      try { await exportBackup(pass); closeSheet(); toast('Backup created'); }
      catch (err) { toast(err && err.message === 'bad-pass' ? 'That is not your passphrase' : 'Could not create the backup'); }
    });
  });
}

function sheetRestore() {
  openSheet(`
    <div class="head"><h3>Restore a backup</h3><div class="sub">Choose the backup file, then the passphrase you used for it.</div></div>
    <form id="rsForm" class="form">
      <label class="f"><span>Backup file</span><input class="field" type="file" name="file" accept="application/json,.json"></label>
      <label class="f"><span>Backup passphrase</span><input class="field" name="p" type="password" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
      <div class="hintline">Restoring replaces what is on this phone with what is in the file. Face ID is turned off and can be set up again.</div>
      <button class="btn primary" type="submit">Restore</button>
      <button class="btn ghost" type="button" data-act="closeSheet">Cancel</button>
    </form>`, (sheet) => {
    $('#rsForm', sheet).addEventListener('submit', async (e) => {
      e.preventDefault();
      const file = e.target.file.files && e.target.file.files[0];
      const pass = e.target.p.value;
      if (!file) { toast('Choose a backup file'); return; }
      if (!pass) { toast('Enter the backup passphrase'); return; }
      try {
        await restoreBackup(file, pass);
        closeSheet();
        toast('Backup restored');
        await enterApp();
      } catch (err) { toast('That file could not be restored'); }
    });
  });
}

/* ---------------- boot ---------------- */
(async function boot() {
  if ('serviceWorker' in navigator) { try { await navigator.serviceWorker.register('sw.js'); } catch (e) {} }
  $('#lockForm').addEventListener('submit', onLockSubmit);
  $('#bioBtn').addEventListener('click', onBioUnlock);
  const rb = $('#restoreBtn');
  if (rb) rb.addEventListener('click', sheetRestore);
  const rec = await getRec();
  showLock(rec);
  refreshPush();
  setTimeout(() => { try { $('#pass').focus(); } catch (e) {} }, 300);
})();
