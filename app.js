/* Логика выпуска лицензий S Optimization.
   Подпись считается локально через WebCrypto, интернет не нужен. */

'use strict';

const STORE_KEY = 'sopt.keyblob.v1';
const STORE_LOG = 'sopt.log.v1';
const ITER = 200000;
const APP_VERSION = 'v4.1';

/* Тарифы. Код попадает в файл лицензии строкой TIER. */
const TIERS = { standard: 'Стандарт', pro: 'PRO' };

let signingKey = null;
let result = null;
let issuing = false;
let formRevision = 0;
let submittedIdentity = false;

// ---------------- утилиты ----------------

function b64FromBytes(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64FromText(text) {
  return b64FromBytes(new TextEncoder().encode(text));
}

function bytesFromB64(b64) {
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function validateId(raw) {
  const id = raw.replace(/[- \t\r\n]/g, '');
  if (/[^0-9a-f]/i.test(id)) {
    return { error: 'В ID есть недопустимый символ. Используйте 0–9 и A–F.' };
  }
  if (id.length !== 32) {
    return { error: 'Символов в ID: ' + id.length + ' из 32.' };
  }
  return { value: id.toUpperCase() };
}

function normalizeName(raw) {
  const name = raw.trim();
  return /[\u0000-\u001f\u007f-\u009f]/.test(name) ? '' : name;
}

function formatDate(d) {
  const p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
}

function pemToDer(pem) {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  if (!b64) throw new Error('пустой ключ');
  return bytesFromB64(b64);
}

// ---------------- криптография ----------------

async function deriveAesKey(pass, salt, iterations) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encryptPem(pem, pass) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(pass, salt, ITER);
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(pem));
  return {
    v: 1,
    iter: ITER,
    salt: b64FromBytes(salt),
    iv: b64FromBytes(iv),
    data: b64FromBytes(new Uint8Array(data))
  };
}

async function decryptPem(blob, pass) {
  const salt = bytesFromB64(blob.salt);
  const iv = bytesFromB64(blob.iv);
  const key = await deriveAesKey(pass, salt, blob.iter || ITER);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv }, key, bytesFromB64(blob.data));
  return new TextDecoder().decode(plain);
}

async function importSigningKey(pem) {
  const der = pemToDer(pem);
  // extractable = false: ключ нельзя выгрузить обратно из браузера
  return crypto.subtle.importKey(
    'pkcs8', der,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false, ['sign']);
}

// ---------------- формирование лицензии ----------------

function buildPayload(id, name, tier, date) {
  return 'SOPT-LIC1\n' +
    'NAME=' + b64FromText(name) + '\n' +
    'CLIENT=' + name + '\n' +
    'ISSUED=' + date + '\n' +
    'TIER=' + tier + '\n' +
    'C1=' + id.slice(0, 8) + '\n' +
    'C2=' + id.slice(8, 16) + '\n' +
    'C3=' + id.slice(16, 24) + '\n' +
    'C4=' + id.slice(24, 32);
}

async function sign(payload) {
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signingKey,
    new TextEncoder().encode(payload));
  // WebCrypto отдаёт «сырую» подпись r||s — именно это ждёт программа
  return payload + '\nSIG=' + b64FromBytes(new Uint8Array(sig)) + '\n';
}

// ---------------- журнал ----------------

function readLog() {
  try {
    const raw = localStorage.getItem(STORE_LOG);
    return raw ? JSON.parse(raw) : [];
  } catch (e) { return []; }
}

function pushLog(entry) {
  const log = readLog();
  log.unshift(entry);
  try { localStorage.setItem(STORE_LOG, JSON.stringify(log.slice(0, 30))); } catch (e) {}
  renderLog();
}

function renderLog() {
  const box = document.getElementById('log-list');
  if (!box) return;
  const log = readLog();
  if (!log.length) {
    box.className = 'hint';
    box.textContent = 'Пока пусто.';
    return;
  }
  box.className = '';
  box.innerHTML = '';
  log.forEach(function (item) {
    const div = document.createElement('div');
    div.className = 'log-item';
    const b = document.createElement('b');
    b.textContent = item.name;
    div.appendChild(b);
    div.appendChild(document.createTextNode(
      (item.tier ? ' · ' + item.tier : '') + ' · ' + item.date));
    div.appendChild(document.createElement('br'));
    div.appendChild(document.createTextNode(item.id));
    box.appendChild(div);
  });
}

// ---------------- экраны ----------------

function show(id) {
  ['screen-setup', 'screen-unlock', 'screen-main'].forEach(function (s) {
    const el = document.getElementById(s);
    if (!el) return;
    el.classList.toggle('hidden', s !== id);
  });
}

function setStatus(id, text, kind) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text || '';
  el.className = 'status' + (kind ? ' ' + kind : '');
}

function storedBlob() {
  try {
    const raw = localStorage.getItem(STORE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (e) { return null; }
}

// ---------------- сценарии ----------------

async function saveKey() {
  const pem = document.getElementById('setup-key').value.trim();
  const p1 = document.getElementById('setup-pass').value;
  const p2 = document.getElementById('setup-pass2').value;

  if (pem.indexOf('BEGIN') < 0) {
    setStatus('setup-status', 'Вставьте ключ: он должен начинаться с BEGIN PRIVATE KEY', 'err');
    return;
  }
  if (p1.length < 8) {
    setStatus('setup-status', 'Пароль должен быть не короче 8 символов', 'err');
    return;
  }
  if (p1 !== p2) {
    setStatus('setup-status', 'Пароли не совпадают', 'err');
    return;
  }

  try {
    await importSigningKey(pem);                       // проверка, что ключ валиден
    const blob = await encryptPem(pem, p1);
    localStorage.setItem(STORE_KEY, JSON.stringify(blob));
    document.getElementById('setup-pass').value = '';
    document.getElementById('setup-pass2').value = '';
    document.getElementById('setup-key').value = '';
    setStatus('setup-status', 'Ключ сохранён. Разблокируйте его паролем.', 'ok');
    document.getElementById('unlock-pass').value = '';
    show('screen-unlock');
    document.getElementById('unlock-pass').focus();
  } catch (e) {
    setStatus('setup-status', 'Не удалось прочитать ключ: ' + e.message, 'err');
  }
}

async function unlock() {
  const blob = storedBlob();
  if (!blob) { show('screen-setup'); return; }
  const pass = document.getElementById('unlock-pass').value;
  if (!pass) { setStatus('unlock-status', 'Введите пароль', 'err'); return; }

  try {
    const pem = await decryptPem(blob, pass);
    signingKey = await importSigningKey(pem);
    document.getElementById('unlock-pass').value = '';
    setStatus('unlock-status', '');
    show('screen-main');
    updateIssueForm();
    renderLog();
  } catch (e) {
    setStatus('unlock-status', 'Неверный пароль или повреждённый ключ', 'err');
  }
}

function updateIssueForm() {
  const idInput = document.getElementById('machine-id');
  const nameInput = document.getElementById('client-name');
  const id = validateId(idInput.value);
  const name = normalizeName(nameInput.value);
  const checkedTier = document.querySelector('input[name="tier"]:checked');
  const tier = checkedTier && Object.hasOwn(TIERS, checkedTier.value) ? checkedTier.value : '';

  const idError = idInput.value && id.error;
  const idHint = document.getElementById('id-hint');
  idHint.textContent = idError || (id.value ? 'Формат ID верный.' : '32 символа от 0 до 9 и от A до F.');
  idHint.classList.toggle('err', Boolean(idError));
  idInput.setAttribute('aria-invalid', String(Boolean(idError)));

  const nameError = Boolean(nameInput.value && !name);
  nameInput.setAttribute('aria-invalid', String(nameError));
  document.getElementById('name-hint').textContent = nameError ? 'Введите имя клиента одной строкой.' : '';

  document.getElementById('btn-issue').disabled = !signingKey || issuing || !id.value || !name || !tier;
  return { id: id.value, name: name, tier: tier };
}

function clearResult() {
  result = null;
  document.getElementById('result-details').classList.add('hidden');
  document.getElementById('result-empty').classList.remove('hidden');
  document.getElementById('result-name').textContent = '';
  document.getElementById('result-tier').textContent = '';
  document.getElementById('license-text').textContent = '';
  setStatus('result-status', '');
}

function onFormEdit(event) {
  if (submittedIdentity && event?.target.matches('#machine-id, #client-name')) {
    const selected = document.querySelector('input[name="tier"]:checked');
    if (selected) selected.checked = false;
    submittedIdentity = false;
  }
  formRevision++;
  clearResult();
  setStatus('issue-status', '');
  updateIssueForm();
}

async function issue(event) {
  event.preventDefault();
  const { id, name, tier } = updateIssueForm();
  if (!signingKey || issuing || !id || !name || !tier) return;

  const revision = formRevision;
  const date = formatDate(new Date());
  const tierLabel = TIERS[tier];
  clearResult();
  submittedIdentity = true;
  issuing = true;
  updateIssueForm();
  setStatus('issue-status', 'Выпускаю лицензию…');

  try {
    const license = await sign(buildPayload(id, name, tier, date));
    if (formRevision !== revision) return;

    result = { license: license, name: name };
    document.getElementById('result-name').textContent = name;
    document.getElementById('result-tier').textContent = tierLabel;
    document.getElementById('license-text').textContent = result.license;
    document.getElementById('result-empty').classList.add('hidden');
    document.getElementById('result-details').classList.remove('hidden');
    setStatus('issue-status', '');
    pushLog({ name: name, id: id, date: date, tier: tierLabel });
    document.getElementById('result-title').focus({ preventScroll: true });
    document.getElementById('result-card').scrollIntoView({ block: 'nearest' });
  } catch (e) {
    if (formRevision === revision) setStatus('issue-status', 'Ошибка: ' + e.message, 'err');
  } finally {
    issuing = false;
    updateIssueForm();
  }
}

function fileSafe(name) {
  const cleaned = name.replace(/[^0-9A-Za-zА-Яа-яЁё]/g, '_').replace(/_+/g, '_');
  return cleaned || 'client';
}

function downloadText(name, text) {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function () { URL.revokeObjectURL(url); }, 3000);
}

function download() {
  if (!result) return;
  downloadText('license_' + fileSafe(result.name) + '.key', result.license);
  setStatus('result-status', 'Файл скачан. Отправьте его клиенту.', 'ok');
}

async function copyLicense() {
  const current = result;
  if (!current) return;
  try {
    await navigator.clipboard.writeText(current.license);
    if (result === current) setStatus('result-status', 'Скопировано в буфер обмена.', 'ok');
  } catch (e) {
    if (result === current) setStatus('result-status', 'Не удалось скопировать — выделите текст вручную.', 'err');
  }
}

function resetLicenseForm() {
  document.getElementById('license-form').reset();
  submittedIdentity = false;
  onFormEdit();
}

function nextOne() {
  resetLicenseForm();
  document.getElementById('machine-id').focus();
}

async function checkUpdate() {
  const button = document.getElementById('btn-update');
  button.disabled = true;
  setStatus('update-status', 'Проверяю обновление…');

  try {
    if (!navigator.onLine) throw new Error('Нет подключения');
    if ('serviceWorker' in navigator) {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg) await reg.update();
    }
    location.reload();
  } catch (e) {
    setStatus('update-status', 'Не удалось проверить обновление. Проверьте подключение к интернету.', 'err');
    button.disabled = false;
  }
}

function lock() {
  signingKey = null;
  resetLicenseForm();
  document.getElementById('unlock-pass').value = '';
  setStatus('unlock-status', '');
  show('screen-unlock');
  document.getElementById('unlock-pass').focus();
}

function resetKey() {
  if (!confirm('Удалить сохранённый ключ из этого браузера?')) return;
  localStorage.removeItem(STORE_KEY);
  signingKey = null;
  show('screen-setup');
}

// ---------------- запуск ----------------

function init() {
  const pick = document.getElementById('btn-pick-key');
  const file = document.getElementById('file-key');

  pick.addEventListener('click', function () { file.click(); });
  file.addEventListener('change', function () {
    const f = file.files && file.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = function () {
      document.getElementById('setup-key').value = String(reader.result || '');
      setStatus('setup-status', 'Файл загружен. Придумайте пароль.', '');
    };
    reader.readAsText(f);
  });

  document.getElementById('btn-save-key').addEventListener('click', saveKey);
  document.getElementById('btn-unlock').addEventListener('click', unlock);
  document.getElementById('btn-reset').addEventListener('click', resetKey);
  const form = document.getElementById('license-form');
  form.addEventListener('submit', issue);
  form.addEventListener('input', onFormEdit);
  document.getElementById('btn-save').addEventListener('click', download);
  document.getElementById('btn-copy').addEventListener('click', copyLicense);
  document.getElementById('btn-next').addEventListener('click', nextOne);
  document.getElementById('btn-lock').addEventListener('click', lock);
  document.getElementById('btn-update').addEventListener('click', checkUpdate);

  const versionEl = document.getElementById('app-version');
  if (versionEl) versionEl.textContent = APP_VERSION;

  updateIssueForm();

  document.getElementById('unlock-pass').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') unlock();
  });

  if (storedBlob()) {
    show('screen-unlock');
    document.getElementById('unlock-pass').focus();
  } else {
    show('screen-setup');
  }

  renderLog();

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js?v=' + APP_VERSION).catch(function () {});
  }
}

document.addEventListener('DOMContentLoaded', init);
