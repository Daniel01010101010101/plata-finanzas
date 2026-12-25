const { createClient } = window.supabase;

/* ============================================================
   Plata · Finanzas personales
   - Acceso: Supabase Auth (correo + contraseña) y token 2FA opcional
   - Cifrado: AES-GCM 256 en el navegador. La llave de datos se envuelve
     con una clave de cifrado que solo conoce el usuario (PBKDF2 600k).
     El servidor solo guarda texto cifrado.
   ============================================================ */

const SUPABASE_URL = 'https://juryqxuhxtcctnaqqlsi.supabase.co';
const SUPABASE_KEY = 'sb_publishable_lZugQJYGIQilZXR4-jn5Ug_k6D_WLrk';
const sb = createClient(SUPABASE_URL, SUPABASE_KEY, { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true } });

const PBKDF2_ITER = 600000;
const TZ = 'America/Bogota';

/* ---------------- utilidades ---------------- */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = new Intl.NumberFormat('es-CO', { style: 'currency', currency: 'COP', maximumFractionDigits: 0 });
const money = (n) => fmt.format(Math.round(Number(n) || 0));
const short = (n) => { n = Math.round(n || 0); const a = Math.abs(n); if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1).replace('.', ',') + ' M'; if (a >= 1e3) return Math.round(n / 1e3) + ' k'; return String(n); };
const parseAmount = (s) => { s = String(s || '').replace(/[^\d,.-]/g, ''); if (!s) return 0; s = s.replace(/\./g, '').replace(',', '.'); return Math.abs(parseFloat(s) || 0); };
const uid = () => crypto.randomUUID();
const todayStr = () => new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(new Date());
const nowTime = () => new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hour: '2-digit', minute: '2-digit' }).format(new Date());
const curMonth = () => todayStr().slice(0, 7);
const monthLabel = (m) => { const [y, mo] = m.split('-').map(Number); return new Date(y, mo - 1, 1).toLocaleDateString('es-CO', { month: 'long', year: 'numeric' }); };
const shiftMonth = (m, d) => { const [y, mo] = m.split('-').map(Number); const dt = new Date(y, mo - 1 + d, 1); return dt.getFullYear() + '-' + String(dt.getMonth() + 1).padStart(2, '0'); };
const daysIn = (m) => { const [y, mo] = m.split('-').map(Number); return new Date(y, mo, 0).getDate(); };
const dayLabel = (d) => { const [y, m, dd] = d.split('-').map(Number); return new Date(y, m - 1, dd).toLocaleDateString('es-CO', { weekday: 'long', day: 'numeric', month: 'long' }); };
const toLocal = (iso) => { const d = new Date(iso); return { date: new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(d), time: new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hour: '2-digit', minute: '2-digit' }).format(d) }; };
function toast(t, ms = 2600) { const el = document.createElement('div'); el.className = 'toast'; el.textContent = t; document.body.appendChild(el); setTimeout(() => el.remove(), ms); }

/* ---------------- cifrado ---------------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKEK(pass, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(saltB64), iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
async function wrapDEK(dek, pass) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const kek = await deriveKEK(pass, salt, PBKDF2_ITER);
  const wrapped = await crypto.subtle.wrapKey('raw', dek, kek, { name: 'AES-GCM', iv });
  return { salt, iterations: PBKDF2_ITER, wrapped_key: b64(wrapped), iv: b64(iv) };
}
async function unwrapDEK(v, pass) {
  const kek = await deriveKEK(pass, v.salt, v.iterations);
  return crypto.subtle.unwrapKey('raw', unb64(v.wrapped_key), kek, { name: 'AES-GCM', iv: unb64(v.iv) }, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}
async function encryptObj(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, S.dek, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), data: b64(ct) };
}
async function decryptRow(r) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(r.iv) }, S.dek, unb64(r.data));
  return JSON.parse(dec.decode(pt));
}

/* ---------------- estado ---------------- */
const DEFAULT_SETTINGS = {
  type: 'settings',
  catsGasto: ['Vivienda', 'Alimentación', 'Mercado', 'Transporte', 'Servicios', 'Deudas', 'Salud', 'Gimnasio', 'Entretenimiento', 'Compras', 'Suscripciones', 'Educación', 'Trámites', 'Negocio', 'Otros'],
  catsIngreso: ['Salario', 'Honorarios', 'Negocio', 'Ventas', 'Reembolsos', 'Otros ingresos'],
  medios: ['Bancolombia', 'Nequi', 'PSE', 'Tarjeta de crédito', 'Efectivo', 'Daviplata', 'BBVA', 'Otro'],
  budgets: {}, autolock: 5, savingsGoal: 20
};
const CAT_ICON = { Vivienda: '🏠', 'Alimentación': '🍽️', Mercado: '🛒', Transporte: '🚗', Servicios: '💡', Deudas: '🏦', Salud: '🩺', Gimnasio: '🏋️', Entretenimiento: '🎬', Compras: '🛍️', Suscripciones: '📺', 'Educación': '🎓', 'Trámites': '📄', Negocio: '💼', Otros: '•', Salario: '💰', Honorarios: '🧾', Ventas: '📈', Reembolsos: '↩️', 'Otros ingresos': '➕' };
const PALETTE = ['#e8c27a', '#6ea8ff', '#3ddc97', '#ff6b7d', '#a78bfa', '#ffb547', '#4dd4e6', '#f472b6', '#94a3b8', '#84cc16', '#fb923c', '#22d3ee', '#c084fc', '#facc15', '#64748b'];

const S = { user: null, dek: null, rows: new Map(), settingsId: null, month: curMonth(), selDay: null, charts: [], lockTimer: null };
const items = (type) => [...S.rows.values()].filter(r => r.type === type);
const settings = () => S.rows.get(S.settingsId) || DEFAULT_SETTINGS;

async function saveItem(obj) {
  const payload = await encryptObj(obj);
  if (obj.id && S.rows.has(obj.id)) {
    const { error } = await sb.from('records').update({ ...payload, updated_at: new Date().toISOString() }).eq('id', obj.id);
    if (error) throw error;
  } else {
    obj.id = obj.id || uid();
    const { error } = await sb.from('records').insert({ id: obj.id, ...payload });
    if (error) throw error;
  }
  S.rows.set(obj.id, obj);
  return obj;
}
async function deleteItem(id) {
  const { error } = await sb.from('records').delete().eq('id', id);
  if (error) throw error;
  S.rows.delete(id);
}

/* ---------------- arranque y acceso ---------------- */
const root = $('#root');
async function boot() {
  const { data: { session } } = await sb.auth.getSession();
  if (!session) return renderAuth();
  S.user = session.user;
  const { data: aal } = await sb.auth.mfa.getAuthenticatorAssuranceLevel();
  if (aal && aal.nextLevel === 'aal2' && aal.currentLevel !== 'aal2') return renderMFA();
  return renderVaultGate();
}

function renderAuth(mode = 'login', note = '') {
  root.innerHTML = `
  <div class="auth"><div class="auth-card">
    <div class="brand"><div class="logo">$</div><div><h1>Plata</h1><p>Tus finanzas, claras y cifradas</p></div></div>
    <div class="tabs"><button data-m="login" class="${mode === 'login' ? 'on' : ''}">Entrar</button><button data-m="signup" class="${mode === 'signup' ? 'on' : ''}">Crear cuenta</button></div>
    <form id="authf" autocomplete="on">
      <label for="em">Correo</label><input id="em" class="in" type="email" autocomplete="username" required>
      <label for="pw">Contraseña</label><input id="pw" class="in" type="password" autocomplete="${mode === 'login' ? 'current-password' : 'new-password'}" minlength="10" required>
      ${mode === 'signup' ? `<label for="pw2">Repite la contraseña</label><input id="pw2" class="in" type="password" autocomplete="new-password" minlength="10" required>
      <p class="tiny mut" style="margin-top:8px">Mínimo 10 caracteres. Solo tu correo autorizado puede crear cuenta.</p>` : ''}
      <button class="btn pri block" type="submit">${mode === 'login' ? 'Entrar' : 'Crear mi cuenta'}</button>
      <div id="am" class="msg ${note ? 'ok' : 'hidden'}">${esc(note)}</div>
    </form>
    <div class="lock-note">🔒<span>Tus movimientos se cifran en este dispositivo antes de guardarse. Ni el servidor ni nadie más puede leerlos sin tu clave de cifrado.</span></div>
  </div></div>`;
  $$('.tabs button').forEach(b => b.onclick = () => renderAuth(b.dataset.m));
  $('#authf').onsubmit = async (e) => {
    e.preventDefault();
    const em = $('#em').value.trim().toLowerCase(), pw = $('#pw').value, m = $('#am');
    const show = (t, ok) => { m.className = 'msg ' + (ok ? 'ok' : 'err'); m.textContent = t; };
    const btn = $('#authf button[type=submit]'); btn.disabled = true;
    try {
      if (mode === 'signup') {
        if (pw !== $('#pw2').value) return show('Las contraseñas no coinciden.');
        const { data, error } = await sb.auth.signUp({ email: em, password: pw, options: { emailRedirectTo: location.origin + location.pathname } });
        if (error) throw error;
        if (!data.session) return show('Cuenta creada. Revisa tu correo y abre el enlace de confirmación; luego vuelve aquí y entra con tu contraseña.', true);
        return boot();
      }
      const { error } = await sb.auth.signInWithPassword({ email: em, password: pw });
      if (error) throw error;
      S.pendingPass = pw; // se usa solo para intentar desbloquear la bóveda, nunca se guarda
      boot();
    } catch (err) {
      const t = String(err.message || err);
      if (/Database error|not allowed|no permitido/i.test(t)) show('Este correo no está autorizado para esta app.');
      else if (/Invalid login/i.test(t)) show('Correo o contraseña incorrectos.');
      else if (/Email not confirmed/i.test(t)) show('Primero confirma tu correo con el enlace que te llegó.');
      else if (/rate|too many/i.test(t)) show('Demasiados intentos. Espera un momento.');
      else show(t);
    } finally { btn.disabled = false; }
  };
}

function renderMFA() {
  root.innerHTML = `
  <div class="auth"><div class="auth-card">
    <div class="brand"><div class="logo">$</div><div><h1>Verificación</h1><p>Escribe el token de tu app autenticadora</p></div></div>
    <form id="mf"><label for="code">Código de 6 dígitos</label>
      <input id="code" class="in code-in" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="\\d{6}" required>
      <button class="btn pri block">Verificar</button><div id="mm" class="msg hidden"></div></form>
    <button id="out" class="btn ghost block">Cerrar sesión</button>
  </div></div>`;
  $('#code').focus();
  $('#out').onclick = logout;
  $('#mf').onsubmit = async (e) => {
    e.preventDefault();
    const m = $('#mm');
    try {
      const { data: f } = await sb.auth.mfa.listFactors();
      const factor = (f?.totp || []).find(x => x.status === 'verified');
      if (!factor) return renderVaultGate();
      const { error } = await sb.auth.mfa.challengeAndVerify({ factorId: factor.id, code: $('#code').value.trim() });
      if (error) throw error;
      renderVaultGate();
    } catch (err) { m.className = 'msg err'; m.textContent = 'Código incorrecto o vencido. Intenta con el siguiente.'; }
  };
}

async function renderVaultGate() {
  const { data: v, error } = await sb.from('vault').select('*').maybeSingle();
  if (error) { root.innerHTML = `<div class="auth"><div class="auth-card"><h2>No pude abrir tu bóveda</h2><p class="mut">${esc(error.message)}</p><button class="btn sec block" id="out">Cerrar sesión</button></div></div>`; $('#out').onclick = logout; return; }
  if (!v) return renderVaultSetup();
  if (S.pendingPass) {
    try { S.dek = await unwrapDEK(v, S.pendingPass); S.pendingPass = null; return start(); } catch { S.pendingPass = null; }
  }
  root.innerHTML = `
  <div class="auth"><div class="auth-card">
    <div class="brand"><div class="logo">🔐</div><div><h1>Desbloquear</h1><p>Escribe tu clave de cifrado</p></div></div>
    <form id="uf"><label for="vk">Clave de cifrado</label><input id="vk" class="in" type="password" autocomplete="current-password" required>
      <button class="btn pri block">Abrir mis finanzas</button><div id="um" class="msg hidden"></div></form>
    <button id="out" class="btn ghost block">Cerrar sesión</button>
  </div></div>`;
  $('#vk').focus(); $('#out').onclick = logout;
  $('#uf').onsubmit = async (e) => {
    e.preventDefault();
    const b = $('#uf button'); b.disabled = true; b.textContent = 'Descifrando…';
    try { S.dek = await unwrapDEK(v, $('#vk').value); start(); }
    catch { const m = $('#um'); m.className = 'msg err'; m.textContent = 'Clave incorrecta.'; b.disabled = false; b.textContent = 'Abrir mis finanzas'; }
  };
}

function renderVaultSetup() {
  root.innerHTML = `
  <div class="auth"><div class="auth-card">
    <div class="brand"><div class="logo">🔐</div><div><h1>Crea tu clave de cifrado</h1><p>Protege todo lo que guardes</p></div></div>
    <p class="small mut">Esta clave cifra tus datos en tu dispositivo. Puede ser la misma contraseña con la que entraste: así la app se abre sola al entrar. <b class="gold">Si la olvidas, nadie puede recuperar tus datos.</b></p>
    <form id="sf"><label for="k1">Clave de cifrado</label><input id="k1" class="in" type="password" autocomplete="new-password" minlength="10" required>
      <label for="k2">Repítela</label><input id="k2" class="in" type="password" autocomplete="new-password" minlength="10" required>
      <button class="btn pri block">Crear bóveda cifrada</button><div id="sm" class="msg hidden"></div></form>
  </div></div>`;
  $('#sf').onsubmit = async (e) => {
    e.preventDefault();
    const m = $('#sm'), k1 = $('#k1').value;
    if (k1 !== $('#k2').value) { m.className = 'msg err'; m.textContent = 'Las claves no coinciden.'; return; }
    const b = $('#sf button'); b.disabled = true; b.textContent = 'Creando…';
    try {
      const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
      const w = await wrapDEK(dek, k1);
      const { error } = await sb.from('vault').insert(w);
      if (error) throw error;
      S.dek = dek; S.pendingPass = null; start();
    } catch (err) { m.className = 'msg err'; m.textContent = err.message; b.disabled = false; b.textContent = 'Crear bóveda cifrada'; }
  };
}

async function logout() { lock(true); await sb.auth.signOut(); S.user = null; renderAuth(); }
function lock(silent) {
  S.dek = null; S.rows.clear(); S.settingsId = null; destroyCharts();
  clearTimeout(S.lockTimer);
  if (!silent) renderVaultGate();
}
function armAutolock() {
  clearTimeout(S.lockTimer);
  const mins = Number(settings().autolock) || 0;
  if (mins > 0) S.lockTimer = setTimeout(() => { toast('Bloqueada por inactividad'); lock(); }, mins * 60000);
}
['click', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, () => { if (S.dek) armAutolock(); }, { passive: true }));
document.addEventListener('visibilitychange', () => { if (document.hidden && S.dek) S.hiddenAt = Date.now(); else if (S.hiddenAt && S.dek) { const mins = Number(settings().autolock) || 0; if (mins && Date.now() - S.hiddenAt > mins * 60000) lock(); S.hiddenAt = null; } });

/* ---------------- carga de datos ---------------- */
async function start() {
  root.innerHTML = `<div class="loading"><div><div class="spinner"></div>Descifrando tus datos…</div></div>`;
  S.rows.clear();
  const { data, error } = await sb.from('records').select('id,iv,data').limit(20000);
  if (error) { toast(error.message); return; }
  let bad = 0;
  for (const r of data) { try { const o = await decryptRow(r); o.id = r.id; S.rows.set(r.id, o); if (o.type === 'settings') S.settingsId = r.id; } catch { bad++; } }
  if (bad) toast(`${bad} registros no se pudieron descifrar`);
  if (!S.settingsId) { const st = await saveItem({ ...structuredClone(DEFAULT_SETTINGS) }); S.settingsId = st.id; }
  await absorbImports();
  armAutolock();
  renderShell();
}

async function absorbImports(manual) {
  const { data, error } = await sb.from('pending_imports').select('*').order('occurred_at');
  if (error || !data?.length) { if (manual) toast(error ? 'No se pudo revisar: ' + error.message : 'No hay gastos nuevos del correo'); return; }
  let n = 0;
  for (const p of data) {
    const { date, time } = toLocal(p.occurred_at);
    try {
      await saveItem({ type: 'mov', kind: p.direction === 'ingreso' ? 'ingreso' : 'gasto', amount: Number(p.amount), date, time, category: p.category || 'Otros', merchant: p.merchant || '', note: p.description || '', medio: p.medium || '', source: 'correo', sourceName: p.source || '', reviewed: false, createdAt: new Date().toISOString() });
      await sb.from('pending_imports').delete().eq('id', p.id);
      if (p.direction !== 'ingreso') n++;
    } catch (e) { console.warn(e); }
  }
  if (n) setTimeout(() => toast(`📥 ${n} gasto${n === 1 ? '' : 's'} nuevo${n === 1 ? '' : 's'} de tu correo, ya cifrado${n === 1 ? '' : 's'}`, 4200), 400);
  else if (manual) toast('No hay gastos nuevos del correo');
}

/* ---------------- cálculos ---------------- */
// La app muestra solo gastos. Ingresos, deudas y fijos guardados antes siguen
// cifrados en la base, sin tocarse; simplemente no se muestran.
const gastos = () => items('mov').filter(x => x.kind === 'gasto' && x.date);
const inMonth = (m = S.month) => gastos().filter(x => x.date.startsWith(m));
const sum = (arr) => arr.reduce((a, x) => a + (Number(x.amount) || 0), 0);
const dayStr = (m, d) => m + '-' + String(d).padStart(2, '0');
function monthStats(m = S.month) {
  const list = inMonth(m), dim = daysIn(m), total = sum(list);
  const byDay = Array(dim).fill(0), countDay = Array(dim).fill(0);
  list.forEach(x => { const d = Number(x.date.slice(8, 10)); if (d >= 1 && d <= dim) { byDay[d - 1] += Number(x.amount) || 0; countDay[d - 1]++; } });
  const cur = curMonth();
  const elapsed = m < cur ? dim : m === cur ? Number(todayStr().slice(8, 10)) : 0;
  const avg = elapsed ? total / elapsed : 0;
  const zero = byDay.slice(0, elapsed).filter(x => x === 0).length;
  const maxVal = Math.max(0, ...byDay), maxDay = maxVal ? byDay.indexOf(maxVal) + 1 : null;
  const byCat = {}; list.forEach(x => byCat[x.category || 'Otros'] = (byCat[x.category || 'Otros'] || 0) + (Number(x.amount) || 0));
  return { list, total, byDay, countDay, elapsed, avg, zero, maxVal, maxDay, byCat };
}

/* ---------------- interfaz principal ---------------- */
const GEAR = '<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>';
const LOCK = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>';
function renderShell() {
  root.innerHTML = `
  <div class="app">
    <div class="top">
      <div class="brand"><div class="logo">$</div><div><h1 style="font-size:18px">Plata</h1><p class="tiny">Gastos diarios</p></div></div>
      <div class="month"><button id="mp" aria-label="Mes anterior">‹</button><span id="ml"></span><button id="mn" aria-label="Mes siguiente">›</button></div>
      <div class="top-act"><button class="iconbtn" id="setb" title="Ajustes" aria-label="Ajustes">${GEAR}</button><button class="iconbtn" id="lockb" title="Bloquear" aria-label="Bloquear">${LOCK}</button></div>
    </div>
    <main id="view"></main>
  </div>
  <button class="fab" id="fab" aria-label="Agregar gasto">+</button>`;
  $('#mp').onclick = () => { S.month = shiftMonth(S.month, -1); S.selDay = null; render(); };
  $('#mn').onclick = () => { S.month = shiftMonth(S.month, 1); S.selDay = null; render(); };
  $('#lockb').onclick = () => lock();
  $('#setb').onclick = openSettings;
  $('#fab').onclick = () => openMov(null, S.selDay);
  render();
}
function destroyCharts() { S.charts.forEach(c => c.destroy()); S.charts = []; }
function render() {
  destroyCharts();
  $('#ml').textContent = monthLabel(S.month);
  viewGastos($('#view'));
}

function movRow(x) {
  return `<div class="row" data-id="${esc(x.id)}">
    <div class="ico">${esc(CAT_ICON[x.category] || '•')}</div>
    <div class="mid"><div class="t">${esc(x.merchant || x.category)}</div><div class="s">${esc(x.category || 'Otros')}${x.medio ? ' · ' + esc(x.medio) : ''}${x.source === 'correo' ? ' · 📧 correo' : ''}${x.time ? ' · ' + esc(x.time) : ''}</div></div>
    <div class="amt num">${money(x.amount)}</div>
  </div>`;
}
function selectDay(d, scroll) { S.selDay = d; render(); if (scroll) window.scrollTo({ top: 0, behavior: 'smooth' }); }

/* ---------- Gastos diarios ---------- */
function viewGastos(v) {
  const st = monthStats(), dim = daysIn(S.month), [y, m] = S.month.split('-').map(Number);
  const today = todayStr(), isCur = S.month === curMonth();
  const sel = S.selDay && S.selDay.startsWith(S.month) ? S.selDay : (isCur ? today : dayStr(S.month, st.elapsed || dim));
  const selN = Number(sel.slice(8, 10));
  const dayItems = st.list.filter(x => x.date === sel).sort((a, b) => (b.time || '').localeCompare(a.time || ''));
  const dayTotal = sum(dayItems);
  const diff = st.avg && dayTotal ? Math.round((dayTotal - st.avg) / st.avg * 100) : null;
  const first = (new Date(y, m - 1, 1).getDay() + 6) % 7, max = Math.max(1, st.maxVal);
  let cells = ''; for (let i = 0; i < first; i++) cells += '<div class="d off"></div>';
  for (let d = 1; d <= dim; d++) { const ds = dayStr(S.month, d), val = st.byDay[d - 1], a = val ? 0.14 + 0.62 * (val / max) : 0;
    cells += `<button class="d ${ds === sel ? 'sel' : ''} ${ds === today ? 'today' : ''} ${ds > today ? 'fut' : ''}" data-d="${ds}" style="${val ? `background:rgba(232,194,122,${a.toFixed(2)})` : ''}" aria-label="${esc(dayLabel(ds))}: ${money(val)}"><span class="n">${d}</span><span class="v">${val ? short(val) : ''}</span></button>`; }
  const days = st.byDay.map((t, i) => ({ d: dayStr(S.month, i + 1), t, c: st.countDay[i] })).filter(x => x.c).reverse();
  const cats = Object.entries(st.byCat).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const selLabel = sel === today ? 'Hoy' : dayLabel(sel);

  v.innerHTML = `
  <div class="card hero">
    <div class="hero-top"><span class="mut small cap" style="font-weight:700">${esc(selLabel)}${sel === today ? ' · ' + esc(dayLabel(sel)) : ''}</span>
      <div class="dnav"><button id="dprev" aria-label="Día anterior" ${selN <= 1 ? 'disabled' : ''}>‹</button><button id="dnext" aria-label="Día siguiente" ${selN >= dim ? 'disabled' : ''}>›</button></div></div>
    <div class="big num">${money(dayTotal)}</div>
    <div class="pill-row">
      <span class="chip">${dayItems.length} gasto${dayItems.length === 1 ? '' : 's'}</span>
      ${dayTotal === 0 && sel <= today ? '<span class="chip ok">Día sin gastos</span>' : ''}
      ${diff !== null ? `<span class="chip ${diff > 0 ? 'bad' : 'ok'}">${diff > 0 ? '▲' : '▼'} ${Math.abs(diff)}% ${diff > 0 ? 'sobre' : 'bajo'} tu promedio diario</span>` : ''}
    </div>
  </div>

  <div class="grid g2 mt">
    <div>
      <div class="day-h" style="margin-top:4px"><span>Gastos del día</span><span class="num">${money(dayTotal)}</span></div>
      <div class="list">${dayItems.length ? dayItems.map(movRow).join('') : '<div class="empty"><b>Sin gastos este día</b>Toca + para registrar uno.</div>'}</div>
      <button class="btn sec block" id="addday">+ Agregar gasto a este día</button>
    </div>
    <div class="card"><h3>Calendario de ${esc(monthLabel(S.month).split(' ')[0])} <span class="tiny mut">toca un día</span></h3>
      <div class="cal">${['L', 'M', 'M', 'J', 'V', 'S', 'D'].map(w => `<div class="wd">${w}</div>`).join('')}${cells}</div></div>
  </div>

  <div class="grid g4 mt">
    <div class="card kpi k2"><div class="lab">Gastado en el mes</div><div class="val num">${money(st.total)}</div><div class="sub">${st.list.length} gasto${st.list.length === 1 ? '' : 's'}</div></div>
    <div class="card kpi k3"><div class="lab">Promedio por día</div><div class="val num">${money(st.avg)}</div><div class="sub">${st.elapsed ? `En ${st.elapsed} día${st.elapsed === 1 ? '' : 's'}` : 'Mes sin empezar'}</div></div>
    <div class="card kpi k1"><div class="lab">Días sin gastar</div><div class="val">${st.zero}</div><div class="sub">de ${st.elapsed} día${st.elapsed === 1 ? '' : 's'}</div></div>
    <div class="card kpi k4"><div class="lab">Día más caro</div><div class="val num">${st.maxDay ? money(st.maxVal) : '—'}</div><div class="sub">${st.maxDay ? 'Día ' + st.maxDay : 'Sin gastos'}</div></div>
  </div>

  <div class="card mt"><h3>Gasto por día <span class="tiny mut">la línea es tu promedio</span></h3><div class="chart-box"><canvas id="cDay"></canvas></div></div>

  <div class="grid g2e mt">
    <div><div class="day-h" style="margin-top:4px"><span>Día por día</span><span class="num">${money(st.total)}</span></div>
      <div class="list">${days.length ? days.map(x => `<button class="row dayrow ${x.d === sel ? 'on' : ''}" data-day="${x.d}"><div class="mid"><div class="t cap">${esc(dayLabel(x.d))}</div><div class="s">${x.c} gasto${x.c === 1 ? '' : 's'}</div></div><div class="dbar"><i style="width:${Math.round(x.t / max * 100)}%"></i></div><div class="amt num">${money(x.t)}</div></button>`).join('') : '<div class="empty"><b>Sin gastos este mes</b>Agrega uno con el botón +</div>'}</div></div>
    <div class="card"><h3>En qué se va</h3>${cats.length ? cats.map(([c, a]) => `<div style="margin-bottom:12px"><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px"><span>${esc(CAT_ICON[c] || '•')} ${esc(c)}</span><span class="num mut">${money(a)}</span></div><div class="bar"><i style="width:${Math.round(a / st.total * 100)}%"></i></div></div>`).join('') : '<div class="empty"><b>Nada por ahora</b>Aquí verás tus categorías con más gasto.</div>'}</div>
  </div>`;

  $$('.cal .d[data-d]', v).forEach(c => c.onclick = () => selectDay(c.dataset.d));
  $$('.dayrow', v).forEach(r => r.onclick = () => selectDay(r.dataset.day, true));
  $$('.row[data-id]', v).forEach(r => r.onclick = () => openMov(S.rows.get(r.dataset.id)));
  $('#dprev').onclick = () => selectDay(dayStr(S.month, selN - 1));
  $('#dnext').onclick = () => selectDay(dayStr(S.month, selN + 1));
  $('#addday').onclick = () => openMov(null, sel);
  if (window.Chart) {
    Chart.defaults.color = '#9aa1b5'; Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
    const labels = st.byDay.map((_, i) => i + 1);
    S.charts.push(new Chart($('#cDay'), {
      data: { labels, datasets: [
        { type: 'bar', data: st.byDay, backgroundColor: st.byDay.map((x, i) => i + 1 === selN ? '#fff3d6' : x > st.avg * 1.8 && x > 0 ? '#ff6b7d' : '#e8c27a'), borderRadius: 6, maxBarThickness: 18, order: 2 },
        { type: 'line', data: labels.map(() => st.avg), borderColor: 'rgba(110,168,255,.85)', borderDash: [5, 5], borderWidth: 1.5, pointRadius: 0, order: 1 }] },
      options: { responsive: true, maintainAspectRatio: false, onClick: (e, els) => { if (els.length) selectDay(dayStr(S.month, els[0].index + 1), true); },
        plugins: { legend: { display: false }, tooltip: { filter: (c) => c.datasetIndex === 0, callbacks: { title: (c) => dayLabel(dayStr(S.month, c[0].dataIndex + 1)), label: (c) => ' ' + money(c.raw) } } },
        scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 10 } }, y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,.05)' }, ticks: { callback: (val) => short(val) } } } }
    }));
  }
}

/* ---------- Ajustes ---------- */
function openSettings() {
  const s = settings();
  modal(`<h2>Ajustes</h2>
  <div class="sec-title">Seguridad</div>
  <div class="card">
    <div class="switch"><div><b>Token de verificación (2FA)</b><div class="tiny mut" id="mfast">Revisando…</div></div><button class="btn sec sm" id="mfab">…</button></div>
    <div class="switch"><div><b>Bloqueo automático</b><div class="tiny mut">Pide tu clave tras un tiempo sin uso</div></div>
      <select class="in" id="al" style="max-width:130px;padding:9px 34px 9px 12px">${[1, 3, 5, 10, 30, 0].map(n => `<option value="${n}" ${Number(s.autolock) === n ? 'selected' : ''}>${n ? n + ' min' : 'Nunca'}</option>`).join('')}</select></div>
    <div class="switch"><div><b>Clave de cifrado</b><div class="tiny mut">Cambia el candado de tus datos</div></div><button class="btn sec sm" id="chk">Cambiar</button></div>
  </div>
  <div class="sec-title">Tus gastos</div>
  <div class="card">
    <div class="switch"><div><b>Gastos del correo</b><div class="tiny mut">Llegan solos y se cifran al abrir la app</div></div><button class="btn sec sm" id="sync">Revisar ahora</button></div>
    <div class="switch"><div><b>Categorías y medios de pago</b><div class="tiny mut">${s.catsGasto.length} categorías</div></div><button class="btn sec sm" id="cats">Editar</button></div>
    <div class="switch"><div><b>Exportar gastos (CSV)</b><div class="tiny mut">Se descifran en tu equipo</div></div><button class="btn sec sm" id="csv">Descargar</button></div>
    <div class="switch"><div><b>Copia de respaldo cifrada</b><div class="tiny mut">Solo se abre con tu clave</div></div><button class="btn sec sm" id="bak">Descargar</button></div>
  </div>
  <button class="btn danger block" id="lo">Cerrar sesión</button>
  <p class="tiny dim" style="text-align:center;margin-top:14px">Cifrado AES-256-GCM en tu dispositivo · llave protegida con PBKDF2 (600.000 rondas)</p>`,
  (m, close) => {
    $('#al', m).onchange = async (e) => { const st2 = settings(); st2.autolock = Number(e.target.value); await saveItem(st2); armAutolock(); toast('Guardado'); };
    $('#chk', m).onclick = () => { close(); openChangeKey(); };
    $('#sync', m).onclick = async () => { await absorbImports(true); render(); };
    $('#cats', m).onclick = () => { close(); openCats(); };
    $('#csv', m).onclick = exportCSV;
    $('#bak', m).onclick = exportBackup;
    $('#lo', m).onclick = () => { close(); logout(); };
    setupMFAControls(m, close);
  });
}
/* ---------------- formularios ---------------- */
function modal(html, onMount) {
  const m = document.createElement('div'); m.className = 'modal'; m.innerHTML = `<div class="sheet" role="dialog" aria-modal="true">${html}</div>`;
  m.addEventListener('click', (e) => { if (e.target === m) m.remove(); });
  document.body.appendChild(m); onMount?.(m, () => m.remove()); return m;
}
const opts = (arr, sel) => arr.map(x => `<option ${x === sel ? 'selected' : ''}>${esc(x)}</option>`).join('');

function openMov(x, presetDate) {
  const s = settings(); const isNew = !x;
  const defDate = presetDate && presetDate.startsWith(S.month) ? presetDate : (S.month === curMonth() ? todayStr() : S.month + '-01');
  x = x ? { ...x } : { type: 'mov', kind: 'gasto', amount: '', date: defDate, time: nowTime(), category: s.catsGasto[0], merchant: '', note: '', medio: s.medios[0], source: 'manual', reviewed: true };
  modal(`
    <h2>${isNew ? 'Nuevo gasto' : 'Editar gasto'}</h2>
    ${x.source === 'correo' ? `<div class="chip" style="margin-top:6px">📧 Leído de tu correo${x.sourceName ? ' · ' + esc(x.sourceName) : ''}</div>` : ''}
    <label>Valor</label><input class="in amount-in num" id="fa" inputmode="numeric" placeholder="$ 0" value="${x.amount ? Math.round(x.amount).toLocaleString('es-CO') : ''}">
    <label>Comercio o descripción</label><input class="in" id="fm" value="${esc(x.merchant)}" placeholder="Ej. Éxito, almuerzo, Uber…">
    <div class="two"><div><label>Categoría</label><select class="in" id="fc">${opts([...new Set([...s.catsGasto, x.category].filter(Boolean))], x.category || s.catsGasto[0])}</select></div><div><label>Medio de pago</label><select class="in" id="fp">${opts([...new Set([...s.medios, x.medio].filter(Boolean))], x.medio)}</select></div></div>
    <div class="two"><div><label>Fecha</label><input class="in" type="date" id="fd" value="${esc(x.date)}"></div><div><label>Hora</label><input class="in" type="time" id="ft" value="${esc(x.time || '')}"></div></div>
    <label>Nota</label><textarea class="in" id="fn" rows="2">${esc(x.note)}</textarea>
    <div class="actions">${isNew ? '<button class="btn sec" id="cx">Cancelar</button>' : '<button class="btn danger" id="del">Borrar</button>'}<button class="btn pri" id="sv">Guardar</button></div>`,
  (m, close) => {
    const fa = $('#fa', m); fa.oninput = () => { const n = parseAmount(fa.value); fa.value = n ? Math.round(n).toLocaleString('es-CO') : ''; };
    if (isNew) setTimeout(() => fa.focus(), 50);
    $('#cx', m) && ($('#cx', m).onclick = close);
    $('#del', m) && ($('#del', m).onclick = async () => { if (!confirm('¿Borrar este gasto?')) return; try { await deleteItem(x.id); close(); render(); toast('Gasto borrado'); } catch (e) { toast(e.message); } });
    $('#sv', m).onclick = async () => {
      const amount = parseAmount(fa.value); if (!amount) return toast('Escribe el valor');
      Object.assign(x, { kind: 'gasto', amount, merchant: $('#fm', m).value.trim(), category: $('#fc', m).value, medio: $('#fp', m).value, date: $('#fd', m).value || todayStr(), time: $('#ft', m).value, note: $('#fn', m).value.trim(), reviewed: true });
      if (isNew) x.createdAt = new Date().toISOString();
      try { await saveItem(x); close(); S.month = x.date.slice(0, 7); S.selDay = x.date; render(); toast('Guardado y cifrado ✓'); } catch (e) { toast(e.message); }
    };
  });
}

function openCats() {
  const s = settings();
  modal(`<h2>Categorías</h2><p class="small mut">Una por línea.</p>
    <label>Categorías de gasto</label><textarea class="in" id="cg" rows="8">${esc(s.catsGasto.join('\n'))}</textarea>
    <label>Medios de pago</label><textarea class="in" id="cm" rows="5">${esc(s.medios.join('\n'))}</textarea>
    <div class="actions"><button class="btn pri" id="csv2">Guardar</button></div>`,
  (m, close) => { $('#csv2', m).onclick = async () => { const split = (id) => [...new Set($(id, m).value.split('\n').map(x => x.trim()).filter(Boolean))];
    const cg = split('#cg'), cm = split('#cm'); if (!cg.length || !cm.length) return toast('Deja al menos una de cada una');
    const st2 = settings(); st2.catsGasto = cg; st2.medios = cm; await saveItem(st2); close(); render(); toast('Categorías guardadas'); }; });
}
function openChangeKey() {
  modal(`<h2>Cambiar clave de cifrado</h2><p class="small mut">Tus datos no se vuelven a cifrar: solo cambia el candado de la llave. Si olvidas la nueva clave, no hay forma de recuperarla.</p>
    <label>Nueva clave</label><input class="in" type="password" id="nk1" autocomplete="new-password" minlength="10">
    <label>Repítela</label><input class="in" type="password" id="nk2" autocomplete="new-password" minlength="10">
    <div class="actions"><button class="btn sec" id="nkc">Cancelar</button><button class="btn pri" id="nks">Cambiar</button></div>`,
  (m, close) => {
    $('#nkc', m).onclick = close;
    $('#nks', m).onclick = async () => { const a = $('#nk1', m).value; if (a.length < 10) return toast('Mínimo 10 caracteres'); if (a !== $('#nk2', m).value) return toast('No coinciden');
      const w = await wrapDEK(S.dek, a); const { error } = await sb.from('vault').update({ ...w, updated_at: new Date().toISOString() }).eq('user_id', S.user.id); if (error) return toast(error.message); close(); toast('Clave de cifrado cambiada ✓'); };
  });
}

async function setupMFAControls(scope = document, close) {
  const stEl = $('#mfast', scope), b = $('#mfab', scope); if (!stEl) return;
  const { data } = await sb.auth.mfa.listFactors();
  const f = (data?.totp || []).find(x => x.status === 'verified');
  if (f) { stEl.textContent = 'Activo: al entrar se pide el código de tu app'; b.textContent = 'Desactivar'; b.className = 'btn danger sm';
    b.onclick = async () => { if (!confirm('¿Desactivar el token? Tu cuenta quedará solo con contraseña.')) return; const { error } = await sb.auth.mfa.unenroll({ factorId: f.id }); if (error) return toast(error.message); toast('Token desactivado'); close?.(); openSettings(); }; }
  else { stEl.textContent = 'Inactivo. Recomendado: usa Google Authenticator o similar'; b.textContent = 'Activar'; b.className = 'btn pri sm'; b.onclick = () => { close?.(); enrollMFA(); }; }
}
async function enrollMFA() {
  const { data: old } = await sb.auth.mfa.listFactors();
  for (const u of (old?.all || []).filter(x => x.status === 'unverified')) await sb.auth.mfa.unenroll({ factorId: u.id });
  const { data, error } = await sb.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'Plata ' + new Date().toISOString().slice(0, 10) });
  if (error) return toast(error.message);
  modal(`<h2>Activar token</h2><p class="small mut">1. Escanea este código con Google Authenticator, Microsoft Authenticator o 1Password.<br>2. Escribe el código de 6 dígitos que te muestra.</p>
    <img class="qr" alt="Código QR" src="${esc(data.totp.qr_code)}"><div class="secret">${esc(data.totp.secret)}</div>
    <label>Código</label><input class="in code-in" id="tc" inputmode="numeric" maxlength="6" autocomplete="one-time-code">
    <div class="actions"><button class="btn sec" id="tcc">Cancelar</button><button class="btn pri" id="tcs">Activar</button></div>`,
  (m, close) => {
    $('#tcc', m).onclick = async () => { await sb.auth.mfa.unenroll({ factorId: data.id }); close(); };
    $('#tcs', m).onclick = async () => { const { error: e2 } = await sb.auth.mfa.challengeAndVerify({ factorId: data.id, code: $('#tc', m).value.trim() }); if (e2) return toast('Código incorrecto'); close(); toast('Token activado 🔐'); };
  });
}

/* ---------------- exportar ---------------- */
function download(name, content, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([content], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }
function exportCSV() {
  const q = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const rows = [['Fecha', 'Hora', 'Valor', 'Categoría', 'Comercio', 'Medio', 'Nota', 'Origen']].concat(
    gastos().sort((a, b) => (a.date + (a.time || '')).localeCompare(b.date + (b.time || ''))).map(x => [x.date, x.time, Math.round(x.amount), x.category, x.merchant, x.medio, x.note, x.source]));
  download(`plata-gastos-${todayStr()}.csv`, '\ufeff' + rows.map(r => r.map(q).join(';')).join('\n'), 'text/csv;charset=utf-8');
}
async function exportBackup() {
  const { data: v } = await sb.from('vault').select('salt,iterations,wrapped_key,iv').maybeSingle();
  const { data: r } = await sb.from('records').select('id,iv,data');
  download(`plata-respaldo-cifrado-${todayStr()}.json`, JSON.stringify({ app: 'plata', version: 1, created: new Date().toISOString(), vault: v, records: r }), 'application/json');
  toast('Respaldo descargado (cifrado)');
}

sb.auth.onAuthStateChange((ev) => { if (ev === 'SIGNED_OUT') { S.dek = null; } });
boot().catch(e => { root.innerHTML = `<div class="auth"><div class="auth-card"><h2>Algo salió mal</h2><p class="mut">${esc(e.message)}</p></div></div>`; });
