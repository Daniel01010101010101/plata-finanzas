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

const S = { user: null, dek: null, rows: new Map(), settingsId: null, month: curMonth(), view: 'resumen', filter: 'todos', q: '', selDay: null, charts: [], lockTimer: null };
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

async function absorbImports() {
  const { data, error } = await sb.from('pending_imports').select('*').order('occurred_at');
  if (error || !data?.length) return;
  let n = 0;
  for (const p of data) {
    const { date, time } = toLocal(p.occurred_at);
    try {
      await saveItem({ type: 'mov', kind: p.direction === 'ingreso' ? 'ingreso' : 'gasto', amount: Number(p.amount), date, time, category: p.category || 'Otros', merchant: p.merchant || '', note: p.description || '', medio: p.medium || '', source: 'correo', sourceName: p.source || '', reviewed: false, createdAt: new Date().toISOString() });
      await sb.from('pending_imports').delete().eq('id', p.id);
      n++;
    } catch (e) { console.warn(e); }
  }
  if (n) setTimeout(() => toast(`📥 ${n} movimientos nuevos de tu correo, ya cifrados`, 4200), 400);
}

/* ---------------- cálculos ---------------- */
const movs = () => items('mov');
const inMonth = (m = S.month) => movs().filter(x => x.date?.startsWith(m));
const sum = (arr) => arr.reduce((a, x) => a + (Number(x.amount) || 0), 0);
function monthStats(m = S.month) {
  const list = inMonth(m), g = list.filter(x => x.kind === 'gasto'), i = list.filter(x => x.kind === 'ingreso');
  const gastos = sum(g), ingresos = sum(i);
  const byCat = {}; g.forEach(x => byCat[x.category] = (byCat[x.category] || 0) + Number(x.amount));
  const byDay = Array(daysIn(m)).fill(0); g.forEach(x => { const d = Number(x.date.slice(8, 10)); byDay[d - 1] += Number(x.amount); });
  const byMer = {}; g.forEach(x => { const k = x.merchant || x.category; byMer[k] = (byMer[k] || 0) + Number(x.amount); });
  return { list, gastos, ingresos, balance: ingresos - gastos, byCat, byDay, byMer, pending: list.filter(x => !x.reviewed).length };
}

/* ---------------- interfaz principal ---------------- */
const ICONS = {
  resumen: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M3 13h4v8H3zM10 8h4v13h-4zM17 3h4v18h-4z"/></svg>',
  movs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M7 7h13M7 12h13M7 17h13M3 7h.01M3 12h.01M3 17h.01"/></svg>',
  diario: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="4" width="18" height="17" rx="3"/><path d="M8 2v4M16 2v4M3 10h18"/></svg>',
  deudas: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="2" y="5" width="20" height="14" rx="3"/><path d="M2 10h20M6 15h4"/></svg>',
  mas: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>'
};
function renderShell() {
  root.innerHTML = `
  <div class="app">
    <div class="top">
      <div class="brand"><div class="logo">$</div><div><h1 style="font-size:18px">Plata</h1><p class="tiny">Hola, ${esc((S.user?.email || '').split('@')[0])}</p></div></div>
      <div style="display:flex;gap:8px;align-items:center">
        <div class="month"><button id="mp" aria-label="Mes anterior">‹</button><span id="ml"></span><button id="mn" aria-label="Mes siguiente">›</button></div>
        <button class="iconbtn" id="lockb" title="Bloquear">🔒</button>
      </div>
    </div>
    <main id="view"></main>
  </div>
  <button class="fab" id="fab" aria-label="Agregar movimiento">+</button>
  <nav class="nav">
    ${[['resumen', 'Resumen'], ['movs', 'Movimientos'], ['diario', 'Diario'], ['deudas', 'Deudas'], ['mas', 'Más']].map(([k, l]) => `<button data-v="${k}" class="${S.view === k ? 'on' : ''}">${ICONS[k]}<span>${l}</span></button>`).join('')}
  </nav>`;
  $('#mp').onclick = () => { S.month = shiftMonth(S.month, -1); S.selDay = null; render(); };
  $('#mn').onclick = () => { S.month = shiftMonth(S.month, 1); S.selDay = null; render(); };
  $('#lockb').onclick = () => lock();
  $('#fab').onclick = () => openMov();
  $$('.nav button').forEach(b => b.onclick = () => { S.view = b.dataset.v; $$('.nav button').forEach(x => x.classList.toggle('on', x === b)); render(); window.scrollTo({ top: 0 }); });
  render();
}
function destroyCharts() { S.charts.forEach(c => c.destroy()); S.charts = []; }
function render() {
  destroyCharts();
  $('#ml').textContent = monthLabel(S.month);
  const v = $('#view');
  ({ resumen: viewResumen, movs: viewMovs, diario: viewDiario, deudas: viewDeudas, mas: viewMas })[S.view](v);
}

/* ---------- Resumen ---------- */
function viewResumen(v) {
  const st = monthStats(), prev = monthStats(shiftMonth(S.month, -1)), s = settings();
  const fixed = items('fixed').filter(f => f.active !== false);
  const expIncome = sum(fixed.filter(f => f.kind === 'ingreso'));
  const expFixed = sum(fixed.filter(f => f.kind === 'gasto'));
  const debts = items('debt'); const debtTotal = debts.reduce((a, d) => a + (Number(d.balance) || 0), 0);
  const savingRate = st.ingresos > 0 ? Math.round((st.balance / st.ingresos) * 100) : null;
  const isCur = S.month === curMonth(); const dayNow = isCur ? Number(todayStr().slice(8, 10)) : daysIn(S.month);
  const avgDay = dayNow ? st.gastos / dayNow : 0;
  const proj = isCur ? avgDay * daysIn(S.month) : st.gastos;
  const delta = prev.gastos ? Math.round(((st.gastos - prev.gastos) / prev.gastos) * 100) : null;
  const unpaid = [...fixed.filter(f => f.kind === 'gasto' && !f.paid?.[S.month]).map(f => ({ name: f.name, amount: f.amount, day: f.day, t: 'Fijo' })),
    ...debts.filter(d => Number(d.balance) > 0 && !d.paidMonths?.[S.month]).map(d => ({ name: d.name, amount: d.payment, day: d.day, t: 'Deuda' }))].sort((a, b) => (a.day || 99) - (b.day || 99));
  const cats = Object.entries(st.byCat).sort((a, b) => b[1] - a[1]);
  const budgets = Object.entries(s.budgets || {}).filter(([, b]) => Number(b) > 0);
  const topMer = Object.entries(st.byMer).sort((a, b) => b[1] - a[1]).slice(0, 5);

  v.innerHTML = `
  <div class="grid g2" style="margin-bottom:14px">
    <div class="card hero">
      <div class="mut small" style="font-weight:700">Balance de ${esc(monthLabel(S.month))}</div>
      <div class="big num ${st.balance >= 0 ? 'green' : 'red'}">${money(st.balance)}</div>
      <div class="pill-row">
        ${savingRate !== null ? `<span class="chip ${savingRate >= (s.savingsGoal || 20) ? 'ok' : savingRate >= 0 ? 'warn' : 'bad'}">Ahorro ${savingRate}% · meta ${s.savingsGoal || 20}%</span>` : '<span class="chip">Aún sin ingresos este mes</span>'}
        ${st.pending ? `<span class="chip warn" id="gorev" style="cursor:pointer">${st.pending} por revisar</span>` : '<span class="chip ok">Todo revisado</span>'}
        ${delta !== null ? `<span class="chip ${delta > 0 ? 'bad' : 'ok'}">${delta > 0 ? '▲' : '▼'} ${Math.abs(delta)}% gasto vs mes anterior</span>` : ''}
      </div>
    </div>
    <div class="card">
      <h3>Lo que esperas este mes</h3>
      <div class="switch"><span class="mut">Ingresos fijos</span><b class="num green">${money(expIncome)}</b></div>
      <div class="switch"><span class="mut">Gastos fijos</span><b class="num red">${money(expFixed)}</b></div>
      <div class="switch"><span class="mut">Cuotas de deudas</span><b class="num red">${money(sum(debts.filter(d => Number(d.balance) > 0).map(d => ({ amount: d.payment }))))}</b></div>
      <div class="switch"><span class="mut">Te queda libre</span><b class="num gold">${money(expIncome - expFixed - sum(debts.filter(d => Number(d.balance) > 0).map(d => ({ amount: d.payment }))))}</b></div>
    </div>
  </div>
  <div class="grid g4">
    <div class="card kpi k1"><div class="lab">↗ Ingresos</div><div class="val num green">${money(st.ingresos)}</div><div class="sub">${inMonth().filter(x => x.kind === 'ingreso').length} movimientos</div></div>
    <div class="card kpi k2"><div class="lab">↘ Gastos</div><div class="val num red">${money(st.gastos)}</div><div class="sub">Promedio ${money(avgDay)} al día</div></div>
    <div class="card kpi k3"><div class="lab">◎ Proyección</div><div class="val num">${money(proj)}</div><div class="sub">${isCur ? 'Gasto estimado al cierre' : 'Gasto total del mes'}</div></div>
    <div class="card kpi k4"><div class="lab">🏦 Deudas</div><div class="val num">${money(debtTotal)}</div><div class="sub">${debts.length} deuda${debts.length === 1 ? '' : 's'} registradas</div></div>
  </div>
  <div class="grid g2" style="margin-top:14px">
    <div class="card"><h3>Gasto por día <span class="tiny mut">toca un día en Diario</span></h3><div class="chart-box"><canvas id="cDay"></canvas></div></div>
    <div class="card"><h3>En qué se va la plata</h3>${cats.length ? `<div class="donut-box"><canvas id="cCat"></canvas></div><div class="legend">${cats.slice(0, 6).map(([c, a], i) => `<div><i style="background:${PALETTE[i % PALETTE.length]}"></i><span>${esc(c)}</span><b class="num">${money(a)}</b></div>`).join('')}</div>` : '<div class="empty"><b>Sin gastos este mes</b>Agrega uno con el botón +</div>'}</div>
  </div>
  <div class="grid g2e" style="margin-top:14px">
    <div class="card"><h3>Pendientes por pagar <span class="tiny mut">${esc(monthLabel(S.month))}</span></h3>
      ${unpaid.length ? `<div>${unpaid.map(u => `<div class="switch"><div><b>${esc(u.name)}</b><div class="tiny mut">${u.t}${u.day ? ' · día ' + u.day : ''}</div></div><b class="num">${money(u.amount)}</b></div>`).join('')}</div>` : '<div class="empty"><b>Nada pendiente</b>Agrega tus gastos fijos y deudas en Más y Deudas.</div>'}
    </div>
    <div class="card"><h3>Presupuestos</h3>
      ${budgets.length ? budgets.map(([c, b]) => { const used = st.byCat[c] || 0, p = Math.min(100, Math.round(used / b * 100)); return `<div style="margin-bottom:14px"><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px"><span>${esc(CAT_ICON[c] || '•')} ${esc(c)}</span><span class="num ${used > b ? 'red' : 'mut'}">${money(used)} / ${money(b)}</span></div><div class="bar ${used > b ? 'over' : ''}"><i style="width:${p}%"></i></div></div>`; }).join('') : '<div class="empty"><b>Sin presupuestos</b>Ponles un tope mensual a tus categorías en Más.</div>'}
    </div>
  </div>
  ${topMer.length ? `<div class="card" style="margin-top:14px"><h3>Dónde más gastas</h3>${topMer.map(([m, a]) => `<div class="switch"><span>${esc(m)}</span><b class="num">${money(a)}</b></div>`).join('')}</div>` : ''}`;
  const gr = $('#gorev'); if (gr) gr.onclick = () => { S.view = 'movs'; S.filter = 'revisar'; $$('.nav button').forEach(x => x.classList.toggle('on', x.dataset.v === 'movs')); render(); };
  if (window.Chart) {
    Chart.defaults.color = '#9aa1b5'; Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
    const ctx = $('#cDay');
    S.charts.push(new Chart(ctx, { type: 'bar', data: { labels: st.byDay.map((_, i) => i + 1), datasets: [{ data: st.byDay, backgroundColor: st.byDay.map(x => x > avgDay * 1.8 && x > 0 ? '#ff6b7d' : '#e8c27a'), borderRadius: 6, maxBarThickness: 18 }] },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => money(c.raw) } } }, scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 10 } }, y: { grid: { color: 'rgba(255,255,255,.05)' }, ticks: { callback: (v) => short(v) } } } } }));
    if (cats.length) S.charts.push(new Chart($('#cCat'), { type: 'doughnut', data: { labels: cats.map(c => c[0]), datasets: [{ data: cats.map(c => c[1]), backgroundColor: cats.map((_, i) => PALETTE[i % PALETTE.length]), borderWidth: 0, hoverOffset: 6 }] },
      options: { responsive: true, maintainAspectRatio: false, cutout: '70%', plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => ' ' + c.label + ': ' + money(c.raw) } } } } }));
  }
}

/* ---------- Movimientos ---------- */
function movRow(x) {
  const isG = x.kind === 'gasto';
  return `<div class="row" data-id="${esc(x.id)}">
    <div class="ico" style="background:${isG ? 'rgba(255,107,125,.12)' : 'rgba(61,220,151,.12)'}">${esc(CAT_ICON[x.category] || (isG ? '↘' : '↗'))}</div>
    <div class="mid"><div class="t">${esc(x.merchant || x.category)}</div><div class="s">${esc(x.category)}${x.medio ? ' · ' + esc(x.medio) : ''}${x.source === 'correo' ? ' · 📧 correo' : ''}${x.time ? ' · ' + esc(x.time) : ''}</div></div>
    <div class="amt num ${isG ? 'red' : 'green'}">${isG ? '−' : '+'}${money(x.amount)}</div>
    <button class="check ${x.reviewed ? 'on' : ''}" data-chk="${esc(x.id)}" title="${x.reviewed ? 'Revisado' : 'Marcar como revisado'}">✓</button>
  </div>`;
}
function bindRows(scope) {
  $$('[data-chk]', scope).forEach(b => b.onclick = async (e) => { e.stopPropagation(); const x = S.rows.get(b.dataset.chk); x.reviewed = !x.reviewed; b.classList.toggle('on', x.reviewed); try { await saveItem(x); } catch (err) { toast(err.message); } });
  $$('.row[data-id]', scope).forEach(r => r.onclick = () => openMov(S.rows.get(r.dataset.id)));
}
function viewMovs(v) {
  const q = S.q.toLowerCase();
  let list = inMonth().filter(x => S.filter === 'todos' || (S.filter === 'revisar' ? !x.reviewed : x.kind === S.filter))
    .filter(x => !q || [x.merchant, x.category, x.note, x.medio].join(' ').toLowerCase().includes(q))
    .sort((a, b) => (b.date + (b.time || '')).localeCompare(a.date + (a.time || '')));
  const groups = {}; list.forEach(x => (groups[x.date] ||= []).push(x));
  const tG = sum(list.filter(x => x.kind === 'gasto')), tI = sum(list.filter(x => x.kind === 'ingreso'));
  v.innerHTML = `
  <div class="search"><input class="in" id="q" placeholder="Buscar comercio, categoría, nota…" value="${esc(S.q)}"></div>
  <div class="chips">${[['todos', 'Todos'], ['gasto', 'Gastos'], ['ingreso', 'Ingresos'], ['revisar', 'Por revisar']].map(([k, l]) => `<button data-f="${k}" class="${S.filter === k ? 'on' : ''}">${l}</button>`).join('')}</div>
  <div class="card" style="display:flex;justify-content:space-around;padding:14px;margin-bottom:6px"><div style="text-align:center"><div class="tiny mut">Gastos</div><b class="num red">${money(tG)}</b></div><div style="text-align:center"><div class="tiny mut">Ingresos</div><b class="num green">${money(tI)}</b></div><div style="text-align:center"><div class="tiny mut">Movimientos</div><b>${list.length}</b></div></div>
  ${list.length ? Object.entries(groups).map(([d, arr]) => `<div class="day-h"><span>${esc(dayLabel(d))}</span><span class="num">${money(sum(arr.filter(x => x.kind === 'gasto')))}</span></div><div class="list">${arr.map(movRow).join('')}</div>`).join('') : '<div class="list"><div class="empty"><b>No hay movimientos</b>Cambia el mes, el filtro o agrega uno con +</div></div>'}`;
  const qi = $('#q'); qi.oninput = () => { S.q = qi.value; const pos = qi.selectionStart; render(); const n = $('#q'); n.focus(); n.setSelectionRange(pos, pos); };
  $$('[data-f]', v).forEach(b => b.onclick = () => { S.filter = b.dataset.f; render(); });
  bindRows(v);
}

/* ---------- Diario ---------- */
function viewDiario(v) {
  const st = monthStats(), dim = daysIn(S.month), [y, m] = S.month.split('-').map(Number);
  const first = (new Date(y, m - 1, 1).getDay() + 6) % 7; const max = Math.max(1, ...st.byDay);
  const today = todayStr();
  const sel = S.selDay || (S.month === curMonth() ? today : S.month + '-' + String(dim).padStart(2, '0'));
  const dayItems = inMonth().filter(x => x.date === sel).sort((a, b) => (b.time || '').localeCompare(a.time || ''));
  const active = st.byDay.filter(x => x > 0);
  const maxDay = st.byDay.indexOf(Math.max(...st.byDay)) + 1;
  const zero = st.byDay.slice(0, S.month === curMonth() ? Number(today.slice(8)) : dim).filter(x => x === 0).length;
  let cells = ''; for (let i = 0; i < first; i++) cells += '<div class="d off"></div>';
  for (let d = 1; d <= dim; d++) { const ds = S.month + '-' + String(d).padStart(2, '0'), val = st.byDay[d - 1], a = val ? 0.12 + 0.6 * (val / max) : 0;
    cells += `<div class="d ${ds === sel ? 'sel' : ''} ${ds === today ? 'today' : ''}" data-d="${ds}" style="${val ? `background:rgba(232,194,122,${a.toFixed(2)})` : ''}"><span class="n">${d}</span><span class="v">${val ? short(val) : ''}</span></div>`; }
  v.innerHTML = `
  <div class="grid g4" style="margin-bottom:14px">
    <div class="card kpi k2"><div class="lab">Gasto del mes</div><div class="val num">${money(st.gastos)}</div></div>
    <div class="card kpi k3"><div class="lab">Promedio por día con gasto</div><div class="val num">${money(active.length ? st.gastos / active.length : 0)}</div></div>
    <div class="card kpi k1"><div class="lab">Días sin gastar</div><div class="val">${zero}</div></div>
    <div class="card kpi k4"><div class="lab">Día más caro</div><div class="val num">${st.gastos ? money(st.byDay[maxDay - 1]) : '—'}</div><div class="sub">${st.gastos ? 'Día ' + maxDay : ''}</div></div>
  </div>
  <div class="grid g2">
    <div class="card"><h3>Calendario de gastos</h3><div class="cal">${['L', 'M', 'M', 'J', 'V', 'S', 'D'].map(w => `<div class="wd">${w}</div>`).join('')}${cells}</div></div>
    <div><div class="day-h" style="margin-top:0"><span>${esc(dayLabel(sel))}</span><span class="num red">${money(sum(dayItems.filter(x => x.kind === 'gasto')))}</span></div>
      <div class="list">${dayItems.length ? dayItems.map(movRow).join('') : '<div class="empty"><b>Sin movimientos este día</b>Toca + para registrar uno.</div>'}</div>
      <button class="btn sec block" id="addday">+ Agregar a este día</button></div>
  </div>`;
  $$('.cal .d[data-d]', v).forEach(c => c.onclick = () => { S.selDay = c.dataset.d; render(); });
  $('#addday').onclick = () => openMov(null, sel);
  bindRows(v);
}

/* ---------- Deudas ---------- */
function viewDeudas(v) {
  const debts = items('debt').sort((a, b) => (Number(b.balance) || 0) - (Number(a.balance) || 0));
  const total = debts.reduce((a, d) => a + (Number(d.balance) || 0), 0), orig = debts.reduce((a, d) => a + (Number(d.total) || 0), 0);
  const monthly = debts.filter(d => Number(d.balance) > 0).reduce((a, d) => a + (Number(d.payment) || 0), 0);
  v.innerHTML = `
  <div class="grid g4" style="margin-bottom:14px">
    <div class="card kpi k2"><div class="lab">Saldo total</div><div class="val num">${money(total)}</div></div>
    <div class="card kpi k1"><div class="lab">Ya pagaste</div><div class="val num green">${money(Math.max(0, orig - total))}</div><div class="sub">${orig ? Math.round((1 - total / orig) * 100) : 0}% del total</div></div>
    <div class="card kpi k3"><div class="lab">Cuotas al mes</div><div class="val num">${money(monthly)}</div></div>
    <div class="card kpi k4"><div class="lab">Cuotas pagadas en ${esc(monthLabel(S.month).split(' ')[0])}</div><div class="val">${debts.filter(d => d.paidMonths?.[S.month]).length}/${debts.filter(d => Number(d.balance) > 0).length}</div></div>
  </div>
  <div class="grid g2e">${debts.map(d => { const p = d.total ? Math.min(100, Math.round((1 - d.balance / d.total) * 100)) : 0; const months = d.payment > 0 ? Math.ceil(d.balance / d.payment) : null; const paid = d.paidMonths?.[S.month];
    return `<div class="card"><div class="debt-head"><div><h3 style="margin:0">${esc(d.name)}</h3><div class="tiny mut">${esc(d.creditor || '')}${d.rate ? ' · ' + esc(d.rate) + '% E.A.' : ''}${d.day ? ' · paga el día ' + esc(d.day) : ''}</div></div>
      <span class="chip ${Number(d.balance) <= 0 ? 'ok' : paid ? 'ok' : 'warn'}">${Number(d.balance) <= 0 ? 'Pagada' : paid ? 'Cuota del mes pagada' : 'Cuota pendiente'}</span></div>
      <div style="display:flex;justify-content:space-between;margin:16px 0 8px"><div><div class="tiny mut">Saldo</div><b class="num" style="font-size:20px">${money(d.balance)}</b></div><div style="text-align:right"><div class="tiny mut">Cuota</div><b class="num">${money(d.payment)}</b></div></div>
      <div class="bar good"><i style="width:${p}%"></i></div><div class="tiny mut" style="margin-top:6px">${p}% pagado${months ? ` · faltan unas ${months} cuotas` : ''}</div>
      <div class="actions"><button class="btn pri sm" data-pay="${esc(d.id)}">Registrar pago</button><button class="btn sec sm" data-mark="${esc(d.id)}">${paid ? 'Desmarcar mes' : 'Marcar mes pagado'}</button><button class="btn ghost sm" data-ed="${esc(d.id)}">Editar</button></div></div>`; }).join('') || '<div class="card"><div class="empty"><b>No tienes deudas registradas</b>Agrega tus créditos, tarjetas o préstamos para ver cuánto te falta.</div></div>'}</div>
  <button class="btn pri block" id="newdebt">+ Agregar deuda</button>`;
  $('#newdebt').onclick = () => openDebt();
  $$('[data-ed]', v).forEach(b => b.onclick = () => openDebt(S.rows.get(b.dataset.ed)));
  $$('[data-mark]', v).forEach(b => b.onclick = async () => { const d = S.rows.get(b.dataset.mark); d.paidMonths ||= {}; if (d.paidMonths[S.month]) delete d.paidMonths[S.month]; else d.paidMonths[S.month] = true; await saveItem(d); render(); });
  $$('[data-pay]', v).forEach(b => b.onclick = () => openPay(S.rows.get(b.dataset.pay)));
}

/* ---------- Más: fijos, presupuestos, ajustes ---------- */
function viewMas(v) {
  const s = settings(), fixed = items('fixed');
  const fx = (kind) => fixed.filter(f => f.kind === kind).sort((a, b) => (a.day || 99) - (b.day || 99));
  const st = monthStats();
  const fixedRow = (f) => `<div class="row" data-fx="${esc(f.id)}"><div class="ico" style="background:${f.kind === 'gasto' ? 'rgba(255,107,125,.12)' : 'rgba(61,220,151,.12)'}">${esc(CAT_ICON[f.category] || '•')}</div>
    <div class="mid"><div class="t">${esc(f.name)}</div><div class="s">${esc(f.category)}${f.day ? ' · día ' + esc(f.day) : ''}</div></div><div class="amt num">${money(f.amount)}</div>
    <button class="check ${f.paid?.[S.month] ? 'on' : ''}" data-fpaid="${esc(f.id)}" title="Marcar ${f.kind === 'gasto' ? 'pagado' : 'recibido'} este mes">✓</button></div>`;
  v.innerHTML = `
  <div class="sec-title">Ingresos fijos · cuánto ganas</div>
  <div class="list">${fx('ingreso').map(fixedRow).join('') || '<div class="empty"><b>Agrega tu salario u honorarios</b>Así la app calcula cuánto te queda libre.</div>'}</div>
  <button class="btn sec block" data-newfx="ingreso" style="margin-top:10px">+ Ingreso fijo</button>
  <div class="sec-title">Gastos fijos del mes</div>
  <div class="list">${fx('gasto').map(fixedRow).join('') || '<div class="empty"><b>Arriendo, administración, servicios, gimnasio…</b>Márcalos cuando los pagues cada mes.</div>'}</div>
  <button class="btn sec block" data-newfx="gasto" style="margin-top:10px">+ Gasto fijo</button>
  <p class="tiny mut" style="margin:8px 4px">Al marcar ✓, la app registra el movimiento del mes si aún no existe.</p>

  <div class="sec-title">Presupuesto mensual por categoría</div>
  <div class="card">${s.catsGasto.map(c => `<div class="switch"><span>${esc(CAT_ICON[c] || '•')} ${esc(c)} <span class="tiny mut num">${st.byCat[c] ? '· gastado ' + money(st.byCat[c]) : ''}</span></span><input class="in num" style="max-width:150px;text-align:right;padding:9px 12px" inputmode="numeric" data-bud="${esc(c)}" placeholder="Sin tope" value="${s.budgets?.[c] ? Math.round(s.budgets[c]).toLocaleString('es-CO') : ''}"></div>`).join('')}</div>

  <div class="sec-title">Seguridad</div>
  <div class="card">
    <div class="switch"><div><b>Token de verificación (2FA)</b><div class="tiny mut" id="mfast">Revisando…</div></div><button class="btn sec sm" id="mfab">…</button></div>
    <div class="switch"><div><b>Bloqueo automático</b><div class="tiny mut">Pide tu clave tras un tiempo sin uso</div></div>
      <select class="in" id="al" style="max-width:140px;padding:9px 34px 9px 12px">${[1, 3, 5, 10, 30, 0].map(n => `<option value="${n}" ${Number(s.autolock) === n ? 'selected' : ''}>${n ? n + ' min' : 'Nunca'}</option>`).join('')}</select></div>
    <div class="switch"><div><b>Cambiar clave de cifrado</b><div class="tiny mut">Vuelve a proteger tu llave de datos</div></div><button class="btn sec sm" id="chk">Cambiar</button></div>
    <div class="switch"><div><b>Meta de ahorro</b><div class="tiny mut">Porcentaje de tus ingresos</div></div><input class="in" id="sg" style="max-width:90px;text-align:right;padding:9px 12px" inputmode="numeric" value="${esc(s.savingsGoal ?? 20)}"></div>
  </div>

  <div class="sec-title">Tus datos</div>
  <div class="card">
    <div class="switch"><div><b>Exportar a Excel (CSV)</b><div class="tiny mut">Todos los movimientos, descifrados en tu equipo</div></div><button class="btn sec sm" id="csv">Descargar</button></div>
    <div class="switch"><div><b>Copia de respaldo cifrada</b><div class="tiny mut">Archivo que solo se abre con tu clave</div></div><button class="btn sec sm" id="bak">Descargar</button></div>
    <div class="switch"><div><b>Categorías</b><div class="tiny mut">${s.catsGasto.length} de gasto · ${s.catsIngreso.length} de ingreso</div></div><button class="btn sec sm" id="cats">Editar</button></div>
    <div class="switch"><div><b>Movimientos del correo</b><div class="tiny mut">Llegan solos a la bandeja y se cifran al abrir la app</div></div><button class="btn sec sm" id="sync">Revisar ahora</button></div>
  </div>
  <button class="btn danger block" id="lo">Cerrar sesión</button>
  <p class="tiny dim" style="text-align:center;margin-top:14px">Cifrado AES-256-GCM en tu dispositivo · llave protegida con PBKDF2 (600.000 rondas)</p>`;

  $$('[data-newfx]', v).forEach(b => b.onclick = () => openFixed(null, b.dataset.newfx));
  $$('.row[data-fx]', v).forEach(r => r.onclick = () => openFixed(S.rows.get(r.dataset.fx)));
  $$('[data-fpaid]', v).forEach(b => b.onclick = async (e) => { e.stopPropagation(); await toggleFixedPaid(S.rows.get(b.dataset.fpaid)); render(); });
  $$('[data-bud]', v).forEach(i => i.onchange = async () => { const st2 = settings(); st2.budgets ||= {}; const n = parseAmount(i.value); if (n) st2.budgets[i.dataset.bud] = n; else delete st2.budgets[i.dataset.bud]; await saveItem(st2); i.value = n ? n.toLocaleString('es-CO') : ''; toast('Presupuesto guardado'); });
  $('#al').onchange = async (e) => { const st2 = settings(); st2.autolock = Number(e.target.value); await saveItem(st2); armAutolock(); toast('Guardado'); };
  $('#sg').onchange = async (e) => { const st2 = settings(); st2.savingsGoal = Math.max(0, Math.min(100, parseInt(e.target.value) || 0)); await saveItem(st2); toast('Meta guardada'); };
  $('#chk').onclick = openChangeKey;
  $('#csv').onclick = exportCSV;
  $('#bak').onclick = exportBackup;
  $('#cats').onclick = openCats;
  $('#sync').onclick = async () => { await absorbImports(); render(); toast('Bandeja revisada'); };
  $('#lo').onclick = logout;
  setupMFAControls();
}

async function toggleFixedPaid(f) {
  f.paid ||= {};
  if (f.paid[S.month]) { const mid = f.paid[S.month]; delete f.paid[S.month]; if (typeof mid === 'string' && S.rows.has(mid) && confirm('¿Borrar también el movimiento que se creó?')) await deleteItem(mid); }
  else {
    const day = String(Math.min(Number(f.day) || 1, daysIn(S.month))).padStart(2, '0');
    const date = S.month === curMonth() ? todayStr() : `${S.month}-${day}`;
    const mv = await saveItem({ type: 'mov', kind: f.kind, amount: Number(f.amount), date, time: nowTime(), category: f.category, merchant: f.name, note: 'Fijo del mes', medio: f.medio || '', source: 'fijo', fixedId: f.id, reviewed: true, createdAt: new Date().toISOString() });
    f.paid[S.month] = mv.id;
  }
  await saveItem(f);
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
  x = x ? { ...x } : { type: 'mov', kind: 'gasto', amount: '', date: presetDate || (S.month === curMonth() ? todayStr() : S.month + '-01'), time: nowTime(), category: s.catsGasto[0], merchant: '', note: '', medio: s.medios[0], source: 'manual', reviewed: true };
  modal(`
    <h2>${isNew ? 'Nuevo movimiento' : 'Editar movimiento'}</h2>
    ${x.source === 'correo' ? `<div class="chip" style="margin-top:6px">📧 Leído de tu correo${x.sourceName ? ' · ' + esc(x.sourceName) : ''}</div>` : ''}
    <div class="seg"><button data-k="gasto" class="g ${x.kind === 'gasto' ? 'on' : ''}">Gasto</button><button data-k="ingreso" class="i ${x.kind === 'ingreso' ? 'on' : ''}">Ingreso</button></div>
    <label>Valor</label><input class="in amount-in num" id="fa" inputmode="numeric" placeholder="$ 0" value="${x.amount ? Math.round(x.amount).toLocaleString('es-CO') : ''}">
    <label>Comercio o descripción</label><input class="in" id="fm" value="${esc(x.merchant)}" placeholder="Ej. Éxito, arriendo, salario…">
    <div class="two"><div><label>Categoría</label><select class="in" id="fc"></select></div><div><label>Medio de pago</label><select class="in" id="fp">${opts([...new Set([...s.medios, x.medio].filter(Boolean))], x.medio)}</select></div></div>
    <div class="two"><div><label>Fecha</label><input class="in" type="date" id="fd" value="${esc(x.date)}"></div><div><label>Hora</label><input class="in" type="time" id="ft" value="${esc(x.time || '')}"></div></div>
    <label>Nota</label><textarea class="in" id="fn" rows="2">${esc(x.note)}</textarea>
    <div class="switch"><span>Revisado</span><button class="check ${x.reviewed ? 'on' : ''}" id="fr">✓</button></div>
    <div class="actions">${isNew ? '<button class="btn sec" id="cx">Cancelar</button>' : '<button class="btn danger" id="del">Borrar</button>'}<button class="btn pri" id="sv">Guardar</button></div>`,
  (m, close) => {
    const fillCats = () => { const list = x.kind === 'gasto' ? s.catsGasto : s.catsIngreso; $('#fc', m).innerHTML = opts([...new Set([...list, x.category].filter(Boolean))], list.includes(x.category) ? x.category : (x.category || list[0])); };
    fillCats();
    $$('.seg button', m).forEach(b => b.onclick = () => { x.kind = b.dataset.k; $$('.seg button', m).forEach(y => y.classList.toggle('on', y === b)); x.category = (x.kind === 'gasto' ? s.catsGasto : s.catsIngreso)[0]; fillCats(); });
    const fa = $('#fa', m); fa.oninput = () => { const n = parseAmount(fa.value); fa.value = n ? Math.round(n).toLocaleString('es-CO') : ''; };
    if (isNew) setTimeout(() => fa.focus(), 50);
    $('#fr', m).onclick = (e) => { x.reviewed = !x.reviewed; e.currentTarget.classList.toggle('on', x.reviewed); };
    $('#cx', m) && ($('#cx', m).onclick = close);
    $('#del', m) && ($('#del', m).onclick = async () => { if (!confirm('¿Borrar este movimiento?')) return; await deleteItem(x.id); close(); render(); toast('Movimiento borrado'); });
    $('#sv', m).onclick = async () => {
      const amount = parseAmount(fa.value); if (!amount) return toast('Escribe el valor');
      Object.assign(x, { amount, merchant: $('#fm', m).value.trim(), category: $('#fc', m).value, medio: $('#fp', m).value, date: $('#fd', m).value || todayStr(), time: $('#ft', m).value, note: $('#fn', m).value.trim() });
      if (isNew) x.createdAt = new Date().toISOString();
      try { await saveItem(x); close(); if (!x.date.startsWith(S.month)) S.month = x.date.slice(0, 7); render(); toast('Guardado y cifrado ✓'); } catch (e) { toast(e.message); }
    };
  });
}

function openFixed(f, kind) {
  const s = settings(); const isNew = !f;
  f = f ? { ...f } : { type: 'fixed', kind, name: '', amount: '', day: '', category: kind === 'gasto' ? 'Vivienda' : 'Salario', active: true, paid: {} };
  const cats = f.kind === 'gasto' ? s.catsGasto : s.catsIngreso;
  modal(`<h2>${isNew ? 'Nuevo' : 'Editar'} ${f.kind === 'gasto' ? 'gasto fijo' : 'ingreso fijo'}</h2>
    <label>Nombre</label><input class="in" id="xn" value="${esc(f.name)}" placeholder="${f.kind === 'gasto' ? 'Ej. Administración, internet…' : 'Ej. Salario, honorarios…'}">
    <div class="two"><div><label>Valor mensual</label><input class="in num" id="xa" inputmode="numeric" value="${f.amount ? Math.round(f.amount).toLocaleString('es-CO') : ''}"></div><div><label>Día del mes</label><input class="in" id="xd" type="number" min="1" max="31" value="${esc(f.day)}"></div></div>
    <label>Categoría</label><select class="in" id="xc">${opts(cats, f.category)}</select>
    <div class="actions">${isNew ? '' : '<button class="btn danger" id="xdel">Borrar</button>'}<button class="btn pri" id="xsv">Guardar</button></div>`,
  (m, close) => {
    $('#xdel', m) && ($('#xdel', m).onclick = async () => { if (!confirm('¿Borrar?')) return; await deleteItem(f.id); close(); render(); });
    $('#xsv', m).onclick = async () => { const amount = parseAmount($('#xa', m).value); const name = $('#xn', m).value.trim(); if (!name || !amount) return toast('Pon nombre y valor');
      Object.assign(f, { name, amount, day: parseInt($('#xd', m).value) || '', category: $('#xc', m).value }); await saveItem(f); close(); render(); toast('Guardado ✓'); };
  });
}

function openDebt(d) {
  const isNew = !d;
  d = d ? { ...d } : { type: 'debt', name: '', creditor: '', total: '', balance: '', payment: '', rate: '', day: '', paidMonths: {}, payments: [] };
  const n = (v) => v ? Math.round(v).toLocaleString('es-CO') : '';
  modal(`<h2>${isNew ? 'Nueva deuda' : 'Editar deuda'}</h2>
    <div class="two"><div><label>Nombre</label><input class="in" id="dn" value="${esc(d.name)}" placeholder="Ej. Préstamo personal"></div><div><label>Entidad o persona</label><input class="in" id="dc" value="${esc(d.creditor)}" placeholder="Ej. BBVA"></div></div>
    <div class="two"><div><label>Monto original</label><input class="in num" id="dt" inputmode="numeric" value="${n(d.total)}"></div><div><label>Saldo actual</label><input class="in num" id="db" inputmode="numeric" value="${n(d.balance)}"></div></div>
    <div class="two"><div><label>Cuota mensual</label><input class="in num" id="dp" inputmode="numeric" value="${n(d.payment)}"></div><div><label>Día de pago</label><input class="in" id="dd" type="number" min="1" max="31" value="${esc(d.day)}"></div></div>
    <label>Tasa efectiva anual (%)</label><input class="in" id="dr" inputmode="decimal" value="${esc(d.rate)}" placeholder="Opcional">
    ${d.payments?.length ? `<div class="sec-title">Pagos registrados</div><div class="list">${d.payments.slice().reverse().map(p => `<div class="row"><div class="mid"><div class="t">${esc(dayLabel(p.date))}</div></div><div class="amt num">${money(p.amount)}</div></div>`).join('')}</div>` : ''}
    <div class="actions">${isNew ? '' : '<button class="btn danger" id="ddel">Borrar</button>'}<button class="btn pri" id="dsv">Guardar</button></div>`,
  (m, close) => {
    $('#ddel', m) && ($('#ddel', m).onclick = async () => { if (!confirm('¿Borrar esta deuda?')) return; await deleteItem(d.id); close(); render(); });
    $('#dsv', m).onclick = async () => {
      const total = parseAmount($('#dt', m).value), balance = $('#db', m).value ? parseAmount($('#db', m).value) : total;
      if (!$('#dn', m).value.trim() || !total) return toast('Pon nombre y monto');
      Object.assign(d, { name: $('#dn', m).value.trim(), creditor: $('#dc', m).value.trim(), total, balance, payment: parseAmount($('#dp', m).value), day: parseInt($('#dd', m).value) || '', rate: $('#dr', m).value.trim() });
      await saveItem(d); close(); render(); toast('Deuda guardada ✓');
    };
  });
}

function openPay(d) {
  modal(`<h2>Pago a ${esc(d.name)}</h2><p class="small mut">Se resta del saldo, se marca la cuota del mes y se registra como gasto en la categoría Deudas.</p>
    <label>Valor pagado</label><input class="in amount-in num" id="pa" inputmode="numeric" value="${d.payment ? Math.round(d.payment).toLocaleString('es-CO') : ''}">
    <label>Fecha</label><input class="in" type="date" id="pd" value="${todayStr()}">
    <div class="switch"><span>Registrar también como gasto</span><button class="check on" id="pm">✓</button></div>
    <div class="actions"><button class="btn sec" id="pc">Cancelar</button><button class="btn pri" id="ps">Registrar pago</button></div>`,
  (m, close) => {
    let asMov = true; $('#pm', m).onclick = (e) => { asMov = !asMov; e.currentTarget.classList.toggle('on', asMov); };
    $('#pc', m).onclick = close;
    $('#ps', m).onclick = async () => {
      const amount = parseAmount($('#pa', m).value); if (!amount) return toast('Escribe el valor');
      const date = $('#pd', m).value || todayStr();
      d.balance = Math.max(0, (Number(d.balance) || 0) - amount); d.payments ||= []; d.payments.push({ date, amount }); d.paidMonths ||= {}; d.paidMonths[date.slice(0, 7)] = true;
      await saveItem(d);
      if (asMov) await saveItem({ type: 'mov', kind: 'gasto', amount, date, time: nowTime(), category: 'Deudas', merchant: d.creditor || d.name, note: 'Pago de ' + d.name, medio: 'PSE', source: 'deuda', debtId: d.id, reviewed: true, createdAt: new Date().toISOString() });
      close(); render(); toast('Pago registrado ✓');
    };
  });
}

function openCats() {
  const s = settings();
  modal(`<h2>Categorías</h2><p class="small mut">Una por línea.</p>
    <label>De gasto</label><textarea class="in" id="cg" rows="8">${esc(s.catsGasto.join('\n'))}</textarea>
    <label>De ingreso</label><textarea class="in" id="ci" rows="5">${esc(s.catsIngreso.join('\n'))}</textarea>
    <label>Medios de pago</label><textarea class="in" id="cm" rows="5">${esc(s.medios.join('\n'))}</textarea>
    <div class="actions"><button class="btn pri" id="csv2">Guardar</button></div>`,
  (m, close) => { $('#csv2', m).onclick = async () => { const split = (id) => [...new Set($(id, m).value.split('\n').map(x => x.trim()).filter(Boolean))];
    const st2 = settings(); st2.catsGasto = split('#cg'); st2.catsIngreso = split('#ci'); st2.medios = split('#cm'); await saveItem(st2); close(); render(); toast('Categorías guardadas'); }; });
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

async function setupMFAControls() {
  const stEl = $('#mfast'), b = $('#mfab'); if (!stEl) return;
  const { data } = await sb.auth.mfa.listFactors();
  const f = (data?.totp || []).find(x => x.status === 'verified');
  if (f) { stEl.textContent = 'Activo: al entrar se pide el código de tu app'; b.textContent = 'Desactivar'; b.className = 'btn danger sm';
    b.onclick = async () => { if (!confirm('¿Desactivar el token? Tu cuenta quedará solo con contraseña.')) return; const { error } = await sb.auth.mfa.unenroll({ factorId: f.id }); if (error) return toast(error.message); toast('Token desactivado'); render(); }; }
  else { stEl.textContent = 'Inactivo. Recomendado: usa Google Authenticator o similar'; b.textContent = 'Activar'; b.className = 'btn pri sm'; b.onclick = enrollMFA; }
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
    $('#tcs', m).onclick = async () => { const { error: e2 } = await sb.auth.mfa.challengeAndVerify({ factorId: data.id, code: $('#tc', m).value.trim() }); if (e2) return toast('Código incorrecto'); close(); toast('Token activado 🔐'); render(); };
  });
}

/* ---------------- exportar ---------------- */
function download(name, content, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([content], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }
function exportCSV() {
  const q = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const rows = [['Fecha', 'Hora', 'Tipo', 'Valor', 'Categoría', 'Comercio', 'Medio', 'Nota', 'Origen', 'Revisado']].concat(
    movs().sort((a, b) => a.date.localeCompare(b.date)).map(x => [x.date, x.time, x.kind, Math.round(x.amount), x.category, x.merchant, x.medio, x.note, x.source, x.reviewed ? 'sí' : 'no']));
  download(`plata-movimientos-${todayStr()}.csv`, '\ufeff' + rows.map(r => r.map(q).join(';')).join('\n'), 'text/csv;charset=utf-8');
}
async function exportBackup() {
  const { data: v } = await sb.from('vault').select('salt,iterations,wrapped_key,iv').maybeSingle();
  const { data: r } = await sb.from('records').select('id,iv,data');
  download(`plata-respaldo-cifrado-${todayStr()}.json`, JSON.stringify({ app: 'plata', version: 1, created: new Date().toISOString(), vault: v, records: r }), 'application/json');
  toast('Respaldo descargado (cifrado)');
}

sb.auth.onAuthStateChange((ev) => { if (ev === 'SIGNED_OUT') { S.dek = null; } });
boot().catch(e => { root.innerHTML = `<div class="auth"><div class="auth-card"><h2>Algo salió mal</h2><p class="mut">${esc(e.message)}</p></div></div>`; });
