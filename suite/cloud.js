/* RentinPLK suite: sign-in and shared deals.
   Signs in with the same email and password as rentinplk.co.za, keeps deals in
   the website database (table suite_deals), and leaves the browser copy as a
   working cache. Row level security on suite_deals decides who sees what:
   agents get their own deals, admins (has_role 'admin') get everyone's.
   Loaded after the suite's own scripts; it wraps saveDeal() and adds a
   sign-in screen, a sign-out button and, for admins, an agent filter. */
(function(){
  const API = (typeof SITE_API !== 'undefined') ? SITE_API : 'https://c--fc23e6f5-8ec2-43b7-8a87-fd3e7aecdcf5-prod.lovable.cloud';
  const KEY = (typeof SITE_KEY !== 'undefined') ? SITE_KEY : 'sb_publishable_Fd2ZzD0nn1XxqQzpF1uLPg_qSRim4BK';
  const SK = 'rplk_cloud_session', MK = 'rplk_cloud_map', DK = 'rentinplk_deals';
  const S = { sess: null, admin: false, agent: false, rows: [], filter: 'all', pending: {} };

  const $ = id => document.getElementById(id);
  const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const jget = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || '') || d } catch (e) { return d } };
  const jset = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)) } catch (e) {} };
  const say = m => { try { (window.flash || window.toast || console.log)(m) } catch (e) { console.log(m) } };
  const map = () => jget(MK, {});
  const setMap = m => jset(MK, m);
  const localDeals = () => jget(DK, []);

  /* ---------- auth ---------- */
  async function authCall(grant, body){
    const r = await fetch(API + '/auth/v1/token?grant_type=' + grant, {
      method: 'POST', headers: { apikey: KEY, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new Error(j.error_description || j.msg || j.message || ('Sign-in failed (' + r.status + ')'));
    return { tok: j.access_token, ref: j.refresh_token, exp: Date.now() + (j.expires_in || 3600) * 1000,
             uid: j.user && j.user.id, email: j.user && j.user.email };
  }
  async function token(){
    if (!S.sess) throw new Error('Not signed in');
    if (Date.now() > S.sess.exp - 60000) {
      try { S.sess = await authCall('refresh_token', { refresh_token: S.sess.ref }); jset(SK, S.sess); }
      catch (e) { signOut(true); throw e; }
    }
    return S.sess.tok;
  }
  async function rest(path, opt){
    opt = opt || {};
    const t = await token();
    const r = await fetch(API + '/rest/v1/' + path, Object.assign({}, opt, {
      headers: Object.assign({ apikey: KEY, Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, opt.headers || {}) }));
    if (!r.ok) { const tx = await r.text().catch(() => ''); throw new Error('HTTP ' + r.status + ' ' + tx.slice(0, 160)); }
    return r.status === 204 ? null : r.json().catch(() => null);
  }
  // true / false, or null when the role can't be checked at all
  async function hasRole(role){
    try { const v = await rest('rpc/has_role', { method: 'POST', body: JSON.stringify({ _user_id: S.sess.uid, _role: role }) }); if (typeof v === 'boolean') return v; } catch (e) {}
    try { const rows = await rest('user_roles?select=role&user_id=eq.' + encodeURIComponent(S.sess.uid)); if (Array.isArray(rows)) return rows.some(x => x.role === role); } catch (e) {}
    return null;
  }

  /* ---------- sign-in screen ---------- */
  function gate(msg){
    let g = $('cloudGate');
    if (!g) {
      document.body.insertAdjacentHTML('beforeend',
        '<div id="cloudGate" style="position:fixed;inset:0;z-index:99999;background:#f7f7f7;display:flex;align-items:center;justify-content:center;padding:20px;font-family:Inter,-apple-system,Segoe UI,Helvetica,Arial,sans-serif">' +
        '<form id="cloudForm" style="background:#fff;border:1px solid #ebebeb;border-radius:16px;padding:28px;width:100%;max-width:380px;color:#212121">' +
        '<div style="font-size:22px;font-weight:700;margin:0 0 4px">RentinPLK</div>' +
        '<div style="font-size:14px;color:#707070;margin:0 0 20px">Deals &amp; documents. Sign in with your rentinplk.co.za account.</div>' + '<button id="cloudGoogle" type="button" style="width:100%;padding:11px;border:1px solid #dcdcdc;border-radius:999px;background:#fff;color:#212121;font-size:15px;font-weight:600;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:10px;margin:0 0 16px"><svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>Continue with Google</button>' +
        '<div style="display:flex;align-items:center;gap:10px;color:#9a9a9a;font-size:12px;margin:0 0 14px"><span style="flex:1;height:1px;background:#ebebeb"></span>or use email<span style="flex:1;height:1px;background:#ebebeb"></span></div>' +
        '<label style="font-size:13px;font-weight:600">Email<input id="cloudEmail" type="email" autocomplete="username" required style="display:block;width:100%;box-sizing:border-box;margin:6px 0 14px;padding:11px 12px;border:1px solid #dcdcdc;border-radius:10px;font-size:15px"></label>' +
        '<label style="font-size:13px;font-weight:600">Password<input id="cloudPass" type="password" autocomplete="current-password" required style="display:block;width:100%;box-sizing:border-box;margin:6px 0 16px;padding:11px 12px;border:1px solid #dcdcdc;border-radius:10px;font-size:15px"></label>' +
        '<button id="cloudGo" type="submit" style="width:100%;padding:12px;border:0;border-radius:999px;background:#ff3856;color:#fff;font-size:15px;font-weight:600;cursor:pointer">Sign in</button>' +
        '<div id="cloudMsg" role="alert" style="font-size:13px;color:#c8102e;margin-top:12px;min-height:18px"></div>' +
        '<div style="font-size:12px;color:#707070;margin-top:8px">No account? Agents apply at <a href="https://sign.rentinplk.co.za/agent-apply.html" style="color:#ff3856">Become an agent</a>. Forgot your password? Reset it on <a href="https://www.rentinplk.co.za" style="color:#ff3856">rentinplk.co.za</a>.</div>' +
        '</form></div>');
      $('cloudGoogle').addEventListener('click', () => {
        // Google sign-in runs on rentinplk.co.za (Lovable-managed); /suite-login hands the session back here
        location.href = 'https://www.rentinplk.co.za/suite-login';
      });
      $('cloudForm').addEventListener('submit', async e => {
        e.preventDefault();
        const em = $('cloudEmail').value.trim(), pw = $('cloudPass').value;
        if (!em || !pw) { $('cloudMsg').textContent = 'Enter your email and password.'; return; }
        $('cloudGo').disabled = true; $('cloudGo').textContent = 'Signing in…'; $('cloudMsg').textContent = '';
        try { S.sess = await authCall('password', { email: em, password: pw }); jset(SK, S.sess); $('cloudPass').value = ''; await afterSignIn(); }
        catch (err) { $('cloudMsg').textContent = /invalid/i.test(err.message) ? 'That email and password don\u2019t match a rentinplk.co.za account.' : err.message; }
        finally { $('cloudGo').disabled = false; $('cloudGo').textContent = 'Sign in'; }
      });
    }
    g = $('cloudGate'); g.style.display = 'flex';
    if (msg) $('cloudMsg').textContent = msg;
  }
  const ungate = () => { const g = $('cloudGate'); if (g) g.style.display = 'none'; };

  function signOut(expired){
    S.sess = null; S.rows = []; S.admin = S.agent = false;
    try { localStorage.removeItem(SK); } catch (e) {}
    // clear this browser's copy of shared deals so the next person on this device can't see them
    const m = map(), keepLocal = localDeals().filter(d => !m[d.id]);
    Object.keys(m).forEach(id => { try { localStorage.removeItem('rentinplk_ov_' + id) } catch (e) {} });
    jset(DK, keepLocal); setMap({});
    refresh(); bar();
    gate(expired ? 'Your session ended. Please sign in again.' : '');
  }

  async function afterSignIn(){
    const a = await hasRole('admin'), g = a ? true : await hasRole('agent');
    S.admin = a === true;
    // if roles can't be read at all, let the person in: the database still only returns their own deals
    S.agent = S.admin || g === true || (a === null && g === null);
    if (!S.agent) { const em = S.sess.email; signOut(false); gate((em || 'This account') + ' isn\u2019t an agent or admin account. Ask RentinPLK to approve you as an agent.'); return; }
    ungate(); bar();
    try { if (!localStorage.getItem('rplk_agent_email') && S.sess.email) localStorage.setItem('rplk_agent_email', S.sess.email); } catch (e) {}
    await pull();
  }

  /* ---------- pull: database -> this browser ---------- */
  async function pull(){
    try {
      const rows = await rest('suite_deals?select=id,agent_id,ref,tenant_name,stage,data,updated_at&order=updated_at.desc&limit=1000');
      S.rows = Array.isArray(rows) ? rows : [];
      applyRows(); bar();
    } catch (e) { say('Could not load shared deals: ' + e.message); }
  }
  function applyRows(){
    const m = {}, list = [];
    S.rows.forEach(r => {
      const d = r.data || {}, rec = d.rec; if (!rec || !rec.id) return;
      if (S.admin && S.filter !== 'all' && r.agent_id !== S.filter) return;
      m[rec.id] = { cloud: r.id, agent: r.agent_id, email: (d.agent && d.agent.email) || '' };
      list.push(rec);
      if (d.ov) { try { localStorage.setItem('rentinplk_ov_' + rec.id, JSON.stringify(d.ov)) } catch (e) {} }
      if (d.prop && d.prop.id && typeof props === 'function' && typeof saveProps === 'function') {
        try { const P = props(); if (!P.find(p => p.id === d.prop.id)) { P.push(d.prop); saveProps(P); } } catch (e) {}
      }
    });
    // keep deals saved on this phone that were never uploaded
    const old = map(), unsynced = localDeals().filter(x => x && x.id && !old[x.id] && !m[x.id]);
    const all = list.concat(unsynced).sort((a, b) => String(b.updated || '').localeCompare(String(a.updated || '')));
    jset(DK, all); setMap(m); refresh();
  }
  function refresh(){
    ['renderHist', 'renderPipe', 'renderBoard'].forEach(f => { try { if (typeof window[f] === 'function') window[f]() } catch (e) {} });
    try { STALE.deals = 1; if (typeof CUR !== 'undefined' && CUR === 'deals') renderDoc('deals'); } catch (e) {}
  }

  /* ---------- push: this browser -> database ---------- */
  function payload(rec){
    let ov = null; try { ov = JSON.parse(localStorage.getItem('rentinplk_ov_' + rec.id) || 'null') } catch (e) {}
    let prop = null; try { if (rec.propId && typeof props === 'function') prop = props().find(p => p.id === rec.propId) || null } catch (e) {}
    const ag = (map()[rec.id] || {});
    return { ref: rec.ref || null, property_ref: (prop && prop.ref) || rec.ref || null, tenant_name: rec.tenant || null, stage: rec.stage || null,
             data: { rec, ov, prop, agent: { email: ag.email || (S.sess && S.sess.email) || '', name: (typeof agentName === 'function' ? agentName() : '') } } };
  }
  async function push(id){
    if (!S.sess) return false;
    const rec = localDeals().find(d => d.id === id); if (!rec) return false;
    const m = map(), meta = m[id], body = payload(rec);
    try {
      if (meta && meta.cloud) {
        await rest('suite_deals?id=eq.' + meta.cloud, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify(body) });
        const r = S.rows.find(x => x.id === meta.cloud); if (r) { Object.assign(r, body); r.updated_at = new Date().toISOString(); }
      } else {
        const out = await rest('suite_deals', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify(body) });
        const row = Array.isArray(out) ? out[0] : out;
        if (row && row.id) { m[id] = { cloud: row.id, agent: row.agent_id, email: S.sess.email }; setMap(m); S.rows.unshift(row); }
      }
      bar(); return true;
    } catch (e) { say('Saved on this phone, but not shared yet: ' + e.message); return false; }
  }
  function queue(id){
    if (!id) return;
    clearTimeout(S.pending[id]);
    S.pending[id] = setTimeout(() => { delete S.pending[id]; push(id); }, 1200);
  }

  const orig = window.saveDeal;
  if (typeof orig === 'function') {
    window.saveDeal = function(){
      const r = orig.apply(this, arguments);
      try { queue(typeof CURRENT_DEAL_ID !== 'undefined' ? CURRENT_DEAL_ID : null) } catch (e) {}
      return r;
    };
  }

  async function uploadLocal(){
    const m = map(), todo = localDeals().filter(d => d && d.id && !m[d.id]);
    if (!todo.length) return;
    if (!confirm('Share ' + todo.length + ' deal' + (todo.length > 1 ? 's' : '') + ' saved on this phone to your RentinPLK account?')) return;
    let ok = 0; for (const d of todo) { if (await push(d.id)) ok++; }
    say(ok + ' of ' + todo.length + ' deals shared.'); bar();
  }

  /* ---------- top bar: who is signed in, agent filter, upload, sign out ---------- */
  function bar(){
    let b = $('cloudBar');
    if (!b) { document.body.insertAdjacentHTML('beforeend', '<div id="cloudBar" class="noprint" style="position:fixed;left:12px;bottom:12px;z-index:9000;display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:8px 10px;background:#fff;border:1px solid #ebebeb;border-radius:14px;box-shadow:0 4px 16px rgba(0,0,0,.08);font-size:12px;font-family:Inter,-apple-system,Segoe UI,Helvetica,Arial,sans-serif;max-width:calc(100vw - 24px)"></div>'); b = $('cloudBar'); }
    if (!S.sess) { b.innerHTML = ''; b.style.display = 'none'; return; }
    b.style.display = 'flex';
    const m = map(), unsynced = localDeals().filter(d => d && d.id && !m[d.id]).length;
    let h = '<span style="color:#707070">' + esc(S.sess.email) + (S.admin ? ' · admin' : '') + '</span>';
    if (S.admin) {
      const agents = {}; S.rows.forEach(r => { agents[r.agent_id] = (r.data && r.data.agent && (r.data.agent.name || r.data.agent.email)) || agents[r.agent_id] || r.agent_id.slice(0, 8); });
      h += '<select id="cloudFilter" style="font-size:12px;padding:4px 8px;border-radius:8px;border:1px solid #dcdcdc"><option value="all">All agents</option>' +
        Object.keys(agents).map(a => '<option value="' + esc(a) + '"' + (S.filter === a ? ' selected' : '') + '>' + esc(agents[a]) + '</option>').join('') + '</select>';
    }
    if (unsynced) h += '<button id="cloudUp" type="button" style="font-size:12px;padding:4px 10px;border-radius:999px;border:1px solid #ff3856;background:#fff0f2;color:#c8102e;cursor:pointer">Share ' + unsynced + ' saved on this phone</button>';
    h += '<button id="cloudOut" type="button" style="font-size:12px;padding:4px 10px;border-radius:999px;border:1px solid #dcdcdc;background:#fff;cursor:pointer">Sign out</button>';
    b.innerHTML = h;
    if ($('cloudFilter')) $('cloudFilter').onchange = e => { S.filter = e.target.value; applyRows(); };
    if ($('cloudUp')) $('cloudUp').onclick = uploadLocal;
    $('cloudOut').onclick = () => { if (confirm('Sign out? Shared deals will be removed from this browser until you sign in again.')) signOut(false); };
  }

  /* ---------- start ---------- */
  async function fromRedirect(){
    const h = new URLSearchParams((location.hash || '').replace(/^#/, ''));
    const q = new URLSearchParams(location.search || '');
    const err = h.get('error_description') || q.get('error_description');
    if (err) { history.replaceState(null, '', location.pathname); return 'Google sign-in didn’t finish: ' + err.replace(/\+/g, ' '); }
    const at = h.get('access_token'), rt = h.get('refresh_token');
    if (!at || !rt) return '';
    history.replaceState(null, '', location.pathname);
    try {
      const r = await fetch(API + '/auth/v1/user', { headers: { apikey: KEY, Authorization: 'Bearer ' + at } });
      const u = await r.json().catch(() => ({}));
      if (!r.ok || !u.id) throw new Error((u.msg || u.message || u.error_description || 'no user') + ' (' + r.status + ')');
      S.sess = { tok: at, ref: rt, exp: Date.now() + (+h.get('expires_in') || 3600) * 1000, uid: u.id, email: u.email };
      jset(SK, S.sess); return '';
    } catch (e) { return 'Google sign-in didn’t finish: ' + e.message + '. Please try again.'; }
  }
  async function start(){
    const gmsg = await fromRedirect();
    if (gmsg) { gate(gmsg); return; }
    S.sess = jget(SK, null);
    if (!S.sess || !S.sess.ref) { gate(''); return; }
    try { await token(); await afterSignIn(); } catch (e) { gate('Please sign in again.'); }
  }
  window.RPLK_CLOUD = { pull, push, signOut, state: S };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => setTimeout(start, 50)); else setTimeout(start, 50);
})();
