import React, { useCallback, useEffect, useState } from 'react';

const TOKEN = 'quest_admin_token';

async function api(path, { method = 'GET', body } = {}) {
  const headers = {};
  if (body) headers['content-type'] = 'application/json';
  const t = sessionStorage.getItem(TOKEN);
  if (t) headers.authorization = 'Bearer ' + t;
  const r = await fetch('/api' + path, { method, headers, body: body && JSON.stringify(body) });
  if (r.status === 401 && path !== '/admin/auth/login') {
    sessionStorage.removeItem(TOKEN);
    location.reload();
  }
  const j = await r.json().catch(() => ({}));
  if (r.status >= 500) throw new Error('Quest could not complete the request. Check the backend and database.');
  if (!r.ok) throw new Error(j.error || j.message || 'Request failed (' + r.status + ')');
  return j;
}

const TYPES = {
  LINK_FLAG: 'Flagged link',
  TEXT_FLAG: 'Flagged text',
  LOGIN_ANOMALY: 'Login anomaly',
  TRANSFER_ANOMALY: 'Transfer anomaly',
  OPEN_ANYWAY_OVERRIDE: 'Opened anyway',
};
const PHISHING_TYPES = ['Email Phishing', 'Spear Phishing', 'Whaling', 'Clone Phishing', 'Smishing (SMS Phishing)', 'Vishing (Voice Phishing)', 'Website Phishing'];
const PHISHING_CODES = ['EMAIL_PHISHING', 'SPEAR_PHISHING', 'WHALING', 'CLONE_PHISHING', 'SMISHING', 'VISHING', 'WEBSITE_PHISHING'];
const words = (s) => { const t = String(s).toLowerCase().replace(/_/g, ' '); return t ? (t[0].toUpperCase() + t.slice(1)).replace(/\botp\b/i, 'OTP') : ''; };
const when = (ts) => new Date(ts).toLocaleString();
const phishingLabel = (e) => {
  const labels = { EMAIL_PHISHING: 'Email Phishing', SPEAR_PHISHING: 'Spear Phishing', WHALING: 'Whaling', CLONE_PHISHING: 'Clone Phishing', SMISHING: 'Smishing (SMS Phishing)', VISHING: 'Vishing (Voice Phishing)', WEBSITE_PHISHING: 'Website Phishing' };
  return e.attackType || labels[e.payload?.attackType] || (e.type === 'LINK_FLAG' ? 'Website Phishing' : e.type === 'TEXT_FLAG' ? 'Unclassified' : '—');
};

function summary(e) {
  const p = e.payload || {};
  switch (e.type) {
    case 'LINK_FLAG': return p.url;
    case 'TEXT_FLAG': return words(p.category || 'unknown') + ' (text withheld)';
    case 'LOGIN_ANOMALY': return (p.signals || []).map(words).join(', ');
    case 'TRANSFER_ANOMALY': return (p.signals || []).map(words).join(', ') + ' - ' + p.count + ' files';
    default: return 'User opened a flagged message anyway';
  }
}

function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a'); a.href = url; a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function csvCell(value) {
  const text = String(value ?? '');
  const safe = /^(?:\s*[=+\-@]|[\t\r\n])/.test(text) ? `'${text}` : text;
  return '"' + safe.replaceAll('"', '""') + '"';
}

function Dashboard() {
  const [stats, setStats] = useState(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const load = () => { setErr(''); api('/admin/phishing-stats').then(setStats).catch((e) => setErr(e.message)); };
  useEffect(load, []);
  const exportReport = async (format) => {
    setBusy(true); setErr('');
    try {
      const report = await api('/admin/phishing-report');
      const stamp = new Date().toISOString().slice(0, 10);
      if (format === 'json') download(`quest-phishing-report-${stamp}.json`, JSON.stringify(report, null, 2), 'application/json');
      else {
        const columns = ['eventId', 'ts', 'attackType', 'type', 'affectedUsername', 'relatedUsername', 'riskScore', 'detectorVersion', 'conversationId', 'payload'];
        const lines = [columns.map(csvCell).join(','), ...report.events.map((e) => columns.map((key) => csvCell(key === 'payload' ? JSON.stringify(e.payload || {}) : e[key])).join(','))];
        download(`quest-phishing-report-${stamp}.csv`, lines.join('\r\n'), 'text/csv;charset=utf-8');
      }
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };
  if (!stats) return <section><h2>Phishing overview</h2>{err ? <><p className="err" role="alert">{err}</p><button onClick={load}>Try again</button></> : <p className="muted">Loading report data…</p>}</section>;
  const max = Math.max(1, ...Object.values(stats.counts));
  return <section className="dashboard">
    <div className="dash-head"><div><p className="eyebrow">THREAT INTELLIGENCE</p><h2>Phishing overview</h2><p className="muted">Detection reports from Quest devices and conversations.</p></div>
      <div className="export-actions"><button className="primary" onClick={() => exportReport('csv')} disabled={busy}>↓ &nbsp; Export authority report</button><button onClick={() => exportReport('json')} disabled={busy}>JSON</button><button onClick={load} aria-label="Refresh dashboard">↻</button></div></div>
    {err && <p className="err" role="alert">{err}</p>}
    <div className="stat-cards"><article><span>Total phishing reports</span><strong>{stats.totalReports}</strong></article><article><span>Attack types detected</span><strong>{stats.detectedTypes} / {PHISHING_TYPES.length}</strong></article><article><span>Classified reports</span><strong>{stats.classifiedReports}</strong></article><article><span>Unclassified reports</span><strong>{stats.unclassifiedReports}</strong></article></div>
    <div className="panel"><div className="panel-title"><div><h3>Detections by attack type</h3><p className="muted">Counts are based on recorded detections.</p></div></div>
      <div className="type-counts">{PHISHING_TYPES.map((name) => <div className="type-row" key={name}><span>{name}</span><div className="track"><i style={{ width: `${(stats.counts[name] / max) * 100}%` }} /></div><b>{stats.counts[name] || 0}</b></div>)}</div>
    </div>
    <div className="panel recent-panel"><div className="panel-title"><div><h3>Recent phishing reports</h3><p className="muted">Latest detections, timestamps, and suspicious URLs.</p></div></div>
      <div className="table-scroll"><table><thead><tr><th>Detected</th><th>Attack type</th><th>Suspicious URL / evidence</th><th>Account</th><th>Risk</th></tr></thead><tbody>
        {stats.recent.map((event) => <tr key={event.eventId}><td className="time-cell">{when(event.ts)}</td><td><span className="type-pill">{phishingLabel(event)}</span></td><td className="wrap">{event.payload?.url || `${words(event.payload?.category || 'text alert')} · message content protected`}</td><td>{event.affectedUsername || 'Unknown'}</td><td><span className="risk-value">{event.riskScore == null ? '—' : `${Math.round(event.riskScore * 100)}%`}</span></td></tr>)}
        {!stats.recent.length && <tr><td colSpan="5" className="empty-cell">No phishing reports yet. Reports appear here when a device detects a suspicious link or text.</td></tr>}
      </tbody></table></div>
    </div>
    <div className="panel report-note"><h3>Cyber crime reporting</h3><p>Generate an authenticated, timestamped report for investigation or awareness work. Exports include detection timestamps, event IDs, attack classification, suspicious URLs, usernames, detector versions, risk scores, and report payloads. Export actions are recorded in the admin audit log.</p><p className="muted">Quest prepares the report for secure handoff; it does not transmit data to a department automatically.</p></div>
  </section>;
}

function Login({ onDone }) {
  const [u, setU] = useState('admin');
  const [p, setP] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const go = async (ev) => {
    ev.preventDefault();
    if (busy) return;
    setBusy(true); setErr('');
    try {
      const r = await api('/admin/auth/login', { method: 'POST', body: { username: u.trim(), password: p } });
      sessionStorage.setItem(TOKEN, r.accessToken);
      onDone();
    } catch (e) { setErr(e.message === 'invalid_credentials' ? 'Wrong username or password.' : e.message); }
    finally { setBusy(false); }
  };
  return (
    <form className="login" onSubmit={go}>
      <h1>Quest admin</h1>
      <p className="muted">Use the administrator account created for this security console.</p>
      <label>Username<input value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" required autoFocus /></label>
      <label>Password<input type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" required /></label>
      {err && <p className="err" role="alert">{err}</p>}
      <button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    </form>
  );
}

function Detail({ id, onOpen, onClose, onClassified }) {
  const [d, setD] = useState(null);
  const [attackType, setAttackType] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  useEffect(() => {
    setD(null); setSaveError('');
    api('/admin/events/' + id).then((value) => {
      setD(value);
      setAttackType(value.event.payload?.attackType || (value.event.type === 'LINK_FLAG' ? 'WEBSITE_PHISHING' : ''));
    }).catch(() => setD({ error: true }));
  }, [id]);
  if (!d) return <aside className="detail"><p>Loading…</p></aside>;
  if (d.error) return <aside className="detail"><p className="err">Could not load this event.</p></aside>;
  const e = d.event;
  const saveClassification = async () => {
    setSaving(true); setSaveError('');
    try {
      await api(`/admin/events/${id}/attack-type`, { method: 'PATCH', body: { attackType: attackType || null } });
      const refreshed = await api('/admin/events/' + id);
      setD(refreshed);
      setAttackType(refreshed.event.payload?.attackType || '');
      onClassified();
    } catch (error) { setSaveError(error.message); } finally { setSaving(false); }
  };
  return (
    <aside className="detail">
      <button className="link" onClick={onClose}>Close</button>
      <h2>{TYPES[e.type]}</h2>
      <p className="muted">{when(e.ts)}</p>
      {(e.type === 'LINK_FLAG' || e.type === 'TEXT_FLAG') && <div className="classify">
        <label htmlFor="phishing-classification">Reviewed phishing classification</label>
        <select id="phishing-classification" value={attackType} onChange={(event) => setAttackType(event.target.value)}>
          {e.type === 'TEXT_FLAG' && <option value="">Unclassified</option>}
          {PHISHING_TYPES.map((label, index) => <option key={label} value={PHISHING_CODES[index]}>{label}</option>)}
        </select>
        <button onClick={saveClassification} disabled={saving}>{saving ? 'Saving…' : 'Save classification'}</button>
        {saveError && <p className="err" role="alert">{saveError}</p>}
      </div>}
      <dl>
        <dt>User</dt><dd>{e.affectedUsername || 'unknown'}</dd>
        <dt>Risk score</dt><dd>{e.riskScore ?? 'n/a'}</dd>
        <dt>Detector</dt><dd>{e.detectorVersion || 'n/a'}</dd>
        {Object.entries(e.payload || {}).map(([k, v]) => (
          <React.Fragment key={k}><dt>{words(k)}</dt><dd className="wrap">{Array.isArray(v) ? v.map(words).join(', ') : String(v)}</dd></React.Fragment>
        ))}
      </dl>
      {e.type === 'TEXT_FLAG' && <p className="note">Message text never leaves the recipient's device. Only the category is reported.</p>}
      <h3>Activity trail</h3>
      <ol className="trail">
        {d.trail.map((t) => (
          <li key={t.eventId} className={t.eventId === id ? 'now' : ''}>
            <button className="link" onClick={() => onOpen(t.eventId)}>{TYPES[t.type]}</button>
            <span className="muted"> {when(t.ts)}</span>
            <div className="wrap">{summary(t)}</div>
          </li>
        ))}
      </ol>
    </aside>
  );
}

function Events() {
  const [rows, setRows] = useState([]);
  const [type, setType] = useState('');
  const [user, setUser] = useState('');
  const [sel, setSel] = useState(null);
  const [err, setErr] = useState('');
  const [more, setMore] = useState(false);
  const qs = (before) => new URLSearchParams({ limit: 50, ...(type && { type }), ...(user && { username: user }), ...(before && { before }) });
  const load = useCallback(() => {
    setErr('');
    api('/admin/events?' + qs()).then((r) => { setRows(r); setMore(r.length === 50); }).catch((e) => setErr(e.message));
  }, [type, user]);
  useEffect(load, [load]);
  const older = () => api('/admin/events?' + qs(new Date(rows[rows.length - 1].ts).toISOString()))
    .then((r) => { setRows([...rows, ...r]); setMore(r.length === 50); }).catch((e) => setErr(e.message));
  return (
    <div className={sel ? 'split' : ''}>
      <section>
        <div className="bar">
          <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Event type">
            <option value="">All event types</option>
            {Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <input placeholder="Filter by username" value={user} onChange={(e) => setUser(e.target.value.trim())} />
          <button onClick={load}>Refresh</button>
        </div>
        {err && <p className="err" role="alert">{err}</p>}
        <div className="table-scroll"><table>
          <thead><tr><th>Time</th><th>Event</th><th>Phishing type</th><th>User</th><th>What happened</th></tr></thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.eventId} className={'t-' + e.type + (e.eventId === sel ? ' picked' : '')} onClick={() => setSel(e.eventId)} tabIndex={0}
                  onKeyDown={(k) => k.key === 'Enter' && setSel(e.eventId)}>
                <td>{when(e.ts)}</td><td><span className="chip">{TYPES[e.type]}</span></td><td>{phishingLabel(e)}</td>
                <td>{e.affectedUsername || '-'}</td><td className="wrap">{summary(e)}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
        {!rows.length && !err && <p className="muted">No events match. Send a flagged message or change the filters.</p>}
        {more && <button onClick={older}>Load older events</button>}
      </section>
      {sel && <Detail id={sel} onOpen={setSel} onClose={() => setSel(null)} onClassified={load} />}
    </div>
  );
}

function Allowlist() {
  const [rows, setRows] = useState([]);
  const [domain, setDomain] = useState('');
  const [note, setNote] = useState('');
  const [err, setErr] = useState('');
  const load = () => api('/admin/allowlist').then(setRows).catch((e) => setErr(e.message));
  useEffect(() => { load(); }, []);
  const add = async (ev) => {
    ev.preventDefault(); setErr('');
    try { await api('/admin/allowlist', { method: 'POST', body: { domain: domain.trim(), note: note || undefined } }); setDomain(''); setNote(''); load(); }
    catch (e) { setErr(e.message === 'already_exists' ? 'That domain is already on the list.' : e.message === 'bad_request' ? 'Enter a valid domain such as example.com.' : e.message); }
  };
  const del = async (r) => {
    if (!confirm('Remove ' + r.domain + '? Its links will be scanned again.')) return;
    setErr('');
    try { await api('/admin/allowlist/' + r.id, { method: 'DELETE' }); load(); }
    catch (e) { setErr(e.message); }
  };
  return (
    <section>
      <p className="note">Domains here skip all scam checks for every user. Each change is recorded in the audit log.</p>
      <form className="bar" onSubmit={add}>
        <input placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} required />
        <input placeholder="Reason (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
        <button className="primary">Add domain</button>
      </form>
      {err && <p className="err" role="alert">{err}</p>}
      <div className="table-scroll"><table>
        <thead><tr><th>Domain</th><th>Reason</th><th>Added by</th><th>Added</th><th></th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.id}><td>{r.domain}</td><td>{r.note || '-'}</td><td>{r.addedBy || '-'}</td><td>{when(r.addedAt)}</td>
            <td><button className="link danger" onClick={() => del(r)}>Remove</button></td></tr>
        ))}</tbody>
      </table></div>
      {!rows.length && <p className="muted">No domains are allowlisted.</p>}
    </section>
  );
}

function Audit() {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState('');
  useEffect(() => { api('/admin/audit?limit=200').then(setRows).catch((e) => setError(e.message)); }, []);
  return (
    <section>
      {error && <p className="err" role="alert">{error}</p>}
      <div className="table-scroll"><table>
        <thead><tr><th>Time</th><th>Admin</th><th>Action</th><th>Details</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.id}><td>{when(r.createdAt)}</td><td>{r.admin || '-'}</td><td>{words(r.action)}</td>
            <td className="wrap">{Object.entries(r.detail || {}).map(([k, v]) => k + ': ' + v).join(', ') || '-'}</td></tr>
        ))}</tbody>
      </table></div>
    </section>
  );
}

export default function App() {
  const [authed, setAuthed] = useState(!!sessionStorage.getItem(TOKEN));
  const [tab, setTab] = useState('dashboard');
  if (!authed) return <Login onDone={() => setAuthed(true)} />;
  const out = () => { sessionStorage.removeItem(TOKEN); setAuthed(false); };
  return (
    <div className="app">
      <nav>
        <div className="brand"><div className="brand-mark">Q</div><div><h1>Quest</h1><span>SECURITY CONSOLE</span></div></div>
        {[['dashboard', 'Overview'], ['events', 'Security events'], ['allowlist', 'Allowlist'], ['audit', 'Audit log']].map(([k, v]) => (
          <button key={k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}><span className="nav-icon">{{dashboard:'◫',events:'⌁',allowlist:'✓',audit:'≡'}[k]}</span>{v}</button>
        ))}
        <div className="nav-foot"><span className="admin-dot"/><div><strong>Administrator</strong><small>Secure session</small></div><button className="out" onClick={out} aria-label="Sign out">↗</button></div>
      </nav>
      <main>
        {tab === 'dashboard' && <Dashboard />}
        {tab === 'events' && <Events />}
        {tab === 'allowlist' && <Allowlist />}
        {tab === 'audit' && <Audit />}
      </main>
    </div>
  );
}
