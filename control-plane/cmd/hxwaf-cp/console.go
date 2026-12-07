package main

const controlPlaneConsoleHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HXWAF Control Plane v0.5</title>
<style>
  :root { color-scheme: dark light; --bg: #0f172a; --card: #1e293b; --bd: #334155; --fg: #e2e8f0; --muted: #94a3b8; --acc: #38bdf8; --ok: #22c55e; --err: #ef4444; }
  body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1024px; margin: 0 auto; display: grid; gap: 16px; }
  h1 { margin: 0 0 4px; font-size: 20px; }
  h2 { margin: 0 0 10px; font-size: 15px; color: var(--acc); }
  .sub { color: var(--muted); font-size: 13px; margin: 0; }
  .card { background: var(--card); border: 1px solid var(--bd); border-radius: 10px; padding: 16px; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  input, button { font: inherit; font-size: 13px; border-radius: 6px; padding: 7px 10px; border: 1px solid var(--bd); background: #0b1220; color: var(--fg); }
  button { background: #0284c7; border-color: #0284c7; color: #fff; cursor: pointer; font-weight: 500; }
  button.sec { background: #334155; border-color: #475569; }
  button.warn { background: #dc2626; border-color: #dc2626; }
  pre { background: #0b1220; border: 1px solid var(--bd); border-radius: 8px; padding: 12px; overflow: auto; font-size: 12px; max-height: 280px; margin: 10px 0 0; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; background: #14532d; color: #86efac; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #bae6fd; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="row" style="justify-content: space-between;">
      <div>
        <h1>HXWAF Control Plane v0.5</h1>
        <p class="sub">Go stdlib HTTP + Ed25519 Signed Bundles + 4-Eyes Publish + ACA Rollout + Scheme-C Async Counters</p>
      </div>
      <span id="live-pill" class="pill">Checking /livez...</span>
    </div>
    <pre id="pub-out">Loading public status...</pre>
  </div>

  <div class="card">
    <h2>管理鉴权与只读查询（Bearer Token）</h2>
    <div class="row">
      <input id="token" type="password" placeholder="输入 Bearer Token（如 dev-admin-token）" style="min-width: 280px; flex: 1;">
      <button onclick="queryAuth('/api/v1/versions')">版本历史 /versions</button>
      <button onclick="queryAuth('/api/v1/counter-rules')">全局计数规则</button>
      <button onclick="queryAuth('/api/v1/rollouts/current')">当前发布 Rollout</button>
      <button class="sec" onclick="queryAuth('/api/v1/audit')">审计日志 /audit</button>
    </div>
    <pre id="auth-out">输入 Bearer Token 后点击上方按钮查询受保护接口。</pre>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>紧急封禁 / 解封（Emergency Ban / Unban）</h2>
      <div class="row" style="margin-bottom: 8px;">
        <input id="ban-cidr" type="text" placeholder="IP 或 CIDR，如 203.0.113.200" style="flex: 1;">
        <input id="ban-ttl" type="number" value="120" min="1" max="604800" style="width: 90px;" title="TTL seconds">
      </div>
      <div class="row">
        <input id="ban-reason" type="text" placeholder="原因（可选）" style="flex: 1;">
        <button class="warn" onclick="emergencyOp('ban')">封禁 Ban</button>
        <button class="sec" onclick="emergencyOp('unban')">解封 Unban</button>
      </div>
      <pre id="ban-out">等待操作...</pre>
    </div>

    <div class="card">
      <h2>可用 REST 接口索引</h2>
      <pre id="ep-list">GET  /livez
GET  /api/v1/pubkey
GET  /api/v1/dataplane/bundles/latest
GET  /api/v1/dataplane/emergency
GET  /api/v1/dataplane/emergency/delta?since=0
POST /api/v1/dataplane/counters/report
GET  /api/v1/versions
POST /api/v1/drafts
GET  /api/v1/counter-rules
POST /api/v1/counter-rules
GET  /api/v1/rollouts/current
POST /api/v1/emergency/ban
POST /api/v1/emergency/unban
GET  /api/v1/audit</pre>
    </div>
  </div>
</div>

<script>
async function fetchJSON(url, opts) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = text;
  try { data = JSON.parse(text); } catch (_) {}
  return { status: res.status, data };
}

async function refreshPublic() {
  try {
    const [livez, pubkey, emerg] = await Promise.all([
      fetchJSON('/livez'),
      fetchJSON('/api/v1/pubkey'),
      fetchJSON('/api/v1/dataplane/emergency')
    ]);
    const pill = document.getElementById('live-pill');
    pill.textContent = livez.status === 200 ? 'LIVE (200 OK)' : 'STATUS ' + livez.status;
    document.getElementById('pub-out').textContent = JSON.stringify({
      livez: livez.data,
      pubkey: pubkey.data,
      emergency_list: emerg.data
    }, null, 2);
  } catch (err) {
    document.getElementById('pub-out').textContent = 'Error: ' + String(err);
  }
}

async function queryAuth(path) {
  const tok = document.getElementById('token').value.trim();
  const out = document.getElementById('auth-out');
  if (!tok) { out.textContent = '请先输入 Bearer Token'; return; }
  const r = await fetchJSON(path, { headers: { 'Authorization': 'Bearer ' + tok } });
  out.textContent = 'HTTP ' + r.status + '\n' + JSON.stringify(r.data, null, 2);
}

async function emergencyOp(kind) {
  const tok = document.getElementById('token').value.trim();
  const cidr = document.getElementById('ban-cidr').value.trim();
  const ttl = parseInt(document.getElementById('ban-ttl').value || '120', 10);
  const reason = document.getElementById('ban-reason').value.trim() || 'console-manual';
  const out = document.getElementById('ban-out');
  if (!tok) { out.textContent = '请先输入上方 Bearer Token'; return; }
  if (!cidr) { out.textContent = '请输入 IP 或 CIDR'; return; }
  const body = kind === 'ban' ? { cidr, ttl_seconds: ttl, reason } : { cidr };
  const r = await fetchJSON('/api/v1/emergency/' + kind, {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  out.textContent = 'HTTP ' + r.status + '\n' + JSON.stringify(r.data, null, 2);
  refreshPublic();
}

refreshPublic();
</script>
</body>
</html>
`
