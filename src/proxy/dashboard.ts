/** Minimal approval dashboard. No build step, no dependencies. */
export const DASHBOARD_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>mcp-interlock</title>
<style>
:root{--bg:#f7f7f5;--fg:#1d1d1b;--muted:#6b6b66;--card:#fff;--line:#e4e3de;--allow:#2f7d4f;--hold:#b26b00;--block:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecebe6;--muted:#9a9a93;--card:#1f1f1d;--line:#33332f}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;gap:12px;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line)}
h1{font-size:17px;margin:0}h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:22px 0 10px}
main{max-width:980px;margin:0 auto;padding:0 18px 40px}
input{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);width:220px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:12px}
.row{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:baseline}.tool{font-family:ui-monospace,Menlo,monospace;font-weight:600}
.muted{color:var(--muted)}.num{font-variant-numeric:tabular-nums}
ul{margin:8px 0 0;padding-left:18px}li{margin:2px 0}
pre{background:var(--bg);border-radius:8px;padding:8px 10px;overflow:auto;font-size:12.5px;margin:10px 0 0}
button{font:inherit;font-weight:600;border:0;border-radius:8px;padding:8px 16px;cursor:pointer;color:#fff}
.approve{background:var(--allow)}.deny{background:var(--block)}.actions{display:flex;gap:8px;margin-top:12px}
table{width:100%;border-collapse:collapse;font-size:13.5px}td,th{padding:7px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
.pill{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;color:#fff}
.executed,.replayed,.joined{background:var(--allow)}.held{background:var(--hold)}.blocked,.denied,.unauthorized,.rate_limited,.error,.unknown_tool{background:var(--block)}
.empty{padding:18px;text-align:center}
.t-ok{background:var(--allow)}.t-warn{background:var(--hold)}.t-bad{background:var(--block)}.t-info{background:var(--muted)}
.item{padding:10px 0;border-bottom:1px solid var(--line)}.item:last-child{border-bottom:0}.item ul{margin-top:4px}
</style></head><body>
<header><h1>mcp-interlock</h1><input id="token" type="password" placeholder="admin token (if set)"></header>
<main>
<h2>Waiting for you</h2><div id="pending"><div class="card empty muted">Loading…</div></div>
<div id="plugins"></div>
<h2>Recent calls</h2><div class="card" style="padding:4px 10px;overflow-x:auto"><table><thead><tr><th>Outcome</th><th>Tool</th><th class="num">Risk</th><th class="num">Conf.</th><th>Why</th></tr></thead><tbody id="calls"></tbody></table></div>
</main>
<script>
var tokenEl=document.getElementById('token');
try{tokenEl.value=localStorage.getItem('interlockToken')||''}catch(e){}
tokenEl.addEventListener('change',function(){try{localStorage.setItem('interlockToken',tokenEl.value)}catch(e){};refresh()});
function api(path,opts){opts=opts||{};opts.headers=opts.headers||{};if(tokenEl.value)opts.headers.authorization='Bearer '+tokenEl.value;if(opts.body)opts.headers['content-type']='application/json';return fetch('/admin/api/'+path,opts).then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function decide(id,action){var note=action==='deny'?prompt('Note for the agent (optional)')||'':'';api('approvals/'+id+'/'+action,{method:'POST',body:JSON.stringify({by:'dashboard',note:note})}).then(refresh).catch(function(e){alert('Failed: '+e.message)})}
function renderPending(list){var el=document.getElementById('pending');if(!list.length){el.innerHTML='<div class="card empty muted">Nothing is waiting.</div>';return}
el.innerHTML=list.map(function(a){return '<div class="card" id="'+esc(a.id)+'"><div class="row"><span class="tool">'+esc(a.tool)+'</span><span class="muted">'+esc(a.principal)+'</span><span class="num">risk '+a.risk.toFixed(2)+' · confidence '+a.confidence.toFixed(2)+'</span><span class="muted">'+esc(a.id)+'</span></div><ul>'+a.reasons.slice(0,6).map(function(r){return '<li>'+esc(r)+'</li>'}).join('')+'</ul><pre>'+esc(JSON.stringify(a.args,null,2))+'</pre><div class="actions"><button class="approve" onclick="decide(\\''+a.id+'\\',\\'approve\\')">Approve</button><button class="deny" onclick="decide(\\''+a.id+'\\',\\'deny\\')">Deny</button></div></div>'}).join('')}
function renderCalls(list){document.getElementById('calls').innerHTML=list.map(function(c){var why=(c.signals||[]).map(function(s){return s.id}).join(', ')||c.note||'';return '<tr><td><span class="pill '+esc(c.outcome)+'">'+esc(c.outcome)+'</span></td><td class="tool">'+esc(c.tool)+'</td><td class="num">'+(c.risk!=null?c.risk.toFixed(2):'')+'</td><td class="num">'+(c.confidence!=null?c.confidence.toFixed(2):'')+'</td><td class="muted">'+esc(why)+'</td></tr>'}).join('')}
function renderPlugins(list){document.getElementById('plugins').innerHTML=list.filter(function(p){return p.panel}).map(function(p){var pn=p.panel;return '<h2>'+esc(pn.title)+'</h2><div class="card">'+(pn.summary?'<div class="muted">'+esc(pn.summary)+'</div>':'')+(pn.items.length?pn.items.map(function(it){return '<div class="item"><div class="row"><span class="pill t-'+esc(it.tone||'info')+'">'+esc(it.status||'')+'</span><strong>'+esc(it.title)+'</strong><span class="muted">'+esc(it.id)+'</span></div>'+((it.lines||[]).length?'<ul>'+it.lines.map(function(l){return '<li>'+esc(l)+'</li>'}).join('')+'</ul>':'')+'</div>'}).join(''):'<div class="empty muted">Nothing yet.</div>')+'</div>'}).join('')}
function refresh(){api('approvals?status=pending').then(function(r){renderPending(r.approvals)}).catch(function(e){document.getElementById('pending').innerHTML='<div class="card empty muted">Can\\'t load ('+e.message+'). Check the token.</div>'});api('calls?limit=40').then(function(r){renderCalls(r.calls)}).catch(function(){});api('plugins').then(function(r){renderPlugins(r.plugins)}).catch(function(){})}
refresh();setInterval(refresh,2000);
</script></body></html>`;
