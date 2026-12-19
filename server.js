const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 4000;
const DB_PATH = path.join(__dirname, 'cloud_db.json');
const TOKEN_SECRET = process.env.TOKEN_SECRET || 'farhan-olms-cloud-secret-2026';

function hashPassword(pwd, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pwd), salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(pwd, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, orig] = stored.split(':');
  const test = crypto.scryptSync(String(pwd), salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(orig, 'hex'), Buffer.from(test, 'hex'));
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 86400 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  if (sig !== expected) return null;
  try {
    const obj = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (obj.exp < Date.now()) return null;
    return obj;
  } catch { return null; }
}

function loadDb() {
  if (fs.existsSync(DB_PATH)) {
    try { return JSON.parse(fs.readFileSync(DB_PATH, 'utf8')); } catch {}
  }
  const initDb = {
    factories: [
      {
        id: 'lajpal-01',
        name: 'Lajpal Weaving',
        apiKey: 'FE-LAJPAL-2026',
        active: true,
        lastSeen: 0,
        liveSnapshot: null,
        history: []
      }
    ],
    users: [
      {
        id: 'u-super',
        username: 'admin',
        passwordHash: hashPassword(process.env.ADMIN_PASS || 'farhan7877'),
        role: 'super_admin',
        factoryId: null,
        active: true
      },
      {
        id: 'u-lajpal',
        username: 'lajpal',
        passwordHash: hashPassword('123456'),
        role: 'factory_admin',
        factoryId: 'lajpal-01',
        active: true
      }
    ]
  };
  saveDb(initDb);
  return initDb;
}

function saveDb(d) {
  const tmp = DB_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2), 'utf8');
  fs.renameSync(tmp, DB_PATH);
}

let db = loadDb();

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > 2 * 1024 * 1024) { reject(new Error('Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Factory-Id, X-Api-Key',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendHtml(res, html) {
  const body = Buffer.from(html, 'utf8');
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': body.length });
  res.end(body);
}

function getAuthUser(req) {
  const h = req.headers['authorization'] || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const payload = verifyToken(token);
  if (!payload) return null;
  const user = db.users.find(u => u.id === payload.uid && u.active);
  return user || null;
}

const ADMIN_HTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Farhan Electronics — OLMS Cloud Super Admin</title>
<style>
*{box-sizing:border-box;font-family:Segoe UI,Roboto,sans-serif;margin:0;padding:0}
body{background:#0f172a;color:#f8fafc;padding:16px}
.wrap{max-width:1100px;margin:0 auto}
.top{display:flex;justify-content:space-between;align-items:center;padding-bottom:14px;border-bottom:1px solid #334155;margin-bottom:18px}
.top h1{font-size:20px;color:#38bdf8}.badge{background:#059669;padding:4px 10px;border-radius:6px;font-size:12px;font-weight:700}
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px}
.card h2{font-size:15px;color:#facc15;margin-bottom:10px}
input,select,button{padding:9px 12px;border-radius:6px;border:1px solid #475569;font-size:13px}
input,select{background:#0f172a;color:#fff;margin-right:8px;margin-bottom:8px}
button{background:#0284c7;color:#fff;border:none;font-weight:700;cursor:pointer}
button.green{background:#059669}button.red{background:#dc2626}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
th,td{padding:8px 10px;border-bottom:1px solid #334155;text-align:left}
th{color:#94a3b8;font-size:11px;text-transform:uppercase}
.pill{padding:2px 8px;border-radius:12px;font-size:11px;font-weight:700}
.on{background:#14532d;color:#4ade80}.off{background:#7f1d1d;color:#fca5a5}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div><h1>FARHAN ELECTRONICS — OLMS CLOUD SUPER ADMIN</h1><small style="color:#94a3b8">Multi-Factory License &amp; Mobile App Controller</small></div>
    <button id="btnOut" style="display:none" class="red" onclick="logout()">Logout</button>
  </div>
  <div id="loginBox" class="card" style="max-width:380px;margin:60px auto">
    <h2>Super Admin Login</h2>
    <input id="lu" placeholder="Username" value="admin" style="width:100%"><br>
    <input id="lp" type="password" placeholder="Password" style="width:100%"><br>
    <button class="green" style="width:100%" onclick="doLogin()">Sign In</button>
    <div id="lerr" style="color:#f87171;margin-top:8px;font-size:12px"></div>
  </div>
  <div id="panel" style="display:none">
    <div class="card">
      <h2>Add New Factory</h2>
      <input id="fn" placeholder="Factory Name (e.g. Al-Noor Weaving)">
      <input id="fid" placeholder="Factory ID (e.g. alnoor-02)">
      <button class="green" onclick="addFactory()">+ Create Factory &amp; API Key</button>
    </div>
    <div class="card">
      <h2>Factories (Live Status &amp; License Control)</h2>
      <table><thead><tr><th>Factory</th><th>ID</th><th>API Key</th><th>PC Status</th><th>Mobiles</th><th>License</th><th>Action</th></tr></thead><tbody id="fBody"></tbody></table>
    </div>
    <div id="cfgBox" class="card" style="display:none;border:2px solid #0284c7">
      <h2 id="cfgTitle">Remote PC Settings</h2>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px">
        <div><small>Mill Name</small><input id="cMill"></div>
        <div><small>Module COM Port</small><input id="cCom"></div>
        <div><small>Baud Rate</small><input id="cBaud"></div>
        <div><small>Poll (ms)</small><input id="cPoll"></div>
        <div><small>Module Addrs</small><input id="cAddrs"></div>
        <div><small>Disp 1 COM</small><input id="cD1Com"></div>
        <div><small>Disp 1 Format</small><input id="cD1Fmt"></div>
        <div><small>Disp 2 COM</small><input id="cD2Com"></div>
        <div><small>Disp 2 Format</small><input id="cD2Fmt"></div>
        <div><small>Switch Sec</small><input id="cSwSec"></div>
        <div><small>Shift 1 Start</small><input id="cS1"></div>
        <div><small>Shift 2 Start</small><input id="cS2"></div>
        <div><small>Shift 3 Start</small><input id="cS3"></div>
        <div><small>Shed 1 Looms</small><input id="cSh1"></div>
        <div><small>Shed 2 Looms</small><input id="cSh2"></div>
      </div>
      <div style="margin-top:8px;display:flex;gap:8px">
        <button class="green" onclick="saveRemoteCfg()">Save &amp; Send to Factory PC</button>
        <button class="red" onclick="cfgBox.style.display='none'">Close</button>
      </div>
      <div id="cfgMsg" style="margin-top:6px;font-size:12px;font-weight:700;color:#059669"></div>
    </div>
    <div class="card">
      <h2>Add Factory User / Mobile Login</h2>
      <input id="un" placeholder="Username (e.g. alnoor)">
      <input id="up" placeholder="Password">
      <select id="uf"></select>
      <button class="green" onclick="addUser()">+ Create Mobile Login</button>
      <table><thead><tr><th>Username</th><th>Factory</th><th>Mobile Live</th><th>Status</th><th>Action</th></tr></thead><tbody id="uBody"></tbody></table>
    </div>
    <div class="card">
      <h2>Connected Mobiles (Har Mobile Alag Control)</h2>
      <table><thead><tr><th>Mobile / Device</th><th>User</th><th>Factory</th><th>Live</th><th>Access</th><th>Action</th></tr></thead><tbody id="dBody"></tbody></table>
    </div>
  </div>
</div>
<script>
let tok = localStorage.getItem('fe_adm_tok') || '';
function api(p, body){
  const opt = { headers:{ 'Authorization':'Bearer '+tok, 'Content-Type':'application/json' } };
  if(body){ opt.method='POST'; opt.body=JSON.stringify(body); }
  return fetch(p, opt).then(r=>r.json());
}
function doLogin(){
  fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:lu.value,password:lp.value})})
  .then(r=>r.json()).then(d=>{
    if(d.token && d.role==='super_admin'){ tok=d.token; localStorage.setItem('fe_adm_tok',tok); showPanel(); }
    else lerr.textContent = d.error || 'Super admin access required';
  });
}
function logout(){ localStorage.removeItem('fe_adm_tok'); location.reload(); }
let admTimer = null, lastOverview = null, curCfgFid = '';
function showPanel(){ loginBox.style.display='none'; panel.style.display='block'; btnOut.style.display='inline-block'; loadAll(); if(!admTimer) admTimer=setInterval(loadAll, 5000); }
function loadAll(){
  api('/api/admin/overview').then(d=>{
    if(d.error){ logout(); return; }
    lastOverview = d;
    fBody.innerHTML = d.factories.map(f=>'<tr><td><b>'+f.name+'</b></td><td><code>'+f.id+'</code></td><td><code>'+f.apiKey+'</code></td><td><span class="pill '+(f.online?'on':'off')+'">'+(f.online?'ONLINE':'OFFLINE')+'</span></td><td><b>'+(f.onlineMobiles||0)+'</b> online</td><td><span class="pill '+(f.active?'on':'off')+'">'+(f.active?'ACTIVE':'PAUSED')+'</span></td><td><button class="blue" style="margin-right:4px" onclick="openCfg(\\''+f.id+'\\')">Settings</button><button class="blue" style="margin-right:4px" onclick="editF(\\''+f.id+'\\',\\''+f.name.replace(/'/g,'')+'\\')">Edit</button><button class="'+(f.active?'red':'green')+'" onclick="togF(\\''+f.id+'\\')">'+(f.active?'Pause':'Activate')+'</button></td></tr>').join('');
    if(!uf.dataset.loaded){ uf.innerHTML = d.factories.map(f=>'<option value="'+f.id+'">'+f.name+' ('+f.id+')</option>').join(''); uf.dataset.loaded='1'; }
    uBody.innerHTML = d.users.filter(u=>u.role!=='super_admin').map(u=>'<tr><td><b>'+u.username+'</b></td><td>'+u.factoryId+'</td><td><span class="pill '+(u.mobileOnline?'on':'off')+'">'+(u.mobileOnline?'ONLINE':'Offline')+'</span></td><td><span class="pill '+(u.active?'on':'off')+'">'+(u.active?'ACTIVE':'DISABLED')+'</span></td><td><button class="blue" style="margin-right:4px" onclick="chgPass(\\''+u.id+'\\',\\''+u.username+'\\')">Pass</button><button class="'+(u.active?'red':'green')+'" onclick="togU(\\''+u.id+'\\')">'+(u.active?'Disable':'Enable')+'</button></td></tr>').join('');
    dBody.innerHTML = (d.devices||[]).length ? d.devices.map(m=>'<tr><td><b>'+m.label+'</b><br><code style="font-size:10px">'+m.sid+'</code></td><td>'+m.username+'</td><td>'+m.factoryId+'</td><td><span class="pill '+(m.online?'on':'off')+'">'+(m.online?'ONLINE':'Offline')+'</span></td><td><span class="pill '+(m.blocked?'off':'on')+'">'+(m.blocked?'PAUSED':'ALLOWED')+'</span></td><td><button class="'+(m.blocked?'green':'red')+'" onclick="togD(\\''+m.sid+'\\')">'+(m.blocked?'Allow':'Pause')+'</button></td></tr>').join('') : '<tr><td colspan="6" style="color:#64748b">Abhi koi mobile connect nahi hua...</td></tr>';
  });
}
function openCfg(id){
  var f=(lastOverview&&lastOverview.factories||[]).find(x=>x.id===id); if(!f)return;
  curCfgFid=id; cfgTitle.textContent='Remote PC Settings: '+f.name+' ('+id+')';
  var c=f.pcConfig||{};
  cMill.value=c.MillName||f.name||''; cCom.value=c.ModuleComPort||'COM1'; cBaud.value=c.BaudRate||9600;
  cPoll.value=c.PollMs||1000; cAddrs.value=c.ModuleAddrs||''; cD1Com.value=c.Disp1ComPort||''; cD1Fmt.value=c.Disp1Format||'';
  cD2Com.value=c.Disp2ComPort||''; cD2Fmt.value=c.Disp2Format||''; cSwSec.value=c.DisplaySwitchSec||5;
  cS1.value=c.Shift1Start||'06:00'; cS2.value=c.Shift2Start||'14:00'; cS3.value=c.Shift3Start||'22:00';
  cSh1.value=c.Shed1LoomCount||28; cSh2.value=c.Shed2LoomCount||28;
  cfgMsg.textContent = c.MillName ? 'Loaded live PC settings.' : 'Waiting for PC sync (showing defaults)...';
  cfgBox.style.display='block';
}
function saveRemoteCfg(){
  if(!curCfgFid)return;
  var cfg={MillName:cMill.value.trim(),ModuleComPort:cCom.value.trim(),BaudRate:parseInt(cBaud.value,10)||9600,PollMs:parseInt(cPoll.value,10)||1000,ModuleAddrs:cAddrs.value.trim(),Disp1ComPort:cD1Com.value.trim(),Disp1Format:cD1Fmt.value.trim(),Disp2ComPort:cD2Com.value.trim(),Disp2Format:cD2Fmt.value.trim(),DisplaySwitchSec:parseInt(cSwSec.value,10)||5,Shift1Start:cS1.value.trim(),Shift2Start:cS2.value.trim(),Shift3Start:cS3.value.trim(),Shed1LoomCount:parseInt(cSh1.value,10)||28,Shed2LoomCount:parseInt(cSh2.value,10)||28};
  api('/api/admin/factory/config',{id:curCfgFid,config:cfg}).then(r=>{ cfgMsg.textContent=r.ok?'Sent! Factory PC will apply within 4 seconds.':'Error saving'; loadAll(); });
}
function addFactory(){ if(!fn.value||!fid.value)return; api('/api/admin/factory',{name:fn.value,id:fid.value}).then(()=>{fn.value='';fid.value='';uf.dataset.loaded='';loadAll();}); }
function editF(id, cur){ var n=prompt('New Factory Name:', cur||''); if(!n||!n.trim())return; api('/api/admin/factory/edit',{id,name:n.trim()}).then(()=>{uf.dataset.loaded='';loadAll();}); }
function togF(id){ api('/api/admin/factory/toggle',{id}).then(loadAll); }
function addUser(){ if(!un.value||!up.value)return; api('/api/admin/user',{username:un.value,password:up.value,factoryId:uf.value}).then(()=>{un.value='';up.value='';loadAll();}); }
function chgPass(id, uname){ var p=prompt('New Password for '+uname+':'); if(!p||!p.trim())return; api('/api/admin/user/password',{id,password:p.trim()}).then(()=>alert('Password updated for '+uname)); }
function togU(id){ api('/api/admin/user/toggle',{id}).then(loadAll); }
function togD(sid){ api('/api/admin/device/toggle',{sid}).then(loadAll); }
if(tok) showPanel();
</script>
</body>
</html>`;

const APP_HTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Farhan OLMS Cloud</title>
<style>
*{box-sizing:border-box;font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:0}
body{background:#f8fafc;color:#0f172a;padding-bottom:24px}
.hdr{background:#0f172a;color:#fff;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:10}
.hdr h1{font-size:17px;font-weight:800}.hdr .sub{font-size:11px;color:#38bdf8;font-weight:700}
.shift{background:#059669;color:#fff;padding:5px 10px;border-radius:6px;font-size:12px;font-weight:800}
.lcard{max-width:360px;margin:60px auto;background:#fff;padding:22px;border-radius:12px;box-shadow:0 4px 16px rgba(0,0,0,.1);border:1px solid #e2e8f0}
.lcard h2{margin-bottom:6px;color:#0f172a}.lcard p{font-size:12px;color:#64748b;margin-bottom:14px}
.lcard input{width:100%;padding:10px;margin-bottom:10px;border:1px solid #cbd5e1;border-radius:6px;font-size:14px}
.lcard button{width:100%;padding:11px;background:#059669;color:#fff;border:none;border-radius:6px;font-size:15px;font-weight:800}
.kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;padding:8px;background:#e2e8f0}
.kbox{background:#000;color:#fff;border:1px solid #38bdf8;border-radius:6px;padding:6px;text-align:center}
.kbox .lbl{font-size:10px;color:#cbd5e1}.kbox .val{font-size:16px;font-weight:800;margin-top:2px}
.modes{display:flex;gap:6px;padding:6px 8px;background:#e2e8f0;justify-content:center}
.mbtn{border:1px solid #38bdf8;background:#000;color:#fff;padding:5px 12px;border-radius:16px;font-size:12px;font-weight:700}
.mbtn.act{background:#0284c7;border-color:#0284c7}
.shed{margin:8px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;overflow:hidden}
.shdr{background:#f1f5f9;padding:8px;border-bottom:2px solid #0284c7}
.stitle{font-size:15px;font-weight:800;color:#0284c7;margin-bottom:5px;display:flex;justify-content:space-between;align-items:center}
.sbadges{display:flex;flex-wrap:wrap;gap:5px}
.bdg{padding:3px 7px;border-radius:4px;font-size:11px;font-weight:800}
.pairs{display:flex;gap:6px;padding:6px 8px;background:#f8fafc;border-bottom:1px solid #e2e8f0}
.pcard{flex:1;background:#0f172a;color:#fff;border-radius:6px;padding:5px 8px;display:flex;justify-content:space-between;align-items:center}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:6px;padding:8px}
.tile{border:1px solid #94a3b8;border-radius:5px;display:flex;align-items:center;padding:5px 6px 5px 10px;position:relative;min-height:60px}
.tile.run{background:#f0fdf4}.tile.stop{background:#fee2e2}
.stripe{position:absolute;left:0;top:2px;bottom:4px;width:7px;border-radius:2px}
.tile.run .stripe{background:#00dc00}.tile.stop .stripe{background:#ef0000}
.tinfo{flex:1;min-width:0;padding-right:4px}
.tid{font-size:13px;font-weight:800;margin-bottom:2px}
.trow{display:flex;justify-content:space-between;font-size:11px;border:1px solid #cbd5e1;padding:1px 4px;background:rgba(255,255,255,.5)}
.trpm{background:#000;color:#fff;padding:0 5px;font-weight:800;border-radius:2px}
.tring{width:46px;text-align:center;flex-shrink:0}
</style>
</head>
<body>
<div class='hdr'>
  <div><h1 id='mill'>Farhan Electronics</h1><div style='font-size:11px;color:#facc15;font-weight:800'>0321-7600273</div><div class='sub' id='pcState'>Cloud Live Monitor</div></div>
  <div><span class='shift' id='shift'>SHIFT</span> <button id='btnOut' style='display:none;background:#dc2626;color:#fff;border:none;padding:5px 8px;border-radius:5px;font-size:11px;font-weight:700' onclick='logout()'>Exit</button></div>
</div>
<div id='loginView' class='lcard'>
  <div style='font-size:13px;font-weight:800;color:#0284c7'>Farhan Electronics • 0321-7600273</div>
  <h2>Factory Login</h2>
  <p>Apni Factory Admin ID aur Password daalein</p>
  <input id='u' placeholder='Username'>
  <input id='p' type='password' placeholder='Password'>
  <button onclick='doLogin()'>Login</button>
  <div id='err' style='color:#dc2626;margin-top:8px;font-size:12px;font-weight:700'></div>
</div>
<div id='appView' style='display:none'>
  <div class='kpi'>
    <div class='kbox'><div class='lbl'>Avg Eff</div><div class='val' id='kEff' style='color:#facc15'>0%</div></div>
    <div class='kbox'><div class='lbl'>Avg RPM</div><div class='val' id='kRpm' style='color:#22c55e'>0</div></div>
    <div class='kbox'><div class='lbl'>Run / Stop</div><div class='val'><span id='kRun'>0</span> / <span id='kStop' style='color:#ef4444'>0</span></div></div>
    <div class='kbox'><div class='lbl'>&gt;87 | 80-87 | &lt;80</div><div class='val' style='font-size:13px'><span id='g87' style='color:#22c55e'>0</span> | <span id='b80' style='color:#facc15'>0</span> | <span id='l80' style='color:#3ba0ff'>0</span></div></div>
  </div>
  <div class='modes'>
    <button class='mbtn act' onclick='setMode("rpm",this)'>RPM</button>
    <button class='mbtn' onclick='setMode("unit",this)'>Units</button>
    <button class='mbtn' onclick='setMode("mtr",this)'>Meters</button>
    <button class='mbtn' onclick='setMode("qual",this)'>Quality</button>
  </div>
  <div id='sheds'></div>
</div>
<script>
var tok = localStorage.getItem('fe_mob_tok') || '';
var mode = 'rpm', timer = null;
function doLogin(){
  fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u.value.trim(),password:p.value})})
  .then(r=>r.json()).then(d=>{
    if(d.token){ tok=d.token; localStorage.setItem('fe_mob_tok',tok); startApp(); }
    else err.textContent = d.error || 'Login failed';
  }).catch(()=>err.textContent='Cloud server unreachable');
}
function logout(){ localStorage.removeItem('fe_mob_tok'); if(timer)clearInterval(timer); location.reload(); }
function startApp(){ loginView.style.display='none'; appView.style.display='block'; btnOut.style.display='inline-block'; load(); timer=setInterval(load,3000); }
function setMode(m,b){mode=m;document.querySelectorAll('.mbtn').forEach(x=>x.classList.remove('act'));b.classList.add('act');load();}
function ringSvg(v){
  var c=v>87?'#00d200':(v>=80?'#eab308':'#2563eb');
  var r=15,circ=2*Math.PI*r,off=circ*(1-Math.min(100,Math.max(0,v))/100);
  return '<svg width="40" height="40" viewBox="0 0 40 40"><circle cx="20" cy="20" r="15" fill="none" stroke="#e2e8f0" stroke-width="5"/><circle cx="20" cy="20" r="15" fill="none" stroke="'+c+'" stroke-width="5" stroke-dasharray="'+circ+'" stroke-dashoffset="'+off+'" transform="rotate(-90 20 20)"/><text x="20" y="23" text-anchor="middle" font-size="9.5" font-weight="800" fill="#000">'+v.toFixed(1)+'</text></svg>';
}
function load(){
  fetch('/api/mobile/live',{headers:{'Authorization':'Bearer '+tok}}).then(r=>r.json()).then(res=>{
    if(res.error){ if(res.code===401)logout(); pcState.textContent=res.error; return; }
    pcState.textContent = res.online ? 'LIVE • PC Online' : 'OFFLINE • Last Saved Data';
    var d = res.data;
    if(!d){ sheds.innerHTML='<p style="padding:20px;text-align:center;color:#64748b">Waiting for Factory PC data...</p>'; return; }
    mill.textContent=d.mill||res.factoryName; shift.textContent=d.shift;
    kEff.textContent=d.avgEff.toFixed(1)+'%'; kRpm.textContent=d.avgRpm; kRun.textContent=d.run; kStop.textContent=d.stop;
    g87.textContent=d.gt87; b80.textContent=d.b80; l80.textContent=d.lt80;
    if(d.bg) document.body.style.background=d.bg;
    var html='';
    d.sheds.forEach(s=>{
      html+='<div class="shed"><div class="shdr"><div class="stitle"><span>SHED '+s.num+'</span><span class="bdg" style="background:#0f172a;color:#ff0">Eff: '+s.eff.toFixed(1)+'%</span></div><div class="sbadges">';
      html+='<span class="bdg" style="background:#dcfce7;color:#15803d">Run: '+s.run+'/'+s.tot+'</span>';
      html+='<span class="bdg" style="background:#fee2e2;color:#dc2626">Stop: '+s.stop+'</span>';
      html+='<span class="bdg" style="background:#fef3c7;color:#b45309">Stop Time: '+s.stopTime+'</span>';
      html+='<span class="bdg" style="background:#e0e7ff;color:#3730a3">Avg RPM: '+s.rpm+'</span></div></div>';
      if(s.pairs&&s.pairs.length){
        html+='<div class="pairs">';
        s.pairs.forEach(p=>{
          var pc=p.eff>87?'#22c55e':(p.eff>=80?'#facc15':'#ef4444');
          html+='<div class="pcard"><span style="font-size:11px;color:#38bdf8;font-weight:700">'+p.rng+'</span><span style="font-size:15px;font-weight:800;color:'+pc+'">'+p.eff.toFixed(1)+'%</span><span style="font-size:10px;color:#cbd5e1">'+p.run+'/'+p.tot+'</span></div>';
        });
        html+='</div>';
      }
      html+='<div class="grid">';
      d.looms.filter(l=>l.shed===s.num).forEach(l=>{
        var cap=mode==='rpm'?'RPM':(mode==='unit'?'Unit':(mode==='mtr'?'Mtr':'Styl'));
        var val=mode==='rpm'?l.rpm:(mode==='unit'?l.unit:(mode==='mtr'?l.mtr:(l.qual||'-').slice(0,7)));
        html+='<div class="tile '+(l.run?'run':'stop')+'"><div class="stripe"></div><div class="tinfo"><div class="tid">Loom # '+l.id+'</div><div class="trow"><span><b>Dur</b></span><b>'+l.dur+'</b></div><div class="trow"><span><b>'+cap+'</b></span><span class="trpm">'+val+'</span></div></div><div class="tring"><div style="font-size:8px;font-weight:700">Eff</div>'+ringSvg(l.eff)+'</div></div>';
      });
      html+='</div></div>';
    });
    sheds.innerHTML=html;
  }).catch(()=>{});
}
if(tok) startApp();
</script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') { sendJson(res, 204, {}); return; }
  const uPath = req.url.split('?')[0];

  if (req.method === 'GET' && (uPath === '/' || uPath === '/app')) return sendHtml(res, APP_HTML);
  if (req.method === 'GET' && uPath === '/admin') return sendHtml(res, ADMIN_HTML);

  if (req.method === 'POST' && uPath === '/api/auth/login') {
    try {
      const b = await readJsonBody(req);
      const user = db.users.find(u => u.username.toLowerCase() === String(b.username || '').toLowerCase());
      if (!user || !verifyPassword(b.password || '', user.passwordHash)) return sendJson(res, 401, { error: 'Invalid username or password' });
      if (!user.active) return sendJson(res, 403, { error: 'Account disabled by Super Admin' });
      if (user.role !== 'super_admin') {
        const f = db.factories.find(x => x.id === user.factoryId);
        if (!f || !f.active) return sendJson(res, 403, { error: 'Factory license paused by Super Admin' });
      }
      const sid = crypto.randomBytes(6).toString('hex');
      const token = signToken({ uid: user.id, sid, role: user.role, fid: user.factoryId });
      return sendJson(res, 200, { token, role: user.role, factoryId: user.factoryId });
    } catch { return sendJson(res, 400, { error: 'Bad request' }); }
  }

  if (req.method === 'POST' && uPath === '/api/factory/push') {
    try {
      const fid = req.headers['x-factory-id'];
      const key = req.headers['x-api-key'];
      const f = db.factories.find(x => x.id === fid && x.apiKey === key);
      if (!f) return sendJson(res, 401, { error: 'Invalid Factory ID or API Key' });
      if (!f.active) return sendJson(res, 403, { error: 'Factory license paused' });
      const b = await readJsonBody(req);
      if (b.pcConfig) { f.pcConfig = b.pcConfig; delete b.pcConfig; }
      f.liveSnapshot = b;
      f.lastSeen = Date.now();
      const pending = f.pendingConfig || null;
      if (pending) f.pendingConfig = null;
      saveDb(db);
      return sendJson(res, 200, { ok: true, pendingConfig: pending });
    } catch { return sendJson(res, 400, { error: 'Invalid payload' }); }
  }

  if (req.method === 'GET' && uPath === '/api/mobile/live') {
    const auth = getAuthUser(req);
    if (!auth) return sendJson(res, 401, { error: 'Session expired', code: 401 });
    const dbUser = db.users.find(u => u.id === auth.uid);
    if (dbUser) {
      if (!dbUser.active) return sendJson(res, 403, { error: 'Account disabled by Super Admin', code: 401 });
      dbUser.lastMobileSeen = Date.now();
    }
    const fid = auth.role === 'super_admin' ? (db.factories[0] && db.factories[0].id) : auth.factoryId;
    const f = db.factories.find(x => x.id === fid);
    if (!f) return sendJson(res, 404, { error: 'Factory not found' });
    if (!f.active) return sendJson(res, 403, { error: 'Factory license paused' });
    if (!f.mobileSessions) f.mobileSessions = {};
    if (!db.devices) db.devices = [];
    const devKey = auth.sid || (auth.uid + ':' + (req.headers['user-agent'] || ''));
    let dev = db.devices.find(x => x.sid === devKey);
    if (!dev) {
      const ua = String(req.headers['user-agent'] || '');
      const lbl = /Android/i.test(ua) ? 'Android Phone' : (/iPhone|iPad/i.test(ua) ? 'Apple iPhone' : 'Web Browser');
      dev = { sid: devKey, username: dbUser ? dbUser.username : 'user', factoryId: f.id, label: lbl, lastSeen: Date.now(), blocked: false };
      db.devices.push(dev);
    }
    dev.lastSeen = Date.now();
    if (dev.blocked) return sendJson(res, 403, { error: 'Mobile paused by Super Admin', code: 401 });
    f.mobileSessions[devKey] = Date.now();
    const online = f.lastSeen > 0 && (Date.now() - f.lastSeen) < 20000;
    return sendJson(res, 200, { factoryName: f.name, online, data: f.liveSnapshot });
  }

  if (uPath.startsWith('/api/admin/')) {
    const user = getAuthUser(req);
    if (!user || user.role !== 'super_admin') return sendJson(res, 403, { error: 'Super Admin required' });

    if (req.method === 'GET' && uPath === '/api/admin/overview') {
      const now = Date.now();
      return sendJson(res, 200, {
        factories: db.factories.map(f => {
          const sess = f.mobileSessions || {};
          Object.keys(sess).forEach(k => { if ((now - sess[k]) >= 30000) delete sess[k]; });
          const devCount = Object.keys(sess).length;
          return {
            id: f.id, name: f.name, apiKey: f.apiKey, active: f.active,
            online: f.lastSeen > 0 && (now - f.lastSeen) < 20000,
            onlineMobiles: devCount,
            pcConfig: f.pcConfig || null
          };
        }),
        users: db.users.map(u => ({
          id: u.id, username: u.username, role: u.role, factoryId: u.factoryId, active: u.active,
          mobileOnline: !!(u.lastMobileSeen && (now - u.lastMobileSeen) < 30000)
        })),
        devices: (db.devices || []).map(m => ({
          sid: m.sid, username: m.username, factoryId: m.factoryId, label: m.label, blocked: !!m.blocked,
          online: !!(m.lastSeen && (now - m.lastSeen) < 30000)
        }))
      });
    }
    if (req.method === 'POST' && uPath === '/api/admin/factory') {
      const b = await readJsonBody(req);
      const id = String(b.id || '').trim().toLowerCase();
      if (!id || db.factories.some(x => x.id === id)) return sendJson(res, 400, { error: 'Invalid or duplicate ID' });
      const apiKey = 'FE-' + crypto.randomBytes(6).toString('hex').toUpperCase();
      db.factories.push({ id, name: String(b.name || id), apiKey, active: true, lastSeen: 0, liveSnapshot: null, history: [] });
      saveDb(db);
      return sendJson(res, 200, { ok: true, apiKey });
    }
    if (req.method === 'POST' && uPath === '/api/admin/factory/edit') {
      const b = await readJsonBody(req);
      const f = db.factories.find(x => x.id === b.id);
      if (f && b.name) { f.name = String(b.name).trim(); saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/factory/config') {
      const b = await readJsonBody(req);
      const f = db.factories.find(x => x.id === b.id);
      if (f && b.config) { f.pendingConfig = b.config; f.pcConfig = Object.assign({}, f.pcConfig || {}, b.config); saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/factory/toggle') {
      const b = await readJsonBody(req);
      const f = db.factories.find(x => x.id === b.id);
      if (f) { f.active = !f.active; saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/user') {
      const b = await readJsonBody(req);
      const uname = String(b.username || '').trim();
      if (!uname || db.users.some(u => u.username.toLowerCase() === uname.toLowerCase())) return sendJson(res, 400, { error: 'Duplicate username' });
      db.users.push({ id: 'u-' + Date.now(), username: uname, passwordHash: hashPassword(b.password || '123456'), role: 'factory_admin', factoryId: b.factoryId, active: true });
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/user/password') {
      const b = await readJsonBody(req);
      const u = db.users.find(x => x.id === b.id);
      if (u && b.password) { u.passwordHash = hashPassword(b.password); saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/user/toggle') {
      const b = await readJsonBody(req);
      const u = db.users.find(x => x.id === b.id);
      if (u && u.role !== 'super_admin') { u.active = !u.active; saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && uPath === '/api/admin/device/toggle') {
      const b = await readJsonBody(req);
      const m = (db.devices || []).find(x => x.sid === b.sid);
      if (m) { m.blocked = !m.blocked; saveDb(db); }
      return sendJson(res, 200, { ok: true });
    }
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Farhan Electronics OLMS Cloud Server listening on http://0.0.0.0:${PORT}`);
  console.log(`Super Admin Portal: http://127.0.0.1:${PORT}/admin  (admin / farhan7877)`);
  console.log(`Cloud Mobile App:   http://127.0.0.1:${PORT}/app    (lajpal / 123456)`);
});
