PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Adaptive Login</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#f3f5f9;margin:0;padding:32px 16px;color:#1d2433}
.wrap{max-width:760px;margin:0 auto}.card{background:#fff;padding:26px;border-radius:12px;box-shadow:0 2px 12px #0002;max-width:420px;margin:0 auto}
.card.wide{max-width:760px}h2{margin-top:0}input[type=text],input[type=email],input[type=password],select,button{width:100%;padding:11px;margin:6px 0;font-size:15px;border-radius:6px}
input,select{border:1px solid #c9d1de}button{background:#1f3a5f;color:#fff;border:0;cursor:pointer}button:hover{background:#2e5c8a}
button.link{background:none;color:#2e5c8a;width:auto;padding:4px 0;margin:2px 0;text-decoration:underline}
button.danger{background:#b3261e}.tabs{display:flex;gap:8px;margin-bottom:8px}
.tabs button{background:#e6ebf3;color:#1f3a5f}.tabs button.on{background:#1f3a5f;color:#fff}
.msg{margin-top:12px;padding:10px;border-radius:6px;font-size:14px}.ok{background:#e3f6e8}.bad{background:#fde7e7}.info{background:#eaf1fb}
small{color:#667}pre{white-space:pre-wrap;font-size:12px;background:#f6f6f6;padding:8px;border-radius:6px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid #e5e9f0;vertical-align:top}
.b{padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}.allowed,.verified,.password_reset{background:#e3f6e8}.challenged{background:#fff3d6}
.blocked,.failed_check,.bad_password{background:#fde7e7}.top{display:flex;justify-content:space-between;align-items:center;gap:8px}
.top button{width:auto;padding:8px 14px}.demo{background:#fff3d6;border-radius:6px;padding:6px 10px;font-size:12px;margin-bottom:10px;display:none}
.consent{display:none;font-size:13px;margin:8px 0}.consent input{width:auto;margin-right:6px}
.actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}.actions button{width:auto;padding:9px 14px}
footer{max-width:760px;margin:22px auto 0;text-align:center;font-size:12px;color:#667}footer a{color:#2e5c8a}
</style></head><body><div class="wrap">

<div id="auth" class="card"><h2>Adaptive Login</h2>
<div class="demo" id="demoTag">DEMO MODE: scenario simulator and risk details are visible</div>
<div class="tabs"><button id="tLogin" class="on" onclick="setMode('login')">Log in</button>
<button id="tSign" onclick="setMode('signup')">Sign up</button></div>
<input id="email" type="email" placeholder="Email" autocomplete="username">
<input id="pw" type="password" placeholder="Password (min 8 characters)" autocomplete="current-password">
<select id="sc" style="display:none"><option value="real">Scenario: my real connection</option>
<option value="new_country">Scenario: login from Germany</option>
<option value="attacker">Scenario: attacker (Russia, proxy, bad IP)</option></select>
<label class="consent" id="consentRow"><input type="checkbox" id="consent">
I have read and accept the <a href="/privacy" target="_blank">privacy notice</a> (we use your IP, approximate location and device ID to protect your account).</label>
<button id="go" onclick="submitForm()">Log in</button>
<button class="link" id="forgotLink" onclick="showForgot()">Forgot password?</button><br>
<small>Device ID: <span id="dev">…</span></small><div id="out"></div></div>

<div id="verify" class="card" style="display:none"><h2>Verify your email</h2>
<p>We sent a 6-digit code to <b id="vEmail"></b>. Enter it to activate your account.</p>
<input id="vCode" type="text" placeholder="123456" maxlength="6" inputmode="numeric"><button onclick="verifyEmail()">Verify</button>
<button class="link" onclick="resend()">Send a new code</button> <button class="link" onclick="view('auth')">Back</button><div id="outV"></div></div>

<div id="otp" class="card" style="display:none"><h2>Extra check needed</h2>
<p>This login looked unusual, so we emailed you a 6-digit code.</p>
<input id="code" type="text" placeholder="123456" maxlength="6" inputmode="numeric"><button onclick="verifyLogin()">Verify</button>
<button class="link" onclick="view('auth')">Cancel</button><div id="outO"></div></div>

<div id="forgot" class="card" style="display:none"><h2>Reset your password</h2>
<div id="f1"><p>Enter your email and we'll send you a reset code.</p>
<input id="fEmail" type="email" placeholder="Email"><button onclick="sendReset()">Send reset code</button></div>
<div id="f2" style="display:none"><p>Enter the 6-digit code we emailed you and choose a new password.</p>
<input id="fCode" type="text" placeholder="123456" maxlength="6" inputmode="numeric">
<input id="fPw" type="password" placeholder="New password (min 8 characters)" autocomplete="new-password">
<button onclick="doReset()">Update password</button></div>
<button class="link" onclick="view('auth')">Back to login</button><div id="outF"></div></div>

<div id="dash" class="card wide" style="display:none">
<div class="top"><h2>My security activity</h2><button onclick="logout()">Log out</button></div>
<p>Signed in as <b id="who"></b>. Here are your recent logins and how each was handled:</p>
<div style="overflow-x:auto"><table><thead><tr><th>When</th><th>Where</th><th>Device</th><th>Outcome</th><th>Why</th></tr></thead>
<tbody id="rows"></tbody></table></div>
<div class="actions"><button onclick="exportData()">Download my data</button>
<button class="danger" onclick="deleteAccount()">Delete my account</button></div>
<small id="retention"></small><div id="outD"></div></div>

</div>
<footer><a href="/privacy" target="_blank">Privacy notice &amp; how the risk check works</a><br>
<span id="modelNote"></span></footer>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let DEMO=false,deviceId='',challengeId='',mode='login',RET=90;
const LABEL={allowed:'Allowed',verified:'Verified by code',challenged:'Extra check',blocked:'Blocked',bad_password:'Wrong password',failed_check:'Failed check',password_reset:'Password changed'};
async function api(url,body){
  const o=body!==undefined?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{};
  const r=await fetch(url,o);let d={};try{d=await r.json();}catch(e){}
  if(!d.message&&d.detail)d.message=typeof d.detail==='string'?d.detail:'Please check your input.';
  d._code=r.status;return d;}
function view(v){['auth','verify','otp','forgot','dash'].forEach(x=>$(x).style.display=x===v?'block':'none');}
function show(id,t,c,risk){$(id).innerHTML='<div class="msg '+c+'">'+esc(t)+'</div>'+(risk&&DEMO?'<pre>'+esc(JSON.stringify(risk,null,2))+'</pre>':'');}
function setMode(m){mode=m;$('tLogin').className=m==='login'?'on':'';$('tSign').className=m==='signup'?'on':'';
  $('go').textContent=m==='login'?'Log in':'Create account';$('out').innerHTML='';
  $('consentRow').style.display=m==='signup'?'block':'none';$('forgotLink').style.display=m==='login'?'inline':'none';
  $('pw').autocomplete=m==='login'?'current-password':'new-password';}
async function getDeviceId(){
  try{const FP=await import('https://openfpcdn.io/fingerprintjs/v4');const a=await FP.load();return (await a.get()).visitorId;}
  catch(e){let id=localStorage.getItem('did');if(!id){id=crypto.randomUUID();localStorage.setItem('did',id);}return id;}}

async function submitForm(){
  const email=$('email').value.trim(),password=$('pw').value;
  if(mode==='signup'){
    if(!$('consent').checked){show('out','Please accept the privacy notice to continue.','bad');return;}
    const s=await api('/api/signup',{email,password,accepted_privacy:true});
    if(s.status==='verify_required'){$('vEmail').textContent=email;$('vCode').value='';$('outV').innerHTML='';view('verify');return;}
    show('out',s.message||'Sign-up failed','bad');return;}
  doLogin();}
async function doLogin(){
  const email=$('email').value.trim(),password=$('pw').value;
  const d=await api('/api/login',{email,password,device_id:deviceId,scenario:$('sc').value});
  if(d.status==='ok'){window.lastRisk=d.risk;await dash();}
  else if(d.status==='otp_required'){challengeId=d.challenge_id;$('code').value='';$('outO').innerHTML='';view('otp');if(DEMO)show('outO','Risk details (demo)','info',d.risk);}
  else if(d.status==='unverified'){$('vEmail').textContent=email;$('vCode').value='';show('outV',d.message,'info');view('verify');}
  else show('out',d.message||'Login failed','bad',d.risk);}
async function verifyEmail(){
  const d=await api('/api/verify-email',{email:$('email').value.trim(),code:$('vCode').value});
  if(d.status==='verified'){view('auth');setMode('login');doLogin();}else show('outV',d.message||'Verification failed','bad');}
async function resend(){const d=await api('/api/resend-code',{email:$('email').value.trim()});show('outV',d.message||'Sent.','info');}
async function verifyLogin(){
  const d=await api('/api/verify-otp',{challenge_id:challengeId,code:$('code').value});
  if(d.status==='ok')dash();else show('outO',d.message||'Verification failed','bad');}

function showForgot(){$('fEmail').value=$('email').value;$('f1').style.display='block';$('f2').style.display='none';$('outF').innerHTML='';view('forgot');}
async function sendReset(){
  const d=await api('/api/forgot',{email:$('fEmail').value.trim()});
  show('outF',d.message||'Please try again.',d._code===200?'info':'bad');
  if(d._code===200){$('f1').style.display='none';$('f2').style.display='block';}}
async function doReset(){
  const d=await api('/api/reset',{email:$('fEmail').value.trim(),code:$('fCode').value,new_password:$('fPw').value});
  if(d.status==='ok'){$('email').value=$('fEmail').value;$('pw').value='';view('auth');setMode('login');show('out',d.message,'ok');}
  else show('outF',d.message||'Reset failed','bad');}

async function dash(){
  const m=await api('/api/me');if(!m.email){view('auth');return;}
  $('who').textContent=m.email;const rows=await api('/api/activity');
  $('rows').innerHTML=(Array.isArray(rows)?rows:[]).map(r=>'<tr><td>'+esc(new Date(r.ts*1000).toLocaleString())+'</td><td>'+esc(r.country||'-')+
   '<br><small>'+esc(r.ip||'')+'</small></td><td>'+esc(r.device||'-')+'</td><td><span class="b '+esc(r.result)+'">'+esc(LABEL[r.result]||r.result)+
   '</span></td><td>'+esc((r.reasons||[]).map(x=>x.charAt(0).toUpperCase()+x.slice(1)).join(', ')||'Nothing unusual')+'</td></tr>').join('');
  $('retention').textContent='Activity older than '+RET+' days is deleted automatically.';
  $('outD').innerHTML=window.lastRisk&&DEMO?'<pre>'+esc(JSON.stringify(window.lastRisk,null,2))+'</pre>':'';
  view('dash');}
async function logout(){await api('/api/logout',{});$('pw').value='';view('auth');}
async function exportData(){
  const r=await fetch('/api/export');const blob=new Blob([JSON.stringify(await r.json(),null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='my-data.json';a.click();}
async function deleteAccount(){
  const p=prompt('This permanently deletes your account, history and risk profile.\nEnter your password to confirm:');
  if(!p)return;const d=await api('/api/delete-account',{password:p});
  if(d.status==='deleted'){alert('Your account and data were deleted.');$('pw').value='';view('auth');}
  else show('outD',d.message||'Could not delete','bad');}

(async()=>{const c=await api('/api/config');DEMO=!!c.demo;RET=c.retention_days||90;
  if(DEMO){$('sc').style.display='block';$('demoTag').style.display='block';}
  $('modelNote').textContent=c.model_data==='synthetic'?'Risk model: trained on synthetic demo data (not real fraud data), so it can make mistakes.'
    :c.model_data==='real'?'Risk model: trained on this service\'s own login outcomes.':'';
  setMode('login');deviceId=await getDeviceId();$('dev').textContent=deviceId.slice(0,12)+'…';
  const m=await api('/api/me');if(m.email)dash();})();
</script></body></html>"""
