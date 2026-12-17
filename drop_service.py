"""Dexter Drop: premium expiring upload links on dexterbots.eu.cc.

Admin page (secret path) generates a signed link with a chosen lifetime.
Anyone with the link can upload one file (chunked, original quality,
no recompression) and download it until expiry; at expiry the link
dies and the file is auto-deleted. Limits follow free server disk.
"""
import hashlib, hmac, ipaddress, json, os, re, secrets, shutil, socket, threading, time, urllib.request
from urllib.parse import urlparse, parse_qs, quote, unquote

ROOT = "/home/ubuntu/drops"
SECRET_FILE = "/home/ubuntu/.drop_secret"
ADMIN_FILE = "/home/ubuntu/.drop_admin"
MAX_FILE = 4 * 1024**3          # 4 GB per file (server disk limit)
RESERVE = 1536 * 1024**2        # keep 1.5 GB free for bots
CHUNK_MAX = 16 * 1024**2

def _load(path, gen):
    try:
        return open(path).read().strip()
    except Exception:
        v = gen()
        open(path, "w").write(v); os.chmod(path, 0o600)
        return v

SECRET = _load(SECRET_FILE, lambda: secrets.token_hex(32))
ADMIN = _load(ADMIN_FILE, lambda: secrets.token_hex(10))
os.makedirs(ROOT, exist_ok=True)
_locks={}; _locks_guard=threading.Lock()
def _lock_for(tid):
    with _locks_guard:
        return _locks.setdefault(tid, threading.Lock())

def _sign(msg):
    return hmac.new(SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest()[:32]

def make_token(hours):
    exp = int(time.time()) + int(hours * 3600)
    tid = secrets.token_hex(8)
    return f"{tid}.{exp}.{_sign(tid + '.' + str(exp))}", exp

def parse_token(tok):
    try:
        tid, exp, sig = tok.split(".")
        if not re.fullmatch(r"[0-9a-f]{16}", tid): return None
        if not hmac.compare_digest(sig, _sign(tid + "." + exp)): return None
        return tid, int(exp)
    except Exception:
        return None

def cleanup():
    now = time.time()
    try:
        for name in os.listdir(ROOT):
            p = os.path.join(ROOT, name)
            meta = os.path.join(p, "meta.json")
            try:
                exp = json.load(open(meta))["exp"]
            except Exception:
                exp = os.path.getmtime(p) + 3600
            if now > exp:
                shutil.rmtree(p, ignore_errors=True)
    except Exception:
        pass

def _pwhash(pw): return hashlib.sha256((SECRET+":"+pw).encode()).hexdigest()
def _meta(d):
    try: return json.load(open(os.path.join(d,"meta.json")))
    except Exception: return {}
def _save_meta(d, **kw):
    m=_meta(d); m.update({k:v for k,v in kw.items() if v is not None})
    json.dump(m, open(os.path.join(d,"meta.json"),"w")); return m
def _unlocked(h,q,tid,d):
    m=_meta(d); pw=m.get("pw")
    if not pw: return True
    given=q.get("pw",[""])[0]
    if given and hmac.compare_digest(_pwhash(given),pw): return True
    ck=h.headers.get("Cookie","")
    return ("drop_"+tid+"="+_sign(tid+pw)) in ck

def _json(h, code, obj):
    body = json.dumps(obj).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers(); h.wfile.write(body)

def _html(h, code, text):
    body = text.encode()
    h.send_response(code)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    h.end_headers(); h.wfile.write(body)

CSS = """
*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:-apple-system,'Segoe UI',Roboto,sans-serif;color:#f2f5ff;display:flex;align-items:center;justify-content:center;padding:20px;overflow-x:hidden;background:#05070f}
#bg{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-3;opacity:.85}
.orb{position:fixed;border-radius:50%;filter:blur(70px);z-index:-2;opacity:.55;animation:drift 14s ease-in-out infinite alternate}
.o1{width:340px;height:340px;background:#6d28d9;top:-90px;left:-70px}.o2{width:300px;height:300px;background:#0891b2;bottom:-80px;right:-60px;animation-delay:-6s}.o3{width:190px;height:190px;background:#db2777;top:45%;left:60%;animation-delay:-3s}
@keyframes drift{from{transform:translate(0,0) scale(1)}to{transform:translate(70px,50px) scale(1.18)}}
.stars{position:fixed;inset:0;z-index:-1;background-image:radial-gradient(1.5px 1.5px at 12% 22%,#fff9,transparent),radial-gradient(1px 1px at 78% 14%,#fff8,transparent),radial-gradient(1.5px 1.5px at 64% 72%,#fff7,transparent),radial-gradient(1px 1px at 30% 84%,#fff8,transparent),radial-gradient(1px 1px at 90% 48%,#fff6,transparent);animation:tw 3.2s ease-in-out infinite alternate}
@keyframes tw{from{opacity:.45}to{opacity:1}}
.card{width:100%;max-width:520px;background:rgba(16,20,36,.38);backdrop-filter:blur(7px) saturate(1.25);text-shadow:0 1px 8px rgba(0,0,0,.75);border:1px solid rgba(255,255,255,.14);border-radius:24px;padding:30px 26px;box-shadow:0 24px 70px rgba(0,0,0,.55)}
h1{margin:0 0 6px;font-size:27px;letter-spacing:.3px}.grad{background:linear-gradient(90deg,#a78bfa,#22d3ee,#f472b6);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:#aeb9d4;font-size:14px;margin:0 0 20px;line-height:1.55}
label{font-size:13px;color:#c4cdea;display:block;margin:14px 0 7px}
select,input[type=file]{width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px}
button{width:100%;margin-top:18px;padding:15px;border:0;border-radius:14px;background:linear-gradient(90deg,#7c3aed,#06b6d4);color:#fff;font-size:16px;font-weight:700;cursor:pointer;box-shadow:0 10px 28px rgba(124,58,237,.4)}
button:disabled{opacity:.5;cursor:default}
.barwrap{position:relative;height:34px;background:rgba(255,255,255,.09);border-radius:8px;margin-top:18px;overflow:hidden;display:none}
.bar{height:100%;width:0;background:linear-gradient(90deg,#7c3aed,#22d3ee,#f472b6);transition:width .25s}
.msg{font-size:14px;margin-top:14px;line-height:1.6;word-break:break-all}.ok{color:#4ade80}.err{color:#fb7185}
.linkbox{margin-top:14px;padding:13px;border-radius:13px;background:rgba(5,8,18,.7);border:1px dashed rgba(255,255,255,.3);font-size:13px;word-break:break-all;display:none}
a{color:#67e8f9}.meta{font-size:13px;color:#aeb9d4;margin-top:10px;line-height:1.6}
.confetti{position:fixed;top:-14px;z-index:99;width:10px;height:16px;border-radius:3px;pointer-events:none;animation:fall linear forwards}
@keyframes fall{to{transform:translateY(108vh) rotate(720deg);opacity:.9}}
#bigCheck{position:fixed;inset:0;display:none;align-items:center;justify-content:center;z-index:100;pointer-events:none}
#bigCheck span{font-size:110px;animation:pop .7s cubic-bezier(.2,1.6,.4,1) forwards;filter:drop-shadow(0 12px 34px rgba(0,0,0,.6))}
@keyframes pop{0%{transform:scale(0) rotate(-24deg);opacity:0}60%{transform:scale(1.25) rotate(6deg);opacity:1}100%{transform:scale(1) rotate(0);opacity:1}}
"""

ANIM_JS = """<div id="bigCheck"><span>✅</span></div>
<script>window.celebrate=function(){var bc=document.getElementById('bigCheck');bc.style.display='flex';
 setTimeout(function(){bc.style.display='none'},2100);
 var colors=['#22d3ee','#a78bfa','#f472b6','#fbbf24','#34d399','#fb7185'];
 for(var i=0;i<90;i++){var c=document.createElement('div');c.className='confetti';
  c.style.left=Math.random()*100+'vw';c.style.background=colors[i%colors.length];
  c.style.animationDuration=(1.8+Math.random()*1.8)+'s';c.style.animationDelay=(Math.random()*.5)+'s';
  document.body.appendChild(c);setTimeout(function(el){el.remove()},4500,c)}};</script>"""

def page(title, inner, music=True):
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>{title}</title><style>{CSS}</style></head>
<body><video id="bg" autoplay muted loop playsinline src="/drop-bg.mp4" onerror="this.remove()"></video>
<div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div><div class="stars"></div>
<button id="musicBtn" title="Music" style="position:fixed;top:14px;right:14px;z-index:50;width:46px;height:46px;border-radius:50%;background:rgba(255,255,255,.12);backdrop-filter:blur(6px);box-shadow:none;font-size:20px;padding:0;display:flex;align-items:center;justify-content:center">🎵</button>
<div class="card">{inner}
<audio id="music" loop src="/drop-music.mp3"></audio></div>
<script>const mb=document.getElementById('musicBtn'),mu=document.getElementById('music');
mb.onclick=()=>{{if(mu.paused){{mu.play();mb.textContent='⏸'}}else{{mu.pause();mb.textContent='🎵'}}}};
mu.onerror=()=>mb.style.display='none';
mu.play().then(()=>{{mb.textContent='⏸'}}).catch(()=>{{}});
document.addEventListener('pointerdown',function firstTap(e){{
 if(e.target===mb)return;
 if(mu.paused){{mu.play().then(()=>{{mb.textContent='⏸'}}).catch(()=>{{}})}}
 document.removeEventListener('pointerdown',firstTap);
}},{{once:false}});</script>{ANIM_JS}</body></html>"""
    if not music:
        import re as _re
        html=_re.sub(r"<button id=\"musicBtn\".*?</script>","",html,flags=_re.S)
    return html

ADMIN_PAGE = page("Dexter Drop — Create Link", """
<h1>✨ Dexter <span class="grad">Drop</span></h1>
<p class="sub">Create a private upload link. Share it to any phone — no login.
The file uploads in original quality, and the link + file auto-delete when time ends.</p>
<label>Link lifetime</label>
<select id="hrs"><option value="1">1 hour</option><option value="6">6 hours</option>
<option value="24" selected>24 hours</option><option value="72">3 days</option><option value="168">7 days</option></select>
<label>🔒 Password (optional — link will ask for it)</label><input type="text" id="pw" placeholder="Leave empty for no password" style="width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px">
<label style="margin-top:22px">Upload a file right here</label>
<input type="file" id="file" style="width:100%;padding:13px;border-radius:13px;border:1px dashed rgba(255,255,255,.3);background:rgba(5,8,18,.5);color:#f2f5ff;font-size:15px">
<div id="bw" style="display:none;position:relative;height:34px;border-radius:99px;background:rgba(255,255,255,.12);margin-top:14px;overflow:hidden"><div id="bar" style="height:100%;width:0;background:linear-gradient(90deg,#22d3ee,#a78bfa,#f472b6);transition:width .3s"></div><div id="barText" style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;color:#fff;text-shadow:0 1px 4px rgba(0,0,0,.8);white-space:nowrap"></div></div>
<button id="ubtn">⬆️ Upload &amp; get share link</button>
<button id="btn" style="background:linear-gradient(90deg,#0891b2,#6366f1)">Generate upload link to share</button>
<label style="margin-top:22px">…or paste a file link (Google Drive share / direct link)</label>
<div style="display:flex;gap:8px"><input type="text" id="remote" placeholder="https://drive.google.com/file/d/…/view" style="flex:1;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px"><button type="button" class="pasteBtn" data-target="remote" title="Paste from clipboard" style="width:auto;margin:0;padding:0 16px;border-radius:13px;background:rgba(255,255,255,.14);font-size:18px">📋</button></div>
<button id="rbtn" style="background:linear-gradient(90deg,#db2777,#f59e0b)">Fetch file to my server</button>
<label style="margin-top:22px">🔗 Link shortener — paste a long link</label>
<div style="display:flex;gap:8px"><input type="text" id="longurl" placeholder="https://example.com/very/long/link…" style="flex:1;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px"><button type="button" class="pasteBtn" data-target="longurl" title="Paste from clipboard" style="width:auto;margin:0;padding:0 16px;border-radius:13px;background:rgba(255,255,255,.14);font-size:18px">📋</button></div>
<input type="text" id="alias" placeholder="Custom name (optional) — e.g. dexbrowser" style="width:100%;margin-top:10px;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px">
<button id="sbtn" style="background:linear-gradient(90deg,#059669,#22d3ee)">✂️ Shorten link</button>
<div class="linkbox" id="box"></div><p class="msg" id="msg"></p>
<div class="meta" style="margin-top:22px;line-height:1.9">
<b>✨ Features</b><br>
⚡ Original quality — no compression &nbsp;·&nbsp; 🔄 Resume upload<br>
🔒 Optional password &nbsp;·&nbsp; 🎬 Stream + download<br>
⏳ Auto-delete at expiry &nbsp;·&nbsp; 📦 Up to 4 GB<br>
<a href="https://github.com/XDOTDEX/dexter-drop" target="_blank">💻 GitHub repo</a> &nbsp;·&nbsp;
<a href="https://github.com/XDOTDEX" target="_blank">👤 GitHub profile</a> &nbsp;·&nbsp; <a href="/drop/privacy">🔒 Privacy Policy</a>
</div>
<div class="meta" style="margin-top:18px"><a href="/drop/feedback">💬 Send feedback</a></div>
<script>
const btn=document.getElementById('btn'),box=document.getElementById('box'),msg=document.getElementById('msg');
btn.onclick=async()=>{btn.disabled=true;msg.textContent='Creating…';
 try{const r=await fetch(location.pathname.replace(/\\/$/,'')+'/generate?hours='+document.getElementById('hrs').value+'&pw='+encodeURIComponent(document.getElementById('pw').value),{method:'POST'});
 const d=await r.json();if(!d.ok)throw new Error(d.message||'Failed');
 box.style.display='block';box.innerHTML='<a href="'+d.url+'">'+d.url+'</a>';
 msg.className='msg ok';celebrate();msg.textContent='Link ready. Expires: '+new Date(d.exp*1000).toLocaleString()+'. Tap the link or copy and share it.';
 }catch(e){msg.className='msg err';msg.textContent=e.message}btn.disabled=false};

const CH=4*1024*1024,ubtn=document.getElementById('ubtn'),bar=document.getElementById('bar'),bw=document.getElementById('bw');
const sendChunk=(url,blob,onp)=>new Promise((res,rej)=>{const x=new XMLHttpRequest();x.open('POST',url);x.upload.onprogress=e=>{if(e.lengthComputable)onp(e.loaded)};x.onload=()=>{try{res(JSON.parse(x.responseText))}catch(e){rej(new Error('Bad response'))}};x.onerror=()=>rej(new Error('Network error'));x.send(blob)});
const human=n=>n>=1073741824?(n/1073741824).toFixed(2)+' GB':n>=1048576?(n/1048576).toFixed(1)+' MB':(n/1024).toFixed(1)+' KB';
ubtn.onclick=async()=>{const f=document.getElementById('file').files[0];
 if(!f){msg.className='msg err';msg.textContent='Choose a file first.';return}
 ubtn.disabled=true;bw.style.display='block';msg.className='msg';
 try{
  const key='drop:'+f.name+':'+f.size;let tok=localStorage.getItem(key);
  if(!tok){const gr=await fetch(location.pathname.replace(/\/$/,'')+'/generate?hours='+document.getElementById('hrs').value+'&pw='+encodeURIComponent(document.getElementById('pw').value),{method:'POST'});
   const gd=await gr.json();if(!gd.ok)throw new Error(gd.message||'Failed');
   tok=gd.url.split('/drop/u/')[1].replace(/\/$/,'');localStorage.setItem(key,tok)}
  const total=Math.ceil(f.size/CH);let have=new Set();
  try{const sr=await fetch('/drop/u/'+tok+'/status?name='+encodeURIComponent(f.name)+'&size='+f.size);
   const sd=await sr.json();
   if(sd.complete){box.style.display='block';box.innerHTML='⬇️ Share link:<br><a href="'+sd.url+'">'+sd.url+'</a>';
    msg.className='msg ok';msg.textContent='✅ Already uploaded completely.';bar.style.width='100%';ubtn.disabled=false;return}
   have=new Set(sd.have||[])}catch(e){}
  let next=0,finished=have.size,failed=null,done=false;const t0=Date.now();let sent=have.size*CH;const inflight={};const liveSent=()=>sent+Object.values(inflight).reduce((a,b)=>a+b,0);setInterval(()=>{if(!done)show()},250);
  const show=()=>{const pct=Math.round(finished/total*100);bar.style.width=pct+'%';
   const sec=(Date.now()-t0)/1000,spd=sec>0.3?' · '+human(liveSent()/sec)+'/s':'';
   const lp=Math.min(100,Math.round(liveSent()/f.size*100));bar.style.width=lp+'%';if(!done)document.getElementById('barText').textContent='⚡ Uploading… '+lp+'% ('+human(Math.min(f.size,liveSent()))+' / '+human(f.size)+')'+spd};
  show();
  async function worker(){while(next<total&&!failed){const i=next++;
   if(have.has(i))continue;let ok=false;
   for(let t=0;t<5&&!ok&&!failed;t++){try{
    const d=await sendChunk('/drop/u/'+tok+'/chunk?index='+i+'&total='+total+'&size='+f.size+'&name='+encodeURIComponent(f.name),f.slice(i*CH,(i+1)*CH),loaded=>{inflight[i]=loaded;show()});
    if(!d.ok)throw new Error(d.message||'Upload failed');
    ok=true;finished++;sent+=Math.min(CH,f.size-i*CH);delete inflight[i];show();
    if(d.done){done=true;box.style.display='block';
     box.innerHTML='⬇️ Share link:<br><a href="'+d.url+'">'+d.url+'</a>';
     msg.className='msg ok';celebrate();msg.textContent='✅ Upload complete — share this link. It auto-deletes when the time ends.'}
   }catch(e){if(t===4)failed=e;else await new Promise(s=>setTimeout(s,1500*(t+1)))}}}}
  await Promise.all([worker(),worker(),worker(),worker(),worker(),worker()]);
  if(failed&&!done)throw new Error(failed.message+' — press Upload again, it will resume.');
 }catch(e){msg.className='msg err';msg.textContent='❌ '+e.message}
 ubtn.disabled=false};
const rbtn=document.getElementById('rbtn');
rbtn.onclick=async()=>{const link=document.getElementById('remote').value.trim();
 if(!link){msg.className='msg err';msg.textContent='Paste a link first.';return}
 rbtn.disabled=true;msg.className='msg';msg.textContent='⏳ Downloading to your server… big files can take a while, keep this page open.';
 try{const r=await fetch(location.pathname.replace(/\/$/,'')+'/fetch?hours='+document.getElementById('hrs').value,
  {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:link,pw:document.getElementById('pw').value})});
 const d=await r.json();if(!d.ok)throw new Error(d.message||'Fetch failed');
 box.style.display='block';box.innerHTML='⬇️ Your server link:<br><a href="'+d.url+'">'+d.url+'</a>';
 msg.className='msg ok';celebrate();msg.textContent='✅ Done: '+d.name+' ('+Math.round(d.size/1048576)+' MB). Expires '+new Date(d.exp*1000).toLocaleString()+', then auto-deletes.';
 }catch(e){msg.className='msg err';msg.textContent='❌ '+e.message}rbtn.disabled=false};
document.querySelectorAll('.pasteBtn').forEach(b=>b.onclick=async()=>{
 const inp=document.getElementById(b.dataset.target);
 try{const t=await navigator.clipboard.readText();
  if(t){inp.value=t.trim();msg.className='msg ok';msg.textContent='📋 Pasted from clipboard.'}
  else{msg.className='msg err';msg.textContent='Clipboard is empty — copy a link first.'}
 }catch(e){inp.focus();msg.className='msg err';msg.textContent='Allow clipboard access when the browser asks, or long-press the box and tap Paste.'}});
const sbtn=document.getElementById('sbtn');
sbtn.onclick=async()=>{const link=document.getElementById('longurl').value.trim();
 if(!link){msg.className='msg err';msg.textContent='Paste a link first.';return}
 sbtn.disabled=true;msg.className='msg';msg.textContent='Shortening…';
 try{const r=await fetch('/drop/shorten',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({url:link,alias:document.getElementById('alias').value.trim()})});
 const d=await r.json();if(!d.ok)throw new Error(d.message||'Failed');
 box.style.display='block';box.innerHTML='🔗 Short link:<br><a href="'+d.url+'">'+d.url+'</a>';
 msg.className='msg ok';celebrate();msg.innerHTML='✅ Short link ready — copy and share it anywhere.<br>📊 Clicks: 0 · Unique IPs: 0 — check anytime: <a href="/drop/short-stats?code='+d.code+'" target="_blank">stats</a>';
 }catch(e){msg.className='msg err';msg.textContent='❌ '+e.message}sbtn.disabled=false};
</script>""")


PRIVACY_PAGE = page("Dexter Drop — Privacy Policy", """
<h1>🔒 Privacy <span class="grad">Policy</span></h1>
<p class="sub">Dexter Drop is a temporary file-sharing service. Your files are yours — we do not want them, we do not keep them, and we do not look at them.</p>
<div class="meta" style="line-height:1.9;font-size:14px">
<b>⏳ Everything auto-expires.</b> Every link and every file is deleted automatically when the time you chose ends — 1 hour, 6 hours, 24 hours, 3 days or 7 days. After that, the file is gone from our server for good.<br><br>
<b>🗑️ Why would we keep your files?</b> We have no reason to store anyone's personal files on our server. This site exists only to move a file from one phone to another. Keeping files longer would only waste our storage — so the system deletes them on time, every time.<br><br>
<b>👀 We do not access your files.</b> Files are stored only so your link can stream or download them. Nobody opens, copies, shares or sells your files.<br><br>
<b>🔑 Your link is your key.</b> Anyone who has your link can open the file until it expires, so share it only with people you trust. For extra safety, set a password when you upload — then the link asks for the password first.<br><br>
<b>📝 No accounts, no tracking.</b> There is no sign-up and no personal profile. We do not collect your name, email or phone number to use this service.<br><br>
<b>⚠️ Your responsibility.</b> Only upload files you have the right to share. Do not use this service for anything illegal.<br><br>
Questions? Use the <a href="/drop/feedback">feedback page</a>, or reach us on Telegram: <a href="https://t.me/DexterBotsHub" target="_blank">@DexterBotsHub</a>.
</div>
<p class="meta" style="margin-top:18px"><a href="/drop-admin/">⬅️ Back to Dexter Drop</a></p>
""", music=False)


FEEDBACK_PAGE = page("Dexter Drop — Feedback", """
<h1>💬 Send <span class="grad">Feedback</span></h1>
<p class="sub">Bug report, feature idea or anything about Dexter Drop — write it here. You can attach a photo from your phone, or paste a video link in the text. Video files cannot be attached.</p>
<label>Your name / Telegram username (optional)</label>
<input type="text" id="fbName" placeholder="e.g. @yourusername" style="width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px">
<label>Your feedback</label>
<textarea id="fbText" rows="5" placeholder="Write your feedback… (you can paste a video link here)" style="width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px"></textarea>
<label>📷 Attach a photo (optional — photos only, no video)</label>
<input type="file" id="fbPhoto" accept="image/*" style="width:100%;padding:13px;border-radius:13px;border:1px dashed rgba(255,255,255,.3);background:rgba(5,8,18,.5);color:#f2f5ff;font-size:15px">
<button id="fbBtn">📨 Send feedback</button>
<p class="msg" id="msg"></p>
<p class="meta"><a href="/drop-admin/">⬅️ Back to Dexter Drop</a> · <a href="/drop/privacy">🔒 Privacy Policy</a></p>
<script>const msg=document.getElementById('msg');
const fbPhotoData=()=>new Promise(res=>{const f=document.getElementById('fbPhoto').files[0];if(!f)return res('');if(f.size>5*1024*1024)return res('TOO_BIG');const r=new FileReader();r.onload=()=>res(r.result);r.onerror=()=>res('');r.readAsDataURL(f)});
document.getElementById('fbBtn').onclick=async()=>{const t=document.getElementById('fbText').value.trim();
const b=document.getElementById('fbBtn');b.disabled=true;
try{const r=await fetch('/drop/feedback',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:document.getElementById('fbName').value.trim(),text:t,photo:await fbPhotoData()})});
const d=await r.json();if(!d.ok)throw new Error(d.message||'Failed');
document.getElementById('fbText').value='';document.getElementById('fbPhoto').value='';celebrate();msg.className='msg ok';msg.textContent='✅ Feedback sent — thank you!';
}catch(e){msg.className='msg err';msg.textContent='❌ '+e.message}b.disabled=false};</script>
""", music=False)

def upload_page(tok, exp):
    return page("Dexter Drop — Upload", f"""
<h1>🚀 Dexter <span class="grad">Drop</span></h1>
<p class="sub">Upload your file in <b>original quality</b> — no compression, no quality loss.
Keep this page open until it says complete.</p>
<div class="meta">⏳ This link expires: <b id="exp"></b><br>📦 Max file size: 4 GB</div>
<label>Choose file</label><input type="file" id="file">
<label>🔒 Password (optional — download link will ask for it)</label><input type="text" id="pw" placeholder="Leave empty for no password" style="width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px">
<div class="meta" id="fname"></div>
<div class="barwrap" id="bw"><div class="bar" id="bar"></div><div id="barText" style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;color:#fff;text-shadow:0 1px 4px rgba(0,0,0,.8);white-space:nowrap"></div></div>
<button id="btn" disabled>Upload</button>
<div class="linkbox" id="box"></div><p class="msg" id="msg"></p>
<script>
const EXP={exp}*1000,TOK="{tok}",CH=4*1024*1024;
document.getElementById('exp').textContent=new Date(EXP).toLocaleString();
const f=document.getElementById('file'),btn=document.getElementById('btn'),msg=document.getElementById('msg'),
bar=document.getElementById('bar'),bw=document.getElementById('bw'),box=document.getElementById('box');
let picked=null;
const sendChunk=(url,blob,onp)=>new Promise((res,rej)=>{{const x=new XMLHttpRequest();x.open('POST',url);x.upload.onprogress=e=>{{if(e.lengthComputable)onp(e.loaded)}};x.onload=()=>{{try{{res(JSON.parse(x.responseText))}}catch(e){{rej(new Error('Bad response'))}}}};x.onerror=()=>rej(new Error('Network error'));x.send(blob)}});
const human=n=>n>=1073741824?(n/1073741824).toFixed(2)+' GB':n>=1048576?(n/1048576).toFixed(1)+' MB':(n/1024).toFixed(1)+' KB';
f.onchange=()=>{{picked=f.files[0]||null;btn.disabled=!picked;
 document.getElementById('fname').textContent=picked?picked.name+' · '+human(picked.size):''}};
btn.onclick=async()=>{{if(!picked)return;btn.disabled=true;bw.style.display='block';msg.textContent='';
 const total=Math.ceil(picked.size/CH);let done=false;let have=new Set();
 try{{const sr=await fetch('/drop/u/'+TOK+'/status?name='+encodeURIComponent(picked.name)+'&size='+picked.size);
 const sd=await sr.json();
 if(sd.complete){{box.style.display='block';box.innerHTML='⬇️ Download link:<br><a href="'+sd.url+'">'+sd.url+'</a>';
  msg.className='msg ok';msg.textContent='✅ This file is already uploaded completely.';bar.style.width='100%';return}}
 have=new Set(sd.have||[]);
 if(have.size)msg.textContent='↻ Resuming — '+have.size+' of '+total+' parts already uploaded, continuing from there.';
 }}catch(e){{}}
 let next=0,finished=have.size,failed=null;const t0=Date.now();let sentBytes=have.size*CH;const inflight={{}};const liveSent=()=>sentBytes+Object.values(inflight).reduce((a,b)=>a+b,0);setInterval(()=>{{if(!done)show()}},250);
 const show=()=>{{const pct=Math.round(finished/total*100);bar.style.width=pct+'%';
  const sec=(Date.now()-t0)/1000,spd=sec>0.3?human(liveSent()/sec)+'/s':'';
  const lp=Math.min(100,Math.round(liveSent()/picked.size*100));bar.style.width=lp+'%';if(!done)document.getElementById('barText').textContent='⚡ Uploading… '+lp+'% ('+human(Math.min(picked.size,liveSent()))+' / '+human(picked.size)+') '+spd}};
 show();
 async function worker(){{while(next<total&&!failed){{const i=next++;
  if(have.has(i))continue;
  let ok=false;
  for(let t=0;t<5&&!ok&&!failed;t++){{try{{
   const d=await sendChunk('/drop/u/'+TOK+'/chunk?index='+i+'&total='+total+'&size='+picked.size+'&name='+encodeURIComponent(picked.name)+'&pw='+encodeURIComponent(document.getElementById('pw').value),picked.slice(i*CH,(i+1)*CH),loaded=>{{inflight[i]=loaded;show()}});
   if(!d.ok)throw new Error(d.message||'Upload failed');
   ok=true;finished++;sentBytes+=Math.min(CH,picked.size-i*CH);delete inflight[i];show();
   if(d.done){{done=true;box.style.display='block';
    box.innerHTML='⬇️ Download link:<br><a href="'+d.url+'">'+d.url+'</a>';
    msg.className='msg ok';celebrate();msg.textContent='✅ Upload complete — original quality saved. This link works until expiry, then the file auto-deletes.'}}
  }}catch(e){{if(t===4)failed=e;else await new Promise(s=>setTimeout(s,1500*(t+1)))}}}}}}}}
 await Promise.all([worker(),worker(),worker(),worker(),worker(),worker()]);
 if(failed&&!done){{msg.className='msg err';msg.textContent='❌ '+failed.message+' — press Upload again, it will resume.';btn.disabled=false}}
 }}}};
</script>""")

def _safe(name):
    name = re.sub(r"[^A-Za-z0-9._\- ]", "_", os.path.basename(unquote(name or ""))).strip(". ")
    return name[:120] or "file.bin"

def _finish(h, tid, exp, name, size, total, parts, d, m):
    out = os.path.join(d, name)
    host = h.headers.get("Host", "dexterbots.eu.cc")
    url = f"https://{host}/drop/d/{m.group(1)}/{quote(name)}"
    if os.path.isfile(out) and os.path.getsize(out) == size:
        _json(h, 200, {"ok": True, "done": True, "name": name, "size": size, "url": url}); return True
    have = len([x for x in os.listdir(parts) if x.endswith(".part")]) if os.path.isdir(parts) else 0
    if have < total:
        _json(h, 200, {"ok": True, "done": False, "received": have, "total": total}); return True
    with open(out, "wb") as o:
        for i in range(total):
            with open(os.path.join(parts, f"{i:05d}.part"), "rb") as pf:
                shutil.copyfileobj(pf, o, 1024 * 1024)
    shutil.rmtree(parts, ignore_errors=True)
    if os.path.getsize(out) != size:
        os.remove(out)
        _json(h, 500, {"ok": False, "message": "Size mismatch, please upload again"}); return True
    _json(h, 200, {"ok": True, "done": True, "name": name, "size": size, "url": url}); return True


LINKS_FILE = "/home/ubuntu/shortlinks.json" if os.path.isdir("/home/ubuntu") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "shortlinks.json")

def _load_links():
    try:
        with open(LINKS_FILE) as f: return json.load(f)
    except Exception:
        return {}

def _save_links(links):
    tmp = LINKS_FILE + ".tmp"
    with open(tmp, "w") as f: json.dump(links, f)
    os.replace(tmp, LINKS_FILE)


def handle(h):
    """Return True if this request belongs to Drop."""
    u = urlparse(h.path); path = u.path
    if not (path.startswith("/drop/") or path.startswith("/drop-admin") or path.startswith("/s/")):
        return False
    cleanup()
    q = parse_qs(u.query)
    if path == "/drop/short-stats" and h.command == "GET":
        code = q.get("code",[""])[0]
        ent = _load_links().get(code)
        if not ent:
            _json(h,404,{"ok":False,"message":"Link not found"}); return True
        _json(h,200,{"ok":True,"code":code,"url":ent["url"],"clicks":ent.get("clicks",0),"unique_ips":len(ent.get("ips",[]))}); return True
    if path.startswith("/s/") and h.command == "GET":
        code = path[3:].strip("/")
        links = _load_links()
        ent = links.get(code)
        if not ent:
            _html(h, 404, page("Link not found", "<h1>🔗 Link not found</h1><p class=\"sub\">This short link does not exist.</p>", music=False)); return True
        ent["clicks"] = ent.get("clicks", 0) + 1
        ip = h.headers.get("CF-Connecting-IP") or (h.headers.get("X-Forwarded-For","").split(",")[0].strip()) or h.client_address[0]
        ips = ent.setdefault("ips", [])
        if ip and ip not in ips: ips.append(ip)
        _save_links(links)
        h.send_response(302); h.send_header("Location", ent["url"]); h.end_headers(); return True
    if path == "/drop/shorten" and h.command == "POST":
        try:
            body = json.loads(h.rfile.read(min(int(h.headers.get("Content-Length",0)),65536)) or b"{}")
            url = str(body.get("url","")).strip()
            alias = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("alias","")).strip())[:40]
        except Exception:
            _json(h,400,{"ok":False,"message":"Bad request"}); return True
        u2 = urlparse(url)
        if u2.scheme not in ("http","https") or not u2.hostname:
            _json(h,400,{"ok":False,"message":"Paste a valid https:// link"}); return True
        links = _load_links()
        if alias:
            if alias in links:
                _json(h,400,{"ok":False,"message":"That name is already taken — try another"}); return True
            code = alias
        else:
            code = secrets.token_urlsafe(5).replace("-","").replace("_","")[:6]
            while code in links:
                code = secrets.token_urlsafe(5).replace("-","").replace("_","")[:6]
        links[code] = {"url": url, "clicks": 0, "created": int(time.time())}
        _save_links(links)
        host = h.headers.get("Host", "dexterbots.eu.cc")
        _json(h,200,{"ok":True,"url":f"https://{host}/s/{code}","code":code}); return True
    if path.rstrip("/") == "/drop/privacy" and h.command == "GET":
        _html(h, 200, PRIVACY_PAGE); return True
    # admin

    if path.rstrip("/") == "/drop/feedback" and h.command == "GET":
        _html(h, 200, FEEDBACK_PAGE); return True
    if path.rstrip("/") == "/drop/feedback" and h.command == "POST":
        try:
            body = json.loads(h.rfile.read(min(int(h.headers.get("Content-Length",0)),8*1024*1024)) or b"{}")
            text = str(body.get("text","")).strip()[:2000]
            name = str(body.get("name","")).strip()[:100]
            photo = str(body.get("photo",""))
        except Exception:
            _json(h,400,{"ok":False,"message":"Bad request"}); return True
        if photo == "TOO_BIG":
            _json(h,400,{"ok":False,"message":"Photo is over 5 MB — choose a smaller photo"}); return True
        if not text and not photo.startswith("data:image/"):
            _json(h,400,{"ok":False,"message":"Write something first"}); return True
        try:
            with open("/home/ubuntu/drop-feedback.log","a") as fh:
                fh.write(json.dumps({"t":int(time.time()),"name":name,"text":text})+"\n")
        except Exception: pass
        try:
            tok=""
            for line in open("/home/ubuntu/bots/usernamexfather-bot/.env"):
                if line.strip().startswith("BOT_TOKEN="):
                    tok=line.strip().split("=",1)[1].strip().strip("\"'")
            caption="💬 Dexter Drop feedback"+(f" from {name}" if name else "")+("\n\n"+text if text else "")
            if photo.startswith("data:image/"):
                import base64 as _b64
                raw=_b64.b64decode(photo.split(",",1)[1])
                boundary="----dropfb"+secrets.token_hex(8)
                parts=[]
                for k,v in (("chat_id","5855933091"),("caption",caption[:1000])):
                    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
                parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"feedback.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n".encode()+raw+f"\r\n--{boundary}--\r\n".encode())
                req=urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendPhoto",data=b"".join(parts),headers={"Content-Type":f"multipart/form-data; boundary={boundary}"})
            else:
                payload=json.dumps({"chat_id":5855933091,"text":caption}).encode()
                req=urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage",data=payload,headers={"Content-Type":"application/json"})
            urllib.request.urlopen(req,timeout=30).read()
        except Exception: pass
        _json(h,200,{"ok":True}); return True
    if path.rstrip("/") in ("/drop-admin", f"/drop-admin-{ADMIN}"):
        if h.command == "GET": _html(h, 200, ADMIN_PAGE)
        else: _json(h, 405, {"ok": False, "message": "Method not allowed"})
        return True
    if path in ("/drop-admin/generate", f"/drop-admin-{ADMIN}/generate") and h.command == "POST":
        try: hours = float(q.get("hours", ["24"])[0])
        except Exception: hours = 24
        hours = min(max(hours, 0.25), 24 * 30)
        tok, exp = make_token(hours)
        os.makedirs(os.path.join(ROOT, tok.split(".")[0]), exist_ok=True)
        _save_meta(os.path.join(ROOT, tok.split(".")[0]), exp=exp, pw=(_pwhash(q["pw"][0]) if q.get("pw",[""])[0] else None))
        host = h.headers.get("Host", "dexterbots.eu.cc")
        _json(h, 200, {"ok": True, "url": f"https://{host}/drop/u/{tok}/", "exp": exp})
        return True

    if path in ("/drop-admin/fetch", f"/drop-admin-{ADMIN}/fetch") and h.command == "POST":
        try:
            body = json.loads(h.rfile.read(int(h.headers.get("Content-Length", 0))) or b"{}")
            url = str(body.get("url", "")).strip()
            hours = min(max(float(q.get("hours", ["24"])[0]), 0.25), 24 * 30)
        except Exception:
            _json(h, 400, {"ok": False, "message": "Bad request"}); return True
        # Google Drive share -> direct download
        mdrive = re.search(r"drive\.google\.com/file/d/([A-Za-z0-9_-]+)", url) or re.search(r"[?&]id=([A-Za-z0-9_-]+)", url) if "drive.google" in url else None
        if mdrive:
            url = f"https://drive.google.com/uc?export=download&id={mdrive.group(1)}&confirm=t"
        u2 = urlparse(url)
        if u2.scheme not in ("http", "https") or not u2.hostname:
            _json(h, 400, {"ok": False, "message": "Only http/https links work"}); return True
        try:
            for info in socket.getaddrinfo(u2.hostname, None):
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    _json(h, 400, {"ok": False, "message": "That link points to a private address"}); return True
        except Exception:
            _json(h, 400, {"ok": False, "message": "Cannot resolve that link"}); return True
        tok, exp = make_token(hours); tid = tok.split(".")[0]
        d = os.path.join(ROOT, tid); os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, ".fetching")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                cd = resp.headers.get("Content-Disposition", "")
                mname = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', cd)
                name = _safe(mname.group(1)) if mname else _safe(os.path.basename(u2.path) or "file.bin")
                if "." not in name: name += ".bin"
                total = 0
                with open(tmp, "wb") as o:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk: break
                        total += len(chunk)
                        if total > MAX_FILE: raise ValueError("File is over the 4 GB server limit")
                        if total > shutil.disk_usage("/").free - RESERVE: raise ValueError("Server storage is full right now")
                        o.write(chunk)
            if total == 0: raise ValueError("Downloaded file is empty — link may need login/permission")
            os.rename(tmp, os.path.join(d, name))
            _save_meta(d, exp=exp, name=name, size=total, pw=(_pwhash(str(body.get("pw",""))) if body.get("pw") else None))
            host = h.headers.get("Host", "dexterbots.eu.cc")
            _json(h, 200, {"ok": True, "name": name, "size": total, "exp": exp,
                           "url": f"https://{host}/drop/d/{tok}/{quote(name)}"})
        except Exception as e:
            shutil.rmtree(d, ignore_errors=True)
            _json(h, 502, {"ok": False, "message": str(e)[:200]})
        return True
    m = re.match(r"^/drop/u/([^/]+)/?$", path)
    if m and h.command == "GET":
        p = parse_token(m.group(1))
        if not p or time.time() > p[1]:
            _html(h, 410, page("Link expired", "<h1>⏳ Link expired</h1><p class='sub'>This upload link has expired and its file was auto-deleted. Ask for a new link.</p>"))
        else:
            _html(h, 200, upload_page(m.group(1), p[1]))
        return True
    m = re.match(r"^/drop/u/([^/]+)/status$", path)
    if m and h.command == "GET":
        p = parse_token(m.group(1))
        if not p or time.time() > p[1]:
            _json(h, 410, {"ok": False, "message": "Link expired"}); return True
        d = os.path.join(ROOT, p[0]); parts = os.path.join(d, "parts")
        name = _safe(q.get("name", [""])[0])
        try: size = int(q.get("size", ["0"])[0])
        except Exception: size = 0
        done_file = os.path.join(d, name)
        if name and os.path.isfile(done_file) and os.path.getsize(done_file) == size and size > 0:
            host = h.headers.get("Host", "dexterbots.eu.cc")
            _json(h, 200, {"ok": True, "complete": True,
                           "url": f"https://{host}/drop/d/{m.group(1)}/{quote(name)}"}); return True
        have = []
        meta_ok = False
        try:
            meta = json.load(open(os.path.join(d, "meta.json")))
            meta_ok = meta.get("name") == name and meta.get("size") == size
        except Exception:
            pass
        if meta_ok and os.path.isdir(parts):
            have = sorted(int(x[:5]) for x in os.listdir(parts) if x.endswith(".part"))
        _json(h, 200, {"ok": True, "complete": False, "have": have}); return True
    m = re.match(r"^/drop/u/([^/]+)/chunk$", path)
    if m and h.command == "POST":
        p = parse_token(m.group(1))
        if not p or time.time() > p[1]:
            return _json(h, 410, {"ok": False, "message": "Link expired"}) or True
        tid, exp = p
        try:
            index = int(q["index"][0]); total = int(q["total"][0]); size = int(q["size"][0])
        except Exception:
            return _json(h, 400, {"ok": False, "message": "Bad request"}) or True
        name = _safe(q.get("name", ["file.bin"])[0])
        length = int(h.headers.get("Content-Length", 0))
        if size > MAX_FILE:
            return _json(h, 413, {"ok": False, "message": "File is over the 4 GB server limit"}) or True
        if length > CHUNK_MAX or index < 0 or index >= total or total > 4096:
            return _json(h, 400, {"ok": False, "message": "Bad chunk"}) or True
        free = shutil.disk_usage("/").free
        if size > free - RESERVE:
            return _json(h, 507, {"ok": False, "message": "Server storage is full right now"}) or True
        d = os.path.join(ROOT, tid); parts = os.path.join(d, "parts")
        os.makedirs(parts, exist_ok=True)
        _save_meta(d, exp=exp, name=name, size=size, pw=(_pwhash(q["pw"][0]) if q.get("pw",[""])[0] else None))
        data = h.rfile.read(length)
        open(os.path.join(parts, f"{index:05d}.part"), "wb").write(data)
        with _lock_for(tid):
            return _finish(h, tid, exp, name, size, total, parts, d, m)
    m = re.match(r"^/drop/d/([^/]+)/(.+)$", path)
    if m and h.command in ("GET", "HEAD"):
        p = parse_token(m.group(1))
        if not p or time.time() > p[1]:
            _html(h, 410, page("Link expired", "<h1>⏳ Link expired</h1><p class='sub'>This file has expired and was auto-deleted.</p>")); return True
        name = _safe(m.group(2))
        ddir = os.path.join(ROOT, p[0])
        if not _unlocked(h, q, p[0], ddir):
            wrong = "<p class='msg err'>❌ Wrong password, try again.</p>" if q.get("pw") else ""
            _html(h, 401, page("Password required", f"""
<h1>🔒 Password <span class="grad">required</span></h1>
<p class="sub">This file is password protected. Enter the password to open it.</p>{wrong}
<form method="GET"><label>Password</label>
<input type="password" name="pw" autofocus style="width:100%;padding:13px;border-radius:13px;border:1px solid rgba(255,255,255,.18);background:rgba(5,8,18,.65);color:#f2f5ff;font-size:15px">
<button type="submit">🔓 Open file</button></form>""", music=False)); return True
        fp = os.path.join(ddir, name)
        if not os.path.isfile(fp):
            _html(h, 404, page("Not found", "<h1>Not found</h1><p class='sub'>No file here yet. Upload first, then use the download link.</p>")); return True
        size = os.path.getsize(fp)
        import mimetypes
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        if "dl" not in q and "raw" not in q:
            pws = ("&pw="+quote(q["pw"][0])) if q.get("pw",[""])[0] else ""
            raw = f"/drop/d/{m.group(1)}/{quote(name)}?raw=1{pws}"
            dl = f"/drop/d/{m.group(1)}/{quote(name)}?dl=1{pws}"
            if mime.startswith("video/"):
                player = f'<video controls autoplay playsinline style="width:100%;border-radius:16px;background:#000" src="{raw}"></video>'
            elif mime.startswith("audio/"):
                player = f'<audio controls autoplay style="width:100%" src="{raw}"></audio>'
            elif mime.startswith("image/"):
                player = f'<img style="width:100%;border-radius:16px" src="{raw}">'
            else:
                player = "<p class='sub'>This file type cannot stream in the browser — use the download button.</p>"
            mb = size / 1048576
            _html(h, 200, page("Dexter Drop — Watch", f"""
<h1>🎬 Dexter <span class="grad">Drop</span></h1>
<p class="sub"><b>{name}</b> · {mb:.1f} MB · stream it here, or download it below.</p>
{player}
<a href="{dl}"><button>⬇️ Download file</button></a>""", music=False))
            return True
        start, end = 0, size - 1
        rng = h.headers.get("Range", "")
        if rng.startswith("bytes="):
            try:
                a, _, b = rng[6:].partition("-")
                if a: start = int(a)
                if b: end = min(int(b), size - 1)
                if not a and b: start = max(0, size - int(b))
            except Exception:
                start, end = 0, size - 1
        length = end - start + 1
        h.send_response(206 if rng else 200)
        h.send_header("Content-Type", mime)
        if "dl" in q:
            h.send_header("Content-Disposition", f'attachment; filename="{name}"')
        else:
            h.send_header("Content-Disposition", f'inline; filename="{name}"')
        h.send_header("Content-Length", str(length))
        h.send_header("Accept-Ranges", "bytes")
        if rng: h.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        h.end_headers()
        if h.command == "GET":
            with open(fp, "rb") as fh:
                fh.seek(start); left = length
                while left > 0:
                    chunk = fh.read(min(1024 * 1024, left))
                    if not chunk: break
                    h.wfile.write(chunk); left -= len(chunk)
        return True
    _html(h, 404, page("Not found", "<h1>Not found</h1>"))
    return True
