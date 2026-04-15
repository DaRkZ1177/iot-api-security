import streamlit as st
import requests
import time
from streamlit_autorefresh import st_autorefresh
import streamlit.components.v1 as components

API = "http://127.0.0.1:8000"

st.set_page_config(page_title="IoT SecOps", layout="wide", initial_sidebar_state="collapsed")
st_autorefresh(interval=3000, key="refresh")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@600;700&display=swap');
html,body,[data-testid="stAppViewContainer"]{
    background:#080c10!important;
    background-image:linear-gradient(rgba(0,255,136,0.015) 1px,transparent 1px),
    linear-gradient(90deg,rgba(0,255,136,0.015) 1px,transparent 1px)!important;
    background-size:40px 40px!important;
}
[data-testid="stHeader"]{display:none!important;}
.block-container{padding:0!important;margin:0!important;max-width:100%!important;}
#MainMenu,footer,header{display:none!important;}
[data-testid="stVerticalBlock"]{gap:0!important;padding:0!important;}
[data-testid="element-container"]{margin:0!important;padding:0!important;}

/* Hide the real Streamlit buttons visually but keep them functional */
div[data-testid="stHorizontalBlock"]{
    position:absolute!important;
    opacity:0!important;
    pointer-events:none!important;
    height:0!important;
    overflow:hidden!important;
}
</style>
""", unsafe_allow_html=True)

# AUTH
@st.cache_data
def get_token(did, key):
    try:
        return requests.post(f"{API}/auth", json={"device_id":did,"api_key":key}).json().get("token")
    except: return None

tokens = {
    "device_1": get_token("device_1","key123"),
    "device_2": get_token("device_2","key456"),
    "device_3": get_token("device_3","key789"),
}

# FETCH
try:
    metrics = requests.get(f"{API}/metrics").json()
    events  = requests.get(f"{API}/events").json()["events"]
except:
    metrics = {"total_requests":0,"blocked_requests":0,"anomalies":0,
               "attack_attempts":0,"unique_ips":0,"threat_level":"LOW"}
    events = []

m  = metrics
tl = m["threat_level"]

# HISTORY
if "history" not in st.session_state:
    st.session_state.history = []
st.session_state.history.append(m["total_requests"])
st.session_state.history = st.session_state.history[-40:]
history = st.session_state.history

# EVENTS
type_counts = {}
for e in events:
    t = e.get("type","unknown")
    type_counts[t] = type_counts.get(t,0) + 1
mqtt_total = sum(type_counts.get(k,0) for k in
    ["mqtt_flood","mqtt_topic_hijack","mqtt_wildcard","mqtt_retained","mqtt_will_abuse"])

EVENT_STYLES = {
    "rate_limit":        ("#ff3b3b","RATE-LIMIT","HTTP"),
    "anomaly":           ("#ffaa00","ANOMALY",   "HTTP"),
    "ip_blocked":        ("#ff6b35","IP-BLOCK",  "HTTP"),
    "mqtt_flood":        ("#00aaff","FLOOD",     "MQTT"),
    "mqtt_topic_hijack": ("#bf5fff","HIJACK",    "MQTT"),
    "mqtt_wildcard":     ("#bf5fff","WILDCARD",  "MQTT"),
    "mqtt_retained":     ("#bf5fff","RETAINED",  "MQTT"),
    "mqtt_will_abuse":   ("#bf5fff","WILL-ABUSE","MQTT"),
}

feed_rows = ""
for ev in reversed(events[-12:]):
    etype = ev.get("type","unknown")
    color,label,proto = EVENT_STYLES.get(etype,("#555",etype.upper()[:10],"???"))
    ip = ev.get("ip", ev.get("client_id","?"))
    ts = ev.get("time","??:??:??")
    extra = ""
    if etype == "ip_blocked":
        extra = f" · {ev.get('remaining','?')}s"
    elif etype == "mqtt_topic_hijack":
        extra = f" · {ev.get('topic','?')}"
    feed_rows += f"""<div class="feed-row">
  <span class="tag" style="color:{color};border-color:{color}44">{label}</span>
  <span class="ptag">{proto}</span>
  <span class="fip">{ip}{extra}</span>
  <span class="fts">{ts}</span>
</div>"""

if tl == "HIGH":
    bc,bg,bl,bx = "#ff3b3b","rgba(255,59,59,0.08)","⚠ CRITICAL — ACTIVE THREAT DETECTED","animation:blink 1s step-end infinite;"
elif tl == "MEDIUM":
    bc,bg,bl,bx = "#ffaa00","rgba(255,170,0,0.08)","◈ ELEVATED — SUSPICIOUS ACTIVITY","";
else:
    bc,bg,bl,bx = "#00ff88","rgba(0,255,136,0.06)","◉ NOMINAL — ALL SYSTEMS SECURE",""

pts    = "[" + ",".join(str(max(v,0)) for v in history) + "]"
labels = "[" + ",".join(f'"{i}"' for i in range(len(history))) + "]"
feed_html = feed_rows if events else '<div class="no-alert">NO ALERTS — SYSTEM NOMINAL</div>'
tok1 = tokens.get("device_1","")

dashboard_html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@600;700&display=swap" rel="stylesheet">
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{background:#080c10;color:#00ff88;font-family:'Share Tech Mono',monospace;
     background-image:linear-gradient(rgba(0,255,136,0.015) 1px,transparent 1px),
     linear-gradient(90deg,rgba(0,255,136,0.015) 1px,transparent 1px);
     background-size:40px 40px;padding:16px 24px;}}
.hdr{{display:flex;justify-content:space-between;align-items:center;
      border-bottom:1px solid rgba(0,255,136,0.15);padding-bottom:10px;margin-bottom:8px;}}
.logo{{font-family:'Rajdhani',sans-serif;font-size:22px;font-weight:700;color:#00ff88;letter-spacing:0.12em;}}
.sub{{font-size:9px;color:#2a5040;letter-spacing:0.2em;text-transform:uppercase;margin-top:2px;}}
.badges{{display:flex;gap:7px;align-items:center;}}
.badge{{font-size:9px;color:#2a5040;border:1px solid #1a3328;padding:3px 10px;border-radius:2px;letter-spacing:0.12em;}}
.dot{{display:inline-block;width:6px;height:6px;background:#00ff88;border-radius:50%;margin-right:5px;animation:pulse 2s infinite;}}
@keyframes pulse{{0%,100%{{opacity:1;box-shadow:0 0 5px #00ff88}}50%{{opacity:.25;box-shadow:none}}}}
@keyframes blink{{50%{{border-left-color:transparent}}}}
.banner{{font-size:11px;letter-spacing:0.22em;text-transform:uppercase;padding:7px 16px;
         border-radius:2px;margin-bottom:8px;color:{bc};background:{bg};
         border:1px solid {bc}44;border-left:3px solid {bc};{bx}}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:8px;}}
.card{{background:#0b1117;border:1px solid #172220;border-top:2px solid;padding:8px 14px 6px;border-radius:2px;}}
.clbl{{font-size:8px;color:#2a5040;letter-spacing:0.18em;text-transform:uppercase;margin-bottom:2px;}}
.cval{{font-family:'Rajdhani',sans-serif;font-size:36px;font-weight:700;line-height:1;}}
.csub{{font-size:8px;color:#1a3028;margin-top:1px;}}
.slbl{{font-size:9px;color:#2a5040;letter-spacing:0.2em;text-transform:uppercase;margin:6px 0 4px;}}
.btnrow{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:8px;}}
.btn{{font-family:'Share Tech Mono',monospace;font-size:10px;letter-spacing:0.12em;
      text-transform:uppercase;padding:8px 10px;border-radius:2px;cursor:pointer;
      background:transparent;width:100%;transition:background .15s,border-color .15s;}}
.btn-g{{border:1px solid #00ff8855;color:#00ff88;}}
.btn-g:hover{{background:rgba(0,255,136,0.08);border-color:#00ff88;}}
.btn-g:active{{background:rgba(0,255,136,0.15);}}
.btn-r{{border:1px solid #ff3b3b55;color:#ff3b3b;}}
.btn-r:hover{{background:rgba(255,59,59,0.08);border-color:#ff3b3b;}}
.btn-r:active{{background:rgba(255,59,59,0.15);}}
.btn-a{{border:1px solid #ffaa0055;color:#ffaa00;}}
.btn-a:hover{{background:rgba(255,170,0,0.08);border-color:#ffaa00;}}
.btn-a:active{{background:rgba(255,170,0,0.15);}}
.btn:disabled{{opacity:0.4;cursor:wait;}}
.status-msg{{font-size:9px;color:#2a5040;letter-spacing:0.1em;margin-bottom:4px;height:14px;}}
.main{{display:grid;grid-template-columns:3fr 2fr;gap:12px;}}
.chart-box{{background:#0b1117;border:1px solid #172220;border-radius:2px;padding:10px;height:200px;}}
.proto-row{{display:flex;align-items:center;gap:10px;margin:3px 0;font-size:9px;}}
.proto-lbl{{color:#2a5040;width:44px;letter-spacing:0.1em;}}
.proto-bg{{flex:1;height:3px;background:#172220;border-radius:1px;}}
.proto-fill{{height:3px;border-radius:1px;}}
.proto-val{{width:36px;text-align:right;font-size:9px;}}
.tgrid{{display:grid;grid-template-columns:1fr 1fr;gap:5px;margin-bottom:6px;}}
.tpill{{background:#0b1117;border:1px solid #172220;border-radius:2px;padding:5px 10px;
        display:flex;justify-content:space-between;align-items:center;}}
.tname{{font-size:8px;letter-spacing:0.1em;text-transform:uppercase;}}
.tnum{{font-family:'Rajdhani',sans-serif;font-size:22px;font-weight:600;line-height:1;}}
.feed-box{{border:1px solid #172220;border-radius:2px;overflow:hidden;background:#080c10;}}
.feed-row{{display:grid;grid-template-columns:74px 42px 1fr 58px;align-items:center;
           gap:6px;padding:4px 8px;border-bottom:1px solid #080c10;background:#0d1117;}}
.tag{{font-size:8px;padding:2px 4px;border-radius:1px;text-align:center;letter-spacing:0.07em;
      border:1px solid;overflow:hidden;white-space:nowrap;}}
.ptag{{font-size:8px;color:#1e4030;border:1px solid #172220;padding:2px 4px;border-radius:1px;text-align:center;}}
.fip{{font-size:9px;color:#3a7055;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}}
.fts{{font-size:8px;color:#1a3028;text-align:right;white-space:nowrap;}}
.no-alert{{font-size:10px;color:#1a3028;border:1px solid #172220;padding:11px 14px;border-radius:2px;letter-spacing:0.1em;}}
.ftr{{display:flex;justify-content:space-between;border-top:1px solid #172220;
      padding-top:6px;margin-top:8px;font-size:8px;color:#1a3028;letter-spacing:0.14em;}}
</style>
</head>
<body>

<div class="hdr">
  <div>
    <div class="logo">&#9632; IoT SecOps</div>
    <div class="sub">Intrusion Detection &amp; Monitoring System</div>
  </div>
  <div class="badges">
    <div class="badge"><span class="dot"></span>LIVE</div>
    <div class="badge">HTTP &middot; MQTT</div>
    <div class="badge">{m['unique_ips']} DEVICES</div>
  </div>
</div>

<div class="banner">{bl}</div>

<div class="cards">
  <div class="card" style="border-top-color:#00ff88">
    <div class="clbl">Total Requests</div>
    <div class="cval" style="color:#00ff88">{m['total_requests']}</div>
    <div class="csub">all time</div>
  </div>
  <div class="card" style="border-top-color:#ff3b3b">
    <div class="clbl">Blocked</div>
    <div class="cval" style="color:#ff3b3b">{m['blocked_requests']}</div>
    <div class="csub">requests denied</div>
  </div>
  <div class="card" style="border-top-color:#ffaa00">
    <div class="clbl">Anomalies</div>
    <div class="cval" style="color:#ffaa00">{m['anomalies']}</div>
    <div class="csub">burst events</div>
  </div>
  <div class="card" style="border-top-color:#ff6b35">
    <div class="clbl">Attacks</div>
    <div class="cval" style="color:#ff6b35">{m['attack_attempts']}</div>
    <div class="csub">flood attempts</div>
  </div>
  <div class="card" style="border-top-color:#00aaff">
    <div class="clbl">Devices</div>
    <div class="cval" style="color:#00aaff">{m['unique_ips']}</div>
    <div class="csub">unique IPs</div>
  </div>
</div>

<div class="slbl">&#9658; Attack simulation console</div>
<div id="status" class="status-msg"></div>
<div class="btnrow">
  <button id="btn-normal" class="btn btn-g" onclick="doNormal()">[ TX ] Send Normal Request</button>
  <button id="btn-flood"  class="btn btn-r" onclick="doFlood()">[ !! ] Simulate Flood Attack</button>
  <button id="btn-sus"    class="btn btn-a" onclick="doSus()">[ ~~ ] Suspicious Pattern</button>
</div>
<div style="display:flex;justify-content:flex-end;margin-bottom:6px;">
  <button class="btn" style="border:1px solid #2a5040;color:#2a5040;width:auto;padding:4px 14px;font-size:8px;"
          onclick="doReset()">[ RST ] Reset System</button>
</div>

<div class="main">
  <div>
    <div class="slbl">&#9658; Live traffic &mdash; requests over time</div>
    <div class="chart-box"><canvas id="chart"></canvas></div>
    <div style="margin-top:5px;">
      <div class="proto-row">
        <span class="proto-lbl">HTTP</span>
        <div class="proto-bg"><div class="proto-fill" style="width:100%;background:#00ff88;"></div></div>
        <span class="proto-val" style="color:#00ff88">{m['total_requests']}</span>
      </div>
      <div class="proto-row">
        <span class="proto-lbl">MQTT</span>
        <div class="proto-bg"><div class="proto-fill" style="width:0%;background:#00aaff;"></div></div>
        <span class="proto-val" style="color:#2a5040">—</span>
      </div>
    </div>
  </div>
  <div>
    <div class="slbl">&#9658; Event breakdown (last 20s)</div>
    <div class="tgrid">
      <div class="tpill"><span class="tname" style="color:#ff3b3b">Rate limit</span><span class="tnum" style="color:#ff3b3b">{type_counts.get('rate_limit',0)}</span></div>
      <div class="tpill"><span class="tname" style="color:#ffaa00">Anomaly</span><span class="tnum" style="color:#ffaa00">{type_counts.get('anomaly',0)}</span></div>
      <div class="tpill"><span class="tname" style="color:#ff6b35">IP blocked</span><span class="tnum" style="color:#ff6b35">{type_counts.get('ip_blocked',0)}</span></div>
      <div class="tpill"><span class="tname" style="color:#00aaff">MQTT</span><span class="tnum" style="color:#00aaff">{mqtt_total}</span></div>
    </div>
    <div class="slbl">&#9658; Security event feed</div>
    <div class="feed-box">{feed_html}</div>
  </div>
</div>

<div class="ftr">
  <span>IOT-SECOPS v2.0 &middot; REFRESH 3s</span>
  <span>PROTOCOLS: HTTP/REST &middot; MQTT [PENDING]</span>
  <span>UPTIME: ACTIVE</span>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js"></script>
<script>
// Chart
new Chart(document.getElementById('chart'), {{
  type:'line',
  data:{{
    labels:{labels},
    datasets:[{{data:{pts},borderColor:'#00ff88',borderWidth:1.5,
               backgroundColor:'rgba(0,255,136,0.06)',fill:true,tension:0.4,pointRadius:0}}]
  }},
  options:{{responsive:true,maintainAspectRatio:false,animation:false,
    plugins:{{legend:{{display:false}}}},
    scales:{{x:{{display:false}},
      y:{{min:0,grid:{{color:'rgba(0,255,136,0.04)'}},
         ticks:{{color:'#2a5040',font:{{size:9,family:'Share Tech Mono, monospace'}},maxTicksLimit:4,padding:4}},
         border:{{display:false}}}}}}}}
}});

const API  = 'http://127.0.0.1:8000';
const TOK1 = '{tok1}';
const TOK2 = '{tokens.get("device_2","")}';
const H1   = {{'Content-Type':'application/json','X-Forwarded-For':'192.168.1.10','Authorization':'Bearer '+TOK1}};
const H2   = {{'Content-Type':'application/json','X-Forwarded-For':'192.168.1.20','Authorization':'Bearer '+TOK2}};
const body = JSON.stringify({{temperature:25}});

function setStatus(msg) {{ document.getElementById('status').textContent = msg; }}
function disableAll(v) {{
  ['btn-normal','btn-flood','btn-sus'].forEach(id => document.getElementById(id).disabled = v);
}}

async function doReset() {{
  await fetch(API+'/reset', {{method:'POST'}}).catch(()=>{{}});
  setStatus('✓ system reset — all counters cleared');
}}

async function doNormal() {{
  disableAll(true); setStatus('► sending request...');
  await fetch(API+'/data', {{method:'POST',headers:H1,body}});
  setStatus('✓ request sent'); disableAll(false);
}}

async function doFlood() {{
  disableAll(true);
  // Uses IP .10 — separate from suspicious pattern (.20)
  // Always fires enough to guarantee anomaly + rate limit + block
  // regardless of prior window state
  const fireOne = () => fetch(API+'/data', {{method:'POST',headers:H1,body}}).catch(()=>{{}});

  // Stage 1 — 10 rapid requests → anomaly fires (threshold 8/sec) → MEDIUM
  setStatus('► stage 1/3 — anomaly...');
  await Promise.all(Array.from({{length:10}}, fireOne));
  await new Promise(r=>setTimeout(r,300));

  // Stage 2 — 15 more in same window → 25 total > rate limit (20/5s) → HIGH + block
  setStatus('► stage 2/3 — rate limit...');
  await Promise.all(Array.from({{length:15}}, fireOne));
  await new Promise(r=>setTimeout(r,300));

  // Stage 3 — hit blocked IP → ip_blocked events in feed
  setStatus('► stage 3/3 — IP blocked...');
  await Promise.all(Array.from({{length:5}}, fireOne));

  setStatus('✓ anomaly → rate limit → IP blocked');
  disableAll(false);
}}

async function doSus() {{
  disableAll(true);
  // Uses IP .20 — completely separate counter from flood (.10)
  // 9 requests in ~800ms → always above ANOMALY_THRESHOLD (8/sec)
  // but total stays well below RATE_LIMIT (20/5s) — so never goes red
  setStatus('► suspicious pattern — anomaly only...');
  for(let i=0;i<9;i++) {{
    fetch(API+'/data', {{method:'POST',headers:H2,body}}).catch(()=>{{}});
    await new Promise(r=>setTimeout(r,80));
  }}
  setStatus('✓ suspicious pattern done — should show MEDIUM only');
  disableAll(false);
}}
</script>
</body>
</html>"""

components.html(dashboard_html, height=820, scrolling=False)
