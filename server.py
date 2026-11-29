#!/usr/bin/env python3
"""VPanel backend.

  python server.py                 -> http://localhost:5000   (login: admin / admin)
  python server.py --reset-admin   -> reset the admin account to admin / admin

Nodes connect OUT to the panel with a small agent (one command on the VPS), or
the owner can add a server with SSH password/key (needs paramiko).
"""
import os, re, sys, json, time, glob, hashlib, secrets, sqlite3, threading, urllib.parse
from functools import wraps
import requests
from flask import Flask, request, jsonify, session, redirect, send_from_directory, send_file, g, Response
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

try:
    import paramiko
except ImportError:
    paramiko = None

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("VPANEL_DATA", BASE)
UPLOADS = os.path.join(DATA, "uploads")
os.makedirs(UPLOADS, exist_ok=True)
DB = os.path.join(DATA, "vpanel.db")
KEYFILE = os.path.join(DATA, ".secret")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", 5000))
BASE_URL = os.environ.get("BASE_URL", f"http://localhost:{PORT}")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~\-/]*)?$")

if not os.path.exists(KEYFILE):
    with open(KEYFILE, "wb") as f:
        f.write(Fernet.generate_key() + b"\n" + secrets.token_hex(32).encode())
    os.chmod(KEYFILE, 0o600)
_k = open(KEYFILE, "rb").read().split(b"\n")
FERNET, SECRET = Fernet(_k[0]), _k[1].decode()

app = Flask(__name__, static_folder=None)
app.secret_key = SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=10 * 1024 * 1024)
if os.environ.get("TRUST_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

OAUTH = {
    "google": dict(
        id=os.environ.get("GOOGLE_CLIENT_ID"), secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
        auth="https://accounts.google.com/o/oauth2/v2/auth", token="https://oauth2.googleapis.com/token",
        info="https://openidconnect.googleapis.com/v1/userinfo", scope="openid email profile"),
    "discord": dict(
        id=os.environ.get("DISCORD_CLIENT_ID"), secret=os.environ.get("DISCORD_CLIENT_SECRET"),
        auth="https://discord.com/api/oauth2/authorize", token="https://discord.com/api/oauth2/token",
        info="https://discord.com/api/users/@me", scope="identify email"),
}

# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, timeout=15)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def _close(_):
    d = g.pop("db", None)
    if d: d.close()

DEFAULTS = dict(staff_power="1", staff_console="1", staff_password="0", allow_register="1", panel_url="",
                bg_mode="none", bg_url="", bg_ver="0", bg_blur="8", bg_dim="55", glass="82", gblur="12", accent="")
APPK = ("bg_mode", "bg_url", "bg_ver", "bg_blur", "bg_dim", "glass", "gblur", "accent")

def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT,
        role TEXT DEFAULT 'staff', provider TEXT DEFAULT 'local', avatar TEXT, created REAL, must_change INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, port INTEGER DEFAULT 22,
        username TEXT, auth TEXT, secret TEXT, customer TEXT, assigned INTEGER, created REAL,
        mode TEXT DEFAULT 'ssh', token_hash TEXT, token_enc TEXT, last_seen REAL, last_ip TEXT, stats TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, who TEXT, action TEXT);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    """)
    for stmt in ("ALTER TABLE users ADD COLUMN must_change INTEGER DEFAULT 0",
                 "ALTER TABLE servers ADD COLUMN mode TEXT DEFAULT 'ssh'", "ALTER TABLE servers ADD COLUMN token_hash TEXT",
                 "ALTER TABLE servers ADD COLUMN token_enc TEXT", "ALTER TABLE servers ADD COLUMN last_seen REAL",
                 "ALTER TABLE servers ADD COLUMN last_ip TEXT", "ALTER TABLE servers ADD COLUMN stats TEXT"):
        try: c.execute(stmt)
        except sqlite3.OperationalError: pass
    for k, v in DEFAULTS.items(): c.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
    if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        c.execute("INSERT INTO users(name,email,pw,role,provider,created,must_change) VALUES('Admin','admin',?, 'owner','local',?,1)",
                  (generate_password_hash("admin"), time.time()))
    c.commit(); c.close()

def reset_admin(pw="admin"):
    init_db()
    c = sqlite3.connect(DB)
    if c.execute("SELECT 1 FROM users WHERE email='admin'").fetchone():
        c.execute("UPDATE users SET pw=?, role='owner', must_change=?, provider='local' WHERE email='admin'", (generate_password_hash(pw), 1 if pw == "admin" else 0))
    else:
        c.execute("INSERT INTO users(name,email,pw,role,provider,created,must_change) VALUES('Admin','admin',?,'owner','local',?,?)",
                  (generate_password_hash(pw), time.time(), 1 if pw == "admin" else 0))
    c.commit(); c.close()
    print(f"Admin login reset ->  username: admin   password: {pw}")

def sget(k):
    r = db().execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return r["v"] if r else DEFAULTS.get(k, "")

def sset(k, v): db().execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)))
def setting(k): return sget(k) == "1"

def audit(action, who=None):
    if who is None:
        who = "system"
        u = session.get("uid")
        if u:
            r = db().execute("SELECT name FROM users WHERE id=?", (u,)).fetchone()
            who = r["name"] if r else "?"
    db().execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (time.time(), who, action)); db().commit()

def appearance():
    a = {k: sget(k) for k in APPK}
    for k in ("bg_blur", "bg_dim", "glass", "gblur"):
        try: a[k] = int(a[k])
        except ValueError: a[k] = int(DEFAULTS[k])
    return a

# ---------------------------------------------------------------- auth helpers
def me():
    uid = session.get("uid")
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        u = me()
        if not u: return jsonify(error="Not signed in"), 401
        g.user = u
        return f(*a, **k)
    return w

def owner_only(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if g.user["role"] != "owner": return jsonify(error="Owner only"), 403
        return f(*a, **k)
    return w

def pub(u): return dict(id=u["id"], name=u["name"], email=u["email"], role=u["role"], provider=u["provider"], avatar=u["avatar"], must_change=bool(u["must_change"]))

def make_user(name, email, pw=None, provider="local", avatar=None):
    cur = db().execute("INSERT INTO users(name,email,pw,role,provider,avatar,created) VALUES(?,?,?,?,?,?,?)",
        (name, email.lower(), generate_password_hash(pw) if pw else None, "staff", provider, avatar, time.time()))
    db().commit()
    return cur.lastrowid

ATT = {}
def throttled(key, limit=10, win=300):
    now = time.time(); a = [t for t in ATT.get(key, []) if now - t < win]; ATT[key] = a
    return len(a) >= limit
def failed(key): ATT.setdefault(key, []).append(time.time())

@app.post("/api/register")
def register():
    if not setting("allow_register"): return jsonify(error="Registration is closed. Ask the owner for an account."), 403
    d = request.get_json(force=True)
    name, email, pw = (d.get("name") or "").strip(), (d.get("email") or "").strip().lower(), d.get("password") or ""
    if not name or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email): return jsonify(error="Enter a name and a valid email"), 400
    if len(pw) < 8: return jsonify(error="Password must be at least 8 characters"), 400
    if db().execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): return jsonify(error="Email already registered"), 409
    session["uid"] = make_user(name, email, pw); audit("Registered account")
    return jsonify(user=pub(me()))

@app.post("/api/login")
def login():
    d = request.get_json(force=True)
    ip = request.remote_addr
    if throttled(ip): return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    ident = (d.get("email") or d.get("username") or "").strip().lower()
    u = db().execute("SELECT * FROM users WHERE email=?", (ident,)).fetchone()
    if not u or not u["pw"] or not check_password_hash(u["pw"], d.get("password") or ""):
        failed(ip); time.sleep(0.5); return jsonify(error="Wrong username or password"), 401
    session.clear(); session["uid"] = u["id"]; audit("Signed in")
    return jsonify(user=pub(u))

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/me")
def whoami():
    u = me()
    adm = db().execute("SELECT must_change FROM users WHERE email='admin'").fetchone()
    return jsonify(user=pub(u) if u else None, oauth={k: bool(v["id"] and v["secret"]) for k, v in OAUTH.items()},
                   ssh=bool(paramiko), appearance=appearance(), register=setting("allow_register"),
                   default_admin=bool(adm and adm["must_change"]),
                   settings=dict({k: setting(k) for k in ("staff_power", "staff_console", "staff_password")},
                                 **({"allow_register": setting("allow_register"), "panel_url": sget("panel_url")} if u and u["role"] == "owner" else {})) if u else {})

@app.post("/api/account/password")
@login_required
def account_password():
    d = request.get_json(force=True)
    new = d.get("new") or ""
    if g.user["pw"] and not check_password_hash(g.user["pw"], d.get("current") or ""):
        return jsonify(error="Current password is wrong"), 403
    if len(new) < 8 or new.lower() == "admin": return jsonify(error="New password must be 8+ characters"), 400
    db().execute("UPDATE users SET pw=?, must_change=0 WHERE id=?", (generate_password_hash(new), g.user["id"])); db().commit()
    audit("Changed own password"); return jsonify(ok=True)

@app.get("/auth/<prov>")
def oauth_start(prov):
    p = OAUTH.get(prov)
    if not p or not p["id"]: return redirect("/?err=" + urllib.parse.quote(f"{prov.title()} login is not configured yet. Owner: see README."))
    st = secrets.token_urlsafe(16); session["oauth_state"] = st
    q = dict(client_id=p["id"], redirect_uri=f"{BASE_URL}/auth/{prov}/callback", response_type="code", scope=p["scope"], state=st)
    return redirect(p["auth"] + "?" + urllib.parse.urlencode(q))

@app.get("/auth/<prov>/callback")
def oauth_cb(prov):
    p = OAUTH.get(prov)
    if not p or request.args.get("state") != session.pop("oauth_state", None):
        return redirect("/?err=Login+failed+(bad+state)")
    try:
        t = requests.post(p["token"], data=dict(client_id=p["id"], client_secret=p["secret"], grant_type="authorization_code",
            code=request.args.get("code"), redirect_uri=f"{BASE_URL}/auth/{prov}/callback"), timeout=10).json()
        i = requests.get(p["info"], headers={"Authorization": "Bearer " + t["access_token"]}, timeout=10).json()
    except Exception:
        return redirect("/?err=Login+failed")
    email = (i.get("email") or "").lower()
    if not email: return redirect("/?err=No+email+returned+by+provider")
    name = i.get("name") or i.get("global_name") or i.get("username") or email.split("@")[0]
    avatar = i.get("picture") or (f"https://cdn.discordapp.com/avatars/{i['id']}/{i['avatar']}.png" if i.get("avatar") else None)
    u = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not u and not setting("allow_register"): return redirect("/?err=Registration+is+closed")
    uid = u["id"] if u else make_user(name, email, None, prov, avatar)
    session.clear(); session["uid"] = uid; audit(f"Signed in with {prov.title()}")
    return redirect("/")

# ---------------------------------------------------------------- connections (SSH / agent / demo)
def enc(s): return FERNET.encrypt(s.encode()).decode()
def dec(s): return FERNET.decrypt(s.encode()).decode()

class Demo:
    """Simulated server (host 'demo') so everything can be tried without a real VPS."""
    state = {}
    def __init__(self, sid): self.sid = sid; Demo.state.setdefault(sid, dict(up=time.time() - 86400 * 14, pw="demo"))
    def run(self, cmd, stdin=None, timeout=20):
        s = Demo.state[self.sid]
        if "chpasswd" in cmd: s["pw"] = stdin; return 0, "", ""
        if cmd == "__stats__":
            import random
            return 0, json.dumps(dict(cpu=round(random.uniform(4, 40), 1), ram=round(random.uniform(30, 60), 1), disk=41.0,
                uptime=int(time.time() - s["up"]), os="Ubuntu 22.04.4 LTS", cores=4, mem_mb=8192, load=round(random.uniform(.1, .9), 2))), ""
        if cmd.strip() in ("reboot", "sudo reboot"): s["up"] = time.time(); return 0, "Rebooting...", ""
        table = {"whoami": "root", "uname -a": "Linux demo 5.15.0 x86_64 GNU/Linux", "ls": "bin  etc  home  var", "pwd": "/root"}
        return (0, table[cmd.strip()], "") if cmd.strip() in table else (127, "", f"{cmd.split()[0]}: command not found")
    def close(self): pass

class SSH:
    def __init__(self, row):
        if not paramiko: raise RuntimeError("SSH support needs paramiko. Run:  pip install paramiko")
        self.c = paramiko.SSHClient()
        self.c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        secret = dec(row["secret"])
        kw = dict(hostname=row["host"], port=row["port"], username=row["username"], timeout=10, banner_timeout=10, auth_timeout=10,
                  allow_agent=False, look_for_keys=False)
        if row["auth"] == "key":
            import io
            for K in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
                try: kw["pkey"] = K.from_private_key(io.StringIO(secret)); break
                except Exception: continue
            else: raise RuntimeError("Could not read private key")
        else: kw["password"] = secret
        self.c.connect(**kw)
    def run(self, cmd, stdin=None, timeout=20):
        i, o, e = self.c.exec_command(cmd, timeout=timeout)
        if stdin is not None: i.write(stdin); i.channel.shutdown_write()
        out, err = o.read().decode(errors="replace"), e.read().decode(errors="replace")
        return o.channel.recv_exit_status(), out, err
    def close(self): self.c.close()

# agent nodes: the agent long-polls the panel, panel queues jobs for it
COND = threading.Condition()
NODEQ, RESULTS = {}, {}
ONLINE_WINDOW = 40

class AgentConn:
    def __init__(self, row):
        if time.time() - (row["last_seen"] or 0) > ONLINE_WINDOW: raise RuntimeError("Node is offline (agent is not connected)")
        self.sid = row["id"]
    def run(self, cmd, stdin=None, timeout=20):
        jid = secrets.token_hex(8)
        r = RESULTS[jid] = dict(ev=threading.Event(), sid=self.sid, out="", code=1)
        with COND:
            NODEQ.setdefault(self.sid, []).append(dict(id=jid, cmd=cmd, stdin=stdin, timeout=timeout)); COND.notify_all()
        try:
            if not r["ev"].wait(timeout + 8): raise RuntimeError("Node did not answer in time")
            return r["code"], r["out"], ""
        finally: RESULTS.pop(jid, None)
    def close(self): pass

def connect(row):
    if row["mode"] == "agent": return AgentConn(row)
    if row["host"] == "demo": return Demo(row["id"])
    return SSH(row)

def node_by_token(tok):
    if not tok or not isinstance(tok, str): return None
    return db().execute("SELECT * FROM servers WHERE token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),)).fetchone()

@app.post("/agent/poll")
def agent_poll():
    d = request.get_json(silent=True) or {}
    n = node_by_token(d.get("token"))
    if not n: return jsonify(error="bad token"), 403
    st = d.get("stats") if isinstance(d.get("stats"), dict) else {}
    db().execute("UPDATE servers SET last_seen=?, last_ip=?, stats=? WHERE id=?", (time.time(), request.remote_addr, json.dumps(st)[:4000], n["id"]))
    db().commit()
    sid = n["id"]
    with COND:
        COND.wait_for(lambda: NODEQ.get(sid), timeout=10)
        jobs = NODEQ.pop(sid, [])
    return jsonify(jobs=jobs)

@app.post("/agent/result")
def agent_result():
    d = request.get_json(silent=True) or {}
    n = node_by_token(d.get("token"))
    if not n: return jsonify(error="bad token"), 403
    r = RESULTS.get(d.get("id"))
    if r and r["sid"] == n["id"]:
        r["out"] = str(d.get("out", ""))[:200000]
        try: r["code"] = int(d.get("code", 1))
        except (TypeError, ValueError): r["code"] = 1
        r["ev"].set()
    return jsonify(ok=True)

def panel_url():
    u = (sget("panel_url") or request.host_url).rstrip("/")
    return u if URL_RE.match(u) else None

def agent_file(name):
    return open(os.path.join(BASE, "agent", name), encoding="utf-8").read()

@app.get("/agent/agent.py")
def agent_py(): return Response(agent_file("agent.py"), mimetype="text/x-python")

@app.get("/agent/uninstall.sh")
def agent_uninstall(): return Response(agent_file("node-uninstall.sh"), mimetype="text/x-shellscript")

@app.get("/agent/install.sh")
def agent_install():
    tok, url = request.args.get("token", ""), panel_url()
    if not url or not re.match(r"^[A-Za-z0-9_-]{20,80}$", tok) or not node_by_token(tok):
        return Response("echo 'VPanel: invalid or expired node token'; exit 1\n", mimetype="text/x-shellscript", status=403)
    return Response(agent_file("node-install.sh").replace("__URL__", url).replace("__TOKEN__", tok), mimetype="text/x-shellscript")

# ---------------------------------------------------------------- servers API
def srv_row(sid):
    r = db().execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if not r: return None
    if g.user["role"] != "owner" and r["assigned"] != g.user["id"]: return None
    return r

def srv_pub(r):
    return dict(id=r["id"], name=r["name"], host=r["host"], port=r["port"], username=r["username"], auth=r["auth"], mode=r["mode"] or "ssh",
                customer=r["customer"], assigned=r["assigned"],
                ssh_cmd=f"ssh {r['username']}@{r['host']}" + (f" -p {r['port']}" if r["port"] != 22 else ""),
                termius=f"ssh://{r['username']}@{r['host']}:{r['port']}")

@app.get("/api/servers")
@login_required
def servers():
    rows = db().execute("SELECT * FROM servers ORDER BY id").fetchall()
    if g.user["role"] != "owner": rows = [r for r in rows if r["assigned"] == g.user["id"]]
    return jsonify(servers=[srv_pub(r) for r in rows])

@app.post("/api/servers")
@owner_only
def add_server():
    d = request.get_json(force=True)
    name, host = (d.get("name") or "").strip(), (d.get("host") or "").strip()
    customer = (d.get("customer") or "").strip() or "Unassigned"
    if not name or not host: return jsonify(error="Node name and IP are required"), 400
    if not re.match(r"^[A-Za-z0-9._:-]+$", host): return jsonify(error="Invalid IP or hostname"), 400
    if d.get("mode") != "ssh" and host != "demo":      # agent node: just name + IP
        tok = secrets.token_urlsafe(24)
        cur = db().execute("INSERT INTO servers(name,host,port,username,auth,secret,customer,created,mode,token_hash,token_enc) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (name, host, 22, "root", "agent", "", customer, time.time(), "agent", hashlib.sha256(tok.encode()).hexdigest(), enc(tok)))
        db().commit(); audit(f"Added node {name} ({host})")
        return jsonify(id=cur.lastrowid)
    user = (d.get("username") or "root").strip()
    auth = "key" if d.get("auth") == "key" else "password"
    secret = d.get("secret") or ""
    if not secret: return jsonify(error="Password or key is required"), 400
    try: port = int(d.get("port") or 22)
    except ValueError: return jsonify(error="Bad port"), 400
    if not re.match(r"^[a-z_][a-z0-9_-]*\$?$", user): return jsonify(error="Invalid username"), 400
    row = dict(id=0, host=host, port=port, username=user, auth=auth, secret=enc(secret), mode="ssh")
    try:
        c = connect(row); c.run("echo ok"); c.close()
    except Exception as e:
        return jsonify(error=f"Could not connect: {e}"), 400
    cur = db().execute("INSERT INTO servers(name,host,port,username,auth,secret,customer,created,mode) VALUES(?,?,?,?,?,?,?,?,?)",
        (name, host, port, user, auth, row["secret"], customer, time.time(), "ssh"))
    db().commit(); audit(f"Added VPS {name} ({host}) over SSH")
    return jsonify(id=cur.lastrowid)

@app.get("/api/servers/<int:sid>/install")
@owner_only
def node_install(sid):
    r = srv_row(sid)
    if not r or r["mode"] != "agent": return jsonify(error="Not an agent node"), 404
    url = panel_url()
    if not url: return jsonify(error="Panel URL looks invalid. Set it in Settings."), 400
    tok = dec(r["token_enc"])
    local = bool(re.match(r"^https?://(localhost|127\.|\[?::1)", url))
    return jsonify(install=f"curl -fsSL '{url}/agent/install.sh?token={tok}' | bash",
                   uninstall=f"curl -fsSL '{url}/agent/uninstall.sh' | bash", url=url, local=local, host=r["host"])

@app.delete("/api/servers/<int:sid>")
@owner_only
def del_server(sid):
    r = srv_row(sid)
    if r: db().execute("DELETE FROM servers WHERE id=?", (sid,)); db().commit(); audit(f"Removed server {r['name']}")
    return jsonify(ok=True)

@app.post("/api/servers/<int:sid>/assign")
@owner_only
def assign(sid):
    uid = (request.get_json(force=True) or {}).get("user")
    db().execute("UPDATE servers SET assigned=? WHERE id=?", (uid or None, sid)); db().commit()
    audit(f"Assigned server {sid} to user {uid}"); return jsonify(ok=True)

def with_conn(sid):
    r = srv_row(sid)
    if not r: return None, (jsonify(error="Server not found"), 404)
    try: return (r, connect(r)), None
    except Exception as e: return None, (jsonify(error=f"Connection failed: {e}"), 502)

@app.get("/api/servers/<int:sid>/stats")
@login_required
def stats(sid):
    r = srv_row(sid)
    if not r: return jsonify(online=False, error="Server not found")
    if r["mode"] == "agent":
        if not r["last_seen"]: return jsonify(online=False, pending=True, error="Waiting for the node to connect")
        age = int(time.time() - r["last_seen"])
        if age > ONLINE_WINDOW: return jsonify(online=False, error=f"Node offline (last seen {age}s ago)")
        return jsonify(online=True, last_ip=r["last_ip"], **json.loads(r["stats"] or "{}"))
    cx, err = with_conn(sid)
    if err: return jsonify(online=False, error=err[0].json["error"])
    r, c = cx
    try:
        _, out, _ = c.run("__stats__" if isinstance(c, Demo) else STATS_CMD)
        return jsonify(online=True, **json.loads(out or "{}"))
    except Exception as e: return jsonify(online=False, error=str(e))
    finally: c.close()

STATS_CMD = r"""python3 - <<'EOF' 2>/dev/null || echo '{}'
import json,os,time
def cpu():
    a=[int(x) for x in open('/proc/stat').readline().split()[1:]];time.sleep(.4)
    b=[int(x) for x in open('/proc/stat').readline().split()[1:]]
    d=sum(b)-sum(a);return round(100*(1-(b[3]-a[3])/d),1) if d else 0
m={l.split(':')[0]:int(l.split()[1]) for l in open('/proc/meminfo')}
s=os.statvfs('/')
osn='Linux'
try: osn=[l.split('=',1)[1].strip().strip('"') for l in open('/etc/os-release') if l.startswith('PRETTY_NAME')][0]
except: pass
print(json.dumps(dict(cpu=cpu(),ram=round(100*(1-m['MemAvailable']/m['MemTotal']),1),disk=round(100*(1-s.f_bavail/s.f_blocks),1),
uptime=int(float(open('/proc/uptime').read().split()[0])),os=osn,cores=os.cpu_count(),mem_mb=m['MemTotal']//1024,load=os.getloadavg()[0])))
EOF"""

@app.post("/api/servers/<int:sid>/power")
@login_required
def power(sid):
    a = (request.get_json(force=True) or {}).get("action")
    if g.user["role"] != "owner" and not setting("staff_power"): return jsonify(error="Power actions are disabled for staff"), 403
    cmds = {"reboot": "nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 &", "shutdown": "nohup sh -c 'sleep 1; poweroff' >/dev/null 2>&1 &"}
    if a not in cmds: return jsonify(error="Unknown action"), 400
    cx, err = with_conn(sid)
    if err: return err
    r, c = cx
    try:
        c.run("reboot" if isinstance(c, Demo) else cmds[a]); audit(f"{a.title()} server {r['name']}")
        return jsonify(ok=True)
    except Exception as e: return jsonify(error=str(e)), 500
    finally: c.close()

@app.post("/api/servers/<int:sid>/password")
@login_required
def chpass(sid):
    if g.user["role"] != "owner" and not setting("staff_password"): return jsonify(error="Password changes are owner-only"), 403
    d = request.get_json(force=True)
    pw, user = d.get("password") or "", (d.get("username") or "").strip()
    if len(pw) < 8 or "\n" in pw or ":" in pw: return jsonify(error="Use 8+ characters, no ':' or line breaks"), 400
    cx, err = with_conn(sid)
    if err: return err
    r, c = cx
    user = user or r["username"]
    if not re.match(r"^[a-z_][a-z0-9_-]*$", user): c.close(); return jsonify(error="Invalid username"), 400
    try:
        sudo = "" if (isinstance(c, Demo) or r["username"] == "root") else "sudo -n "
        code, out, e = c.run(sudo + "chpasswd", stdin=f"{user}:{pw}\n")
        if code != 0: return jsonify(error=(e or out or "chpasswd failed").strip()), 500
        if user == r["username"] and r["mode"] == "ssh" and r["auth"] == "password":
            db().execute("UPDATE servers SET secret=? WHERE id=?", (enc(pw), sid)); db().commit()
        audit(f"Changed password for {user} on {r['name']}")
        return jsonify(ok=True)
    except Exception as ex: return jsonify(error=str(ex)), 500
    finally: c.close()

@app.post("/api/servers/<int:sid>/exec")
@login_required
def execute(sid):
    if g.user["role"] != "owner" and not setting("staff_console"): return jsonify(error="Console disabled for staff"), 403
    cmd = (request.get_json(force=True) or {}).get("cmd", "").strip()
    if not cmd: return jsonify(out="")
    cx, err = with_conn(sid)
    if err: return err
    r, c = cx
    try:
        code, out, e = c.run(cmd, timeout=25)
        audit(f"Console on {r['name']}: {cmd[:80]}")
        return jsonify(out=out + e, code=code)
    except Exception as ex: return jsonify(out=f"error: {ex}\n", code=1)
    finally: c.close()

# ---------------------------------------------------------------- team / settings / appearance / audit
@app.get("/api/users")
@owner_only
def users():
    return jsonify(users=[pub(u) | dict(vms=db().execute("SELECT COUNT(*) c FROM servers WHERE assigned=?", (u["id"],)).fetchone()["c"])
                          for u in db().execute("SELECT * FROM users ORDER BY id")])

@app.post("/api/users/<int:uid>/role")
@owner_only
def set_role(uid):
    role = (request.get_json(force=True) or {}).get("role")
    if role not in ("owner", "staff") or uid == g.user["id"]: return jsonify(error="Not allowed"), 400
    db().execute("UPDATE users SET role=? WHERE id=?", (role, uid)); db().commit(); audit(f"Set user {uid} role to {role}")
    return jsonify(ok=True)

@app.post("/api/users/<int:uid>/password")
@owner_only
def reset_user_pw(uid):
    pw = (request.get_json(force=True) or {}).get("password") or ""
    if len(pw) < 8: return jsonify(error="Use 8+ characters"), 400
    db().execute("UPDATE users SET pw=?, must_change=0 WHERE id=?", (generate_password_hash(pw), uid)); db().commit()
    audit(f"Reset password of user {uid}"); return jsonify(ok=True)

@app.delete("/api/users/<int:uid>")
@owner_only
def rm_user(uid):
    if uid == g.user["id"]: return jsonify(error="You can't remove yourself"), 400
    db().execute("UPDATE servers SET assigned=NULL WHERE assigned=?", (uid,))
    db().execute("DELETE FROM users WHERE id=?", (uid,)); db().commit(); audit(f"Removed user {uid}")
    return jsonify(ok=True)

@app.post("/api/settings")
@owner_only
def settings():
    d = request.get_json(force=True) or {}
    for k in ("staff_power", "staff_console", "staff_password", "allow_register"):
        if k in d: sset(k, "1" if d[k] else "0"); audit(f"{'Enabled' if d[k] else 'Disabled'} {k.replace('_', ' ')}")
    if "panel_url" in d:
        u = str(d["panel_url"]).strip().rstrip("/")
        if u and not URL_RE.match(u): return jsonify(error="Panel URL must look like https://panel.example.com or http://1.2.3.4:5000"), 400
        sset("panel_url", u); audit("Changed panel public URL")
    db().commit(); return jsonify(ok=True)

@app.post("/api/appearance")
@owner_only
def set_appearance():
    d, out = request.get_json(force=True) or {}, {}
    if d.get("bg_mode") in ("none", "url", "upload"): out["bg_mode"] = d["bg_mode"]
    if "bg_url" in d:
        v = str(d["bg_url"]).strip()
        if v and not re.match(r"^https?://[^\s\"'()\\]{1,480}$", v): return jsonify(error="Background URL must start with http(s):// and have no spaces or quotes"), 400
        out["bg_url"] = v
    for k, lo, hi in (("bg_blur", 0, 40), ("bg_dim", 0, 95), ("glass", 30, 100), ("gblur", 0, 30)):
        if k in d:
            try: out[k] = max(lo, min(hi, int(d[k])))
            except (TypeError, ValueError): pass
    if "accent" in d:
        if d["accent"] and not re.match(r"^#[0-9a-fA-F]{6}$", str(d["accent"])): return jsonify(error="Bad colour"), 400
        out["accent"] = d["accent"] or ""
    if out.get("bg_mode") == "upload" and not glob.glob(os.path.join(UPLOADS, "bg.*")): return jsonify(error="Upload an image first"), 400
    for k, v in out.items(): sset(k, v)
    db().commit(); audit("Changed appearance"); return jsonify(appearance=appearance())

@app.post("/api/appearance/upload")
@owner_only
def upload_bg():
    f = request.files.get("file")
    if not f: return jsonify(error="No file"), 400
    data = f.read()
    kinds = (("png", data[:8] == b"\x89PNG\r\n\x1a\n"), ("jpg", data[:3] == b"\xff\xd8\xff"), ("gif", data[:4] == b"GIF8"),
             ("webp", data[:4] == b"RIFF" and data[8:12] == b"WEBP"))
    ext = next((e for e, ok in kinds if ok), None)
    if not ext: return jsonify(error="Use a PNG, JPG, GIF or WEBP image (max 10 MB)"), 400
    for old in glob.glob(os.path.join(UPLOADS, "bg.*")): os.remove(old)
    with open(os.path.join(UPLOADS, "bg." + ext), "wb") as o: o.write(data)
    sset("bg_mode", "upload"); sset("bg_ver", int(time.time())); db().commit(); audit("Uploaded background image")
    return jsonify(appearance=appearance())

@app.get("/bg")
def bg():
    p = glob.glob(os.path.join(UPLOADS, "bg.*"))
    if not p: return "", 404
    return send_file(p[0], max_age=86400)

@app.get("/api/audit")
@owner_only
def get_audit():
    return jsonify(rows=[dict(ts=r["ts"], who=r["who"], action=r["action"]) for r in db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")])

@app.get("/")
def index(): return send_from_directory(BASE, "index.html")

if __name__ == "__main__":
    if "--reset-admin" in sys.argv:
        i = sys.argv.index("--reset-admin")
        reset_admin(sys.argv[i + 1] if len(sys.argv) > i + 1 else "admin"); sys.exit(0)
    init_db()
    print(f"\n  VPanel running at {BASE_URL}   (listening on {HOST}:{PORT})\n  Default login: admin / admin  (change it in Settings)\n"
          f"  Google login: {'on' if OAUTH['google']['id'] else 'off'}   Discord login: {'on' if OAUTH['discord']['id'] else 'off'}   SSH-password nodes: {'on' if paramiko else 'off (pip install paramiko)'}\n")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
