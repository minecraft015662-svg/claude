#!/usr/bin/env python3
"""VPanel backend - run:  python server.py   ->  http://localhost:5000

Features: register/login, Google + Discord OAuth, owner/staff roles,
add VPS over SSH (password or key), live stats, power actions,
change root/user password, web console, Termius/ssh connection strings, audit log.
"""
import os, re, json, time, shlex, secrets, sqlite3, urllib.parse, threading
from functools import wraps
import requests
from flask import Flask, request, jsonify, session, redirect, send_from_directory, g
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

try:
    import paramiko
except ImportError:
    paramiko = None

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "vpanel.db")
KEYFILE = os.path.join(BASE, ".secret")
PORT = int(os.environ.get("PORT", 5000))
BASE_URL = os.environ.get("BASE_URL", f"http://localhost:{PORT}")

if not os.path.exists(KEYFILE):
    with open(KEYFILE, "wb") as f:
        f.write(Fernet.generate_key() + b"\n" + secrets.token_hex(32).encode())
    os.chmod(KEYFILE, 0o600)
_k = open(KEYFILE, "rb").read().split(b"\n")
FERNET, SECRET = Fernet(_k[0]), _k[1].decode()

app = Flask(__name__, static_folder=None)
app.secret_key = SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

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
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def _close(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT,
        role TEXT DEFAULT 'staff', provider TEXT DEFAULT 'local', avatar TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, port INTEGER DEFAULT 22,
        username TEXT, auth TEXT, secret TEXT, customer TEXT, assigned INTEGER, created REAL);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, who TEXT, action TEXT);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    INSERT OR IGNORE INTO settings VALUES('staff_power','1'),('staff_console','1'),('staff_password','0');
    """)
    c.commit(); c.close()

def audit(action):
    u = session.get("uid")
    who = "system"
    if u:
        r = db().execute("SELECT name FROM users WHERE id=?", (u,)).fetchone()
        who = r["name"] if r else "?"
    db().execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (time.time(), who, action)); db().commit()

def setting(k): return db().execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()["v"] == "1"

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

def pub(u): return dict(id=u["id"], name=u["name"], email=u["email"], role=u["role"], provider=u["provider"], avatar=u["avatar"])

def make_user(name, email, pw=None, provider="local", avatar=None):
    first = db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0
    cur = db().execute("INSERT INTO users(name,email,pw,role,provider,avatar,created) VALUES(?,?,?,?,?,?,?)",
        (name, email.lower(), generate_password_hash(pw) if pw else None, "owner" if first else "staff", provider, avatar, time.time()))
    db().commit()
    return cur.lastrowid

# first user ever registered becomes owner. Later users are staff until owner changes it.

@app.post("/api/register")
def register():
    d = request.get_json(force=True)
    name, email, pw = (d.get("name") or "").strip(), (d.get("email") or "").strip().lower(), d.get("password") or ""
    if not name or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email): return jsonify(error="Enter a name and a valid email"), 400
    if len(pw) < 8: return jsonify(error="Password must be at least 8 characters"), 400
    if db().execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): return jsonify(error="Email already registered"), 409
    uid = make_user(name, email, pw)
    session["uid"] = uid; audit("Registered account")
    return jsonify(user=pub(me()))

@app.post("/api/login")
def login():
    d = request.get_json(force=True)
    u = db().execute("SELECT * FROM users WHERE email=?", ((d.get("email") or "").lower(),)).fetchone()
    if not u or not u["pw"] or not check_password_hash(u["pw"], d.get("password") or ""):
        time.sleep(0.6); return jsonify(error="Wrong email or password"), 401
    session["uid"] = u["id"]; audit("Signed in")
    return jsonify(user=pub(u))

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/me")
def whoami():
    u = me()
    return jsonify(user=pub(u) if u else None, oauth={k: bool(v["id"] and v["secret"]) for k, v in OAUTH.items()},
                   ssh=bool(paramiko), settings={k: setting(k) for k in ("staff_power", "staff_console", "staff_password")} if u else {})

@app.get("/auth/<prov>")
def oauth_start(prov):
    p = OAUTH.get(prov)
    if not p or not p["id"]: return redirect("/?err=" + urllib.parse.quote(f"{prov.title()} login is not configured. See README."))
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
    uid = u["id"] if u else make_user(name, email, None, prov, avatar)
    session["uid"] = uid; audit(f"Signed in with {prov.title()}")
    return redirect("/")

# ---------------------------------------------------------------- SSH layer
def enc(s): return FERNET.encrypt(s.encode()).decode()
def dec(s): return FERNET.decrypt(s.encode()).decode()

class Demo:
    """Simulated server so the panel is testable without a real VPS (host 'demo')."""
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
        if row["host"] == "demo": raise _Use(Demo(row["id"]))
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

class _Use(Exception):
    def __init__(self, o): self.o = o

def connect(row):
    try: return SSH(row)
    except _Use as u: return u.o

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

def srv_row(sid):
    r = db().execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if not r: return None
    if g.user["role"] != "owner" and r["assigned"] != g.user["id"]: return None
    return r

def srv_pub(r):
    return dict(id=r["id"], name=r["name"], host=r["host"], port=r["port"], username=r["username"], auth=r["auth"],
                customer=r["customer"], assigned=r["assigned"],
                ssh_cmd=f"ssh {r['username']}@{r['host']}" + (f" -p {r['port']}" if r["port"] != 22 else ""),
                termius=f"ssh://{r['username']}@{r['host']}:{r['port']}")

# ---------------------------------------------------------------- servers API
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
    name, host, user = (d.get("name") or "").strip(), (d.get("host") or "").strip(), (d.get("username") or "root").strip()
    auth = "key" if d.get("auth") == "key" else "password"
    secret = d.get("secret") or ""
    if not name or not host or not secret: return jsonify(error="Name, host and password/key are required"), 400
    try: port = int(d.get("port") or 22)
    except ValueError: return jsonify(error="Bad port"), 400
    if not re.match(r"^[A-Za-z0-9._:-]+$", host) or not re.match(r"^[a-z_][a-z0-9_-]*\$?$", user): return jsonify(error="Invalid host or username"), 400
    row = dict(id=0, host=host, port=port, username=user, auth=auth, secret=enc(secret))
    try:
        c = connect(row); code, out, _ = c.run("echo ok"); c.close()
    except Exception as e:
        return jsonify(error=f"Could not connect: {e}"), 400
    cur = db().execute("INSERT INTO servers(name,host,port,username,auth,secret,customer,assigned,created) VALUES(?,?,?,?,?,?,?,?,?)",
        (name, host, port, user, auth, row["secret"], d.get("customer") or "Unassigned", None, time.time()))
    db().commit(); audit(f"Added VPS {name} ({host})")
    return jsonify(id=cur.lastrowid)

@app.delete("/api/servers/<int:sid>")
@owner_only
def del_server(sid):
    r = srv_row(sid)
    if r: db().execute("DELETE FROM servers WHERE id=?", (sid,)); db().commit(); audit(f"Removed VPS {r['name']}")
    return jsonify(ok=True)

@app.post("/api/servers/<int:sid>/assign")
@owner_only
def assign(sid):
    uid = (request.get_json(force=True) or {}).get("user")
    db().execute("UPDATE servers SET assigned=? WHERE id=?", (uid or None, sid)); db().commit()
    audit(f"Assigned VPS {sid} to user {uid}"); return jsonify(ok=True)

def with_conn(sid):
    r = srv_row(sid)
    if not r: return None, (jsonify(error="Server not found"), 404)
    try: return (r, connect(r)), None
    except Exception as e: return None, (jsonify(error=f"Connection failed: {e}"), 502)

@app.get("/api/servers/<int:sid>/stats")
@login_required
def stats(sid):
    cx, err = with_conn(sid)
    if err: return jsonify(online=False, error=err[0].json["error"])
    r, c = cx
    try:
        _, out, _ = c.run("__stats__" if isinstance(c, Demo) else STATS_CMD)
        return jsonify(online=True, **json.loads(out or "{}"))
    except Exception as e: return jsonify(online=False, error=str(e))
    finally: c.close()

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
        c.run("reboot" if isinstance(c, Demo) else cmds[a]); audit(f"{a.title()} VPS {r['name']}")
        return jsonify(ok=True)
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
        code, out, e = c.run("chpasswd" if isinstance(c, Demo) else ("chpasswd" if r["username"] == "root" else "sudo -n chpasswd"), stdin=f"{user}:{pw}\n")
        if code != 0: return jsonify(error=(e or out or "chpasswd failed").strip()), 500
        if user == r["username"] and r["auth"] == "password":
            db().execute("UPDATE servers SET secret=? WHERE id=?", (enc(pw), sid)); db().commit()
        audit(f"Changed password for {user} on {r['name']}")
        return jsonify(ok=True)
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

# ---------------------------------------------------------------- team / settings / audit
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
    for k, v in (request.get_json(force=True) or {}).items():
        if k in ("staff_power", "staff_console", "staff_password"):
            db().execute("UPDATE settings SET v=? WHERE k=?", ("1" if v else "0", k))
            audit(f"{'Enabled' if v else 'Disabled'} {k.replace('_', ' ')}")
    db().commit(); return jsonify(ok=True)

@app.get("/api/audit")
@owner_only
def get_audit():
    return jsonify(rows=[dict(ts=r["ts"], who=r["who"], action=r["action"]) for r in db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")])

@app.get("/")
def index(): return send_from_directory(BASE, "index.html")

if __name__ == "__main__":
    init_db()
    print(f"\n  VPanel running at {BASE_URL}\n  SSH support: {'yes' if paramiko else 'NO - run: pip install paramiko'}\n"
          f"  Google login: {'on' if OAUTH['google']['id'] else 'off'}   Discord login: {'on' if OAUTH['discord']['id'] else 'off'}\n"
          f"  First account you register becomes the Owner.\n")
    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True)
