#!/usr/bin/env python3
import os, sqlite3, secrets, hashlib, time, json, re, html, http.client, urllib.parse, threading, subprocess
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

DATA = Path(os.environ.get("DATA_DIR", "./data"))
DOMAIN = os.environ.get("DOMAIN", "localhost")
SSH_HOST = os.environ.get("SSH_HOST", DOMAIN)
SSH_PORT = int(os.environ.get("SSH_PORT", "2222"))
SSH_USER = os.environ.get("SSH_USER", "tunnel")
HOST_KEY = os.environ.get("SSH_HOST_KEY", "")
PUBLIC = "https://" + DOMAIN
DATA.mkdir(parents=True, exist_ok=True)
# 711: sshd проверяет authorized_keys от имени rm-tunnel и должен пройти в каталог.
os.chmod(DATA, 0o711)
LOCK = threading.Lock()
def db():
    c = sqlite3.connect(DATA / "state.db")
    c.row_factory = sqlite3.Row
    return c
with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS routers(id TEXT PRIMARY KEY,name TEXT,token TEXT,expires INTEGER,pubkey TEXT,sshport INTEGER,luciport INTEGER);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,expires INTEGER,scope TEXT);
    """)
keyfile = DATA / "admin-key"
if not keyfile.exists():
    keyfile.write_text(secrets.token_urlsafe(32))
    keyfile.chmod(0o600)
ADMIN = keyfile.read_text().strip()
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def authorized_keys():
    with db() as c: rows = c.execute("SELECT * FROM routers WHERE pubkey IS NOT NULL").fetchall()
    lines = []
    for r in rows:
        lines.append('restrict,port-forwarding,permitlisten="127.0.0.1:%s",permitlisten="127.0.0.1:%s" %s' % (r["sshport"], r["luciport"], r["pubkey"]))
    p = DATA / "authorized_keys.tmp"
    p.write_text("\n".join(lines) + "\n")
    p.chmod(0o644)
    p.replace(DATA / "authorized_keys")
authorized_keys()
def session(scope):
    token = secrets.token_urlsafe(32)
    with db() as c: c.execute("INSERT INTO sessions VALUES(?,?,?)", (digest(token), int(time.time())+28800, scope))
    return token
def valid(token, scope):
    with db() as c:
        return c.execute("SELECT 1 FROM sessions WHERE token=? AND expires>? AND scope=?", (digest(token), time.time(), scope)).fetchone() is not None
def revoke_key(key):
    # Terminate sessions authenticated by this key, including their forwarding listeners.
    if not key: return
    result = subprocess.run(["ssh-keygen", "-lf", "-"], input=key, text=True, capture_output=True)
    parts = result.stdout.split()
    if len(parts) < 2: return
    fingerprint = parts[1]
    ps = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True)
    for line in ps.stdout.splitlines():
        if "sshd: " + SSH_USER in line and fingerprint in line:
            os.kill(int(line.split()[0]), 15)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        # Do not log registration tokens or LuCI grant URLs.
        pass
    def send(self, status, body="", content="text/html; charset=utf-8", headers=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self.close_connection = True
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.end_headers()
        self.wfile.write(b)
    def redirect(self, path, cookie=None):
        self.send(303, headers={"Location":path, **({"Set-Cookie":cookie} if cookie else {})})
    def cookie(self, name):
        for item in self.headers.get("Cookie","").split(";"):
            k,_,v=item.strip().partition("=")
            if k==name: return v
        return ""
    def body(self):
        if self.headers.get("Transfer-Encoding"): raise ValueError("Unsupported encoding")
        n=int(self.headers.get("Content-Length","0"))
        if not 0 <= n <= 65536: raise ValueError("Invalid request size")
        return self.rfile.read(n)
    def form(self): return {k:v[0] for k,v in urllib.parse.parse_qs(self.body().decode()).items()}
    def page(self, body):
        return '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Router Manager</title><style>body{font:16px system-ui;max-width:960px;margin:40px auto;padding:16px;background:#f5f7fa;color:#182332}article,form{padding:16px;background:white;margin:16px 0;border-radius:10px}input,button{font:inherit;padding:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#1760b5}</style><h1>Router Manager</h1>'+body
    def do_GET(self): self.handle_request()
    def do_POST(self): self.handle_request()
    def handle_request(self):
        try: self.route()
        except (ValueError, json.JSONDecodeError):
            self.send(400,"Некорректный запрос")
        except (ConnectionError, OSError, http.client.HTTPException):
            self.send(502,"Роутер недоступен")
    def route(self):
        host=self.headers.get("Host","").split(":")[0].lower()
        path=urllib.parse.urlsplit(self.path).path
        if path=="/healthz":
            return self.send(200,"ok","text/plain")
        if path=="/tls-allow":
            name=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("domain",[""])[0]
            rid=name.removesuffix(".luci."+DOMAIN)
            with db() as c: found=c.execute("SELECT 1 FROM routers WHERE id=?",(rid,)).fetchone()
            return self.send(200 if name==DOMAIN or (name.endswith(".luci."+DOMAIN) and found) else 403,"","text/plain")
        if host.endswith(".luci."+DOMAIN):
            return self.luci(host.split(".")[0])
        if host!=DOMAIN: return self.send(404,"Unknown host")
        if path=="/api/enroll" and self.command=="POST":
            data=json.loads(self.body())
            pub=data.get("public_key","").strip()
            if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?",pub): return self.send(400,"Expected ed25519 public key")
            if not HOST_KEY: return self.send(503,"SSH_HOST_KEY is not configured")
            with LOCK:
                with db() as c:
                    r=c.execute("SELECT * FROM routers WHERE token=? AND expires>? AND pubkey IS NULL",(digest(data.get("token","")),time.time())).fetchone()
                    if not r: return self.send(403,"Invalid enrollment token")
                    c.execute("UPDATE routers SET pubkey=?,token=NULL WHERE id=?",(pub,r["id"]))
                authorized_keys()
            return self.send(200,json.dumps(dict(id=r["id"],host=SSH_HOST,port=SSH_PORT,user=SSH_USER,ssh_port=r["sshport"],luci_port=r["luciport"],host_key=HOST_KEY)),"application/json")
        if path=="/login" and self.command=="POST":
            if secrets.compare_digest(self.form().get("key",""),ADMIN):
                return self.redirect("/", "rm_session="+session("admin")+"; Secure; HttpOnly; SameSite=Strict; Path=/")
            time.sleep(1)
            return self.send(403,self.page("Неверный ключ"))
        if not valid(self.cookie("rm_session"),"admin"):
            return self.send(200,self.page('<form method="post" action="/login"><p>Ключ администратора</p><input type="password" name="key" required><button>Войти</button></form>'))
        if self.command=="POST":
            if self.headers.get("Origin")!=PUBLIC: return self.send(403,"Invalid origin")
            f=self.form()
            if path=="/add":
                token=secrets.token_urlsafe(32); rid=secrets.token_hex(6)
                with LOCK:
                    with db() as c:
                        # Never reuse ports after deleting a router.
                        c.execute("CREATE TABLE IF NOT EXISTS allocation(port INTEGER)")
                        last=c.execute("SELECT MAX(port) FROM allocation").fetchone()[0] or 19998
                        port=last+2
                        if port>60000: return self.send(409,"Port pool exhausted")
                        c.execute("INSERT INTO allocation VALUES(?)",(port,))
                        c.execute("INSERT INTO routers VALUES(?,?,?,?,NULL,?,?)",(rid,f.get("name","Router")[:100],digest(token),int(time.time())+3600,port,port+1))
                cmd="python is not required on OpenWrt; see client/install.sh"
                return self.send(200,self.page('<h2>Роутер создан</h2><p>Токен регистрации действует час. Скопируйте client/ на роутер и выполните:</p><pre>'+html.escape("sh install.sh '"+PUBLIC+"' '"+token+"'")+'</pre><a href="/">К списку</a>'))
            if path=="/delete":
                with LOCK:
                    with db() as c: c.execute("DELETE FROM routers WHERE id=?",(f.get("id",""),))
                    authorized_keys()
                return self.send(200,self.page('<p>Ключ удалён. Уже открытый SSH-туннель завершится при перезапуске sshd. Для немедленного отзыва выполните на сервере: <code>systemctl restart router-manager-sshd</code> (это переподключит все роутеры).</p><a href="/">К списку</a>'))
            if path=="/logout":
                with db() as c: c.execute("DELETE FROM sessions WHERE token=?",(digest(self.cookie("rm_session")),))
                return self.redirect("/")
        if path.startswith("/open/"):
            rid=path.split("/")[-1]
            with db() as c: r=c.execute("SELECT 1 FROM routers WHERE id=?",(rid,)).fetchone()
            if not r: return self.send(404,"Not found")
            return self.redirect("https://"+rid+".luci."+DOMAIN+"/_grant?token="+session(rid))
        with db() as c: rows=c.execute("SELECT * FROM routers ORDER BY name").fetchall()
        body='<form method="post" action="/add"><input name="name" placeholder="Название роутера" required><button>Добавить</button></form>'
        import socket
        for r in rows:
            try:
                with socket.create_connection(("127.0.0.1",r["sshport"]),timeout=.2): online=True
            except OSError: online=False
            body+='<article><h2>'+html.escape(r["name"])+'</h2><p>'+("Подключён" if online else "Недоступен")+'</p><a target="_blank" rel="noreferrer" href="/open/'+r["id"]+'">Открыть LuCI</a><p>SSH — выполните на сервере:</p><pre>ssh -p '+str(r["sshport"])+' root@127.0.0.1</pre><form method="post" action="/delete"><input type="hidden" name="id" value="'+r["id"]+'"><button>Удалить</button></form></article>'
        self.send(200,self.page(body+'<form method="post" action="/logout"><button>Выйти</button></form>'))
    def luci(self, rid):
        with db() as c: r=c.execute("SELECT * FROM routers WHERE id=?",(rid,)).fetchone()
        if not r: return self.send(404,"Not found")
        if self.path.startswith("/_grant?"):
            token=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("token",[""])[0]
            if not valid(token,rid): return self.send(403,"Invalid grant")
            with db() as c: c.execute("DELETE FROM sessions WHERE token=?",(digest(token),))
            return self.redirect("/", "rm_luci="+session(rid)+"; Secure; HttpOnly; SameSite=Strict; Path=/")
        if not valid(self.cookie("rm_luci"),rid): return self.send(403,"Откройте LuCI через панель управления")
        if self.command=="POST" and self.headers.get("Origin")!="https://"+rid+".luci."+DOMAIN:
            return self.send(403,"Invalid origin")
        if self.headers.get("Transfer-Encoding"): return self.send(400,"Unsupported encoding")
        n=int(self.headers.get("Content-Length","0"))
        if not 0 <= n <= 16*1024*1024: return self.send(413,"Invalid request size")
        headers={k:v for k,v in self.headers.items() if k.lower() not in ("host","connection","transfer-encoding","cookie","authorization")}
        headers["Host"]=rid+".luci."+DOMAIN
        headers["Cookie"]="; ".join(x.strip() for x in self.headers.get("Cookie","").split(";") if not x.strip().startswith("rm_luci="))
        conn=http.client.HTTPConnection("127.0.0.1",r["luciport"],timeout=30)
        try:
            conn.request(self.command,self.path,self.rfile.read(n) if n else None,headers)
            response=conn.getresponse()
            self.send_response(response.status)
            for k,v in response.getheaders():
                if k.lower() not in ("connection","transfer-encoding","content-length","server","date"):
                    self.send_header(k,v)
            self.send_header("Connection","close")
            self.end_headers()
            self.close_connection=True
            while True:
                chunk=response.read(65536)
                if not chunk: break
                self.wfile.write(chunk)
        finally: conn.close()

if __name__=="__main__":
    print("Admin key file:",keyfile,flush=True)
    ThreadingHTTPServer(("127.0.0.1",int(os.environ.get("PORT","8080"))),Handler).serve_forever()
