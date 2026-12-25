# agent.py — ربط NetPilot بالراوتر الحقيقي Huawei DN8245V (يدعم https بالشهادة الذاتية)
# التشغيل:  python agent.py   ثم افتح:  http://127.0.0.1:8787
from http.server import HTTPServer, BaseHTTPRequestHandler
import json, urllib.request, urllib.parse, http.cookiejar, re, hashlib, os, ssl

PORT = 8787
CTX = ssl._create_unverified_context()          # شهادة الراوتر self-signed
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar),
    urllib.request.HTTPSHandler(context=CTX))
SESSION = {"ok": False, "ip": None, "user": None, "method": None, "base": None}

def http(url, data=None, headers=None, timeout=7):
    h = {"User-Agent": "NetPilot/1.3"}
    h.update(headers or {})
    return opener.open(urllib.request.Request(url, data=data, headers=h), timeout=timeout)

def bases(ip):  # الراوتر بتاعك شغال https الأول
    return [f"https://{ip}", f"http://{ip}"]

def hidden_fields(html):
    out = {}
    for tag in re.findall(r'<input[^>]*>', html, re.I):
        if re.search(r'type=["\']?hidden', tag, re.I):
            m = re.search(r'name=["\']?([^"\'\s>]+)', tag)
            v = re.search(r'value=["\']?([^"\'\s>]*)', tag)
            if m: out[m.group(1)] = v.group(1) if v else ""
    return out

def try_login(ip, user, pw):
    sha = hashlib.sha256(pw.encode()).hexdigest()
    log = []
    for base in bases(ip):
        try:
            page = http(base + "/", headers={"Referer": base + "/"}).read().decode("utf8", "ignore")
        except Exception as e:
            log.append(f"{base[:12]}: {str(e)[:40]}"); continue
        hid = hidden_fields(page)
        # 1) Huawei JSON API
        for payload in ({"username": user, "password": sha},
                        {"username": user, "password": pw},
                        {"UserName": user, "PassWord": pw}):
            try:
                r = http(base + "/api/system/user_login", data=json.dumps(payload).encode(),
                         headers={"Content-Type": "application/json", "Referer": base + "/"})
                b = r.read().decode("utf8", "ignore")
                if re.search(r'"code"\s*:\s*0|success', b, re.I):
                    return True, "huawei-json-api", base
                log.append("json: رفض")
            except Exception as e:
                log.append(f"json: {str(e)[:40]}")
        # 2) فورم كلاسيكي مع التوكنز المخفية
        for path, fields in (("/login.cgi", {"user": user, "pass": pw}),
                             ("/index/login.cgi", {"username": user, "password": pw}),
                             ("/login.asp", {"Username": user, "Password": pw}),
                             ("/index/index.asp", {"UserName": user, "PassWord": pw})):
            try:
                data = dict(hid); data.update(fields)
                r = http(base + path, data=urllib.parse.urlencode(data).encode(),
                         headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": base + "/"})
                b = r.read().decode("utf8", "ignore")
                if re.search(r'logout|mainFrame|index\.asp|home\.asp', b, re.I) \
                   and not re.search(r'name=["\']?Password', b, re.I):
                    return True, "huawei-form" + path, base
                log.append(path + ": رفض")
            except Exception as e:
                log.append(f"{path}: {str(e)[:40]}")
    return False, "none", " | ".join(log)[:250]

def fetch_devices():
    if not SESSION.get("ok"): return {"ok": False, "msg": "not logged in"}
    base = SESSION["base"]
    for url in ("/api/lan/hosts", "/api/system/hostinfo"):
        try:
            body = http(base + url, headers={"Referer": base + "/"}).read().decode("utf8", "ignore")
            pairs = re.findall(r'"HostName"\s*:\s*"([^"]*)"[^}]*?"IpAddress"\s*:\s*"([\d.]+)"', body)
            if pairs: return {"ok": True, "devices": [{"name": n, "ip": i} for n, i in pairs]}
        except Exception: pass
    return {"ok": False, "msg": "firmware page not supported yet"}

class H(BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "POST,GET,OPTIONS")
        self.end_headers(); self.wfile.write(b)
    def do_OPTIONS(self): self._json({})
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netpilot.html")
            try:
                html = open(p, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers(); self.wfile.write(html)
            except FileNotFoundError:
                self._json({"ok": False, "msg": "netpilot.html مش موجود جنب agent.py"})
        elif self.path == "/api/ping": self._json({"ok": True, "session": SESSION})
        elif self.path == "/api/devices": self._json(fetch_devices())
        else: self._json({"ok": False})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/api/login":
            ok, method, base = try_login(body.get("ip", "192.168.1.1"),
                                         body.get("user", ""), body.get("pass", ""))
            SESSION.update(ok=ok, ip=body.get("ip"), user=body.get("user"), method=method, base=base if ok else None)
            self._json({"ok": ok, "method": method, "msg": base if ok else "الراوتر رفض البيانات / مش erreichbar"})
        else: self._json({"ok": False})
    def log_message(self, *a): pass

if __name__ == "__main__":
    print(f"✅ NetPilot Agent شغال على http://127.0.0.1:{PORT} — سيب النافذة مفتوحة")
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()
