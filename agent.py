# agent.py v2 — خدمة الربط الحقيقية العامة (لكل الراوترات مش راوتر واحد)
# مفيش أي بيانات ثابتة: كل حاجة بتتقرأ لايف من صفحة الراوتر اللي بيسجله المستخدم
# التشغيل: python agent.py  →  افتح http://127.0.0.1:8787
from http.server import HTTPServer, BaseHTTPRequestHandler
import json, urllib.request, urllib.parse, http.cookiejar, re, hashlib, os, ssl, time, threading

PORT = 8787
CTX = ssl._create_unverified_context()
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                                     urllib.request.HTTPSHandler(context=CTX))
SESSION = {"ok": False, "ip": None, "base": None, "method": None}
USAGE = {"rx": None, "tx": None, "t0": time.time(), "down_mb": 0.0, "up_mb": 0.0}
SCHED = []

def http(url, data=None, headers=None, timeout=8):
    h = {"User-Agent": "NetPilot/2.0"}; h.update(headers or {})
    return opener.open(urllib.request.Request(url, data=data, headers=h), timeout=timeout)

def page(paths):
    if not SESSION["ok"]: return ""
    for p in paths:
        try:
            b = http(SESSION["base"] + p, headers={"Referer": SESSION["base"] + "/"}).read().decode("utf8", "ignore")
            if b and len(b) > 40: return b
        except Exception: pass
    return ""

def hidden_fields(html):
    out = {}
    for tag in re.findall(r'<input[^>]*>', html, re.I):
        if re.search(r'type=["\']?hidden', tag, re.I):
            m = re.search(r'name=["\']?([^"\'\s>]+)', tag); v = re.search(r'value=["\']?([^"\'\s>]*)', tag)
            if m: out[m.group(1)] = v.group(1) if v else ""
    return out

def try_login(ip, user, pw):
    sha = hashlib.sha256(pw.encode()).hexdigest(); log = []
    for base in (f"https://{ip}", f"http://{ip}"):
        try: page_html = http(base + "/", headers={"Referer": base + "/"}).read().decode("utf8", "ignore")
        except Exception as e: log.append(str(e)[:40]); continue
        hid = hidden_fields(page_html)
        for payload in ({"username": user, "password": sha}, {"username": user, "password": pw},
                        {"UserName": user, "PassWord": pw}):
            try:
                r = http(base + "/api/system/user_login", data=json.dumps(payload).encode(),
                         headers={"Content-Type": "application/json", "Referer": base + "/"})
                b = r.read().decode("utf8", "ignore")
                if re.search(r'"code"\s*:\s*0|success', b, re.I): return True, "json-api", base
            except Exception as e: log.append(str(e)[:40])
        for path, f in (("/login.cgi", {"user": user, "pass": pw}), ("/index/login.cgi", {"username": user, "password": pw}),
                        ("/login.asp", {"Username": user, "Password": pw}), ("/index/index.asp", {"UserName": user, "PassWord": pw})):
            try:
                d = dict(hid); d.update(f)
                r = http(base + path, data=urllib.parse.urlencode(d).encode(),
                         headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": base + "/"})
                b = r.read().decode("utf8", "ignore")
                if re.search(r'logout|mainFrame|home\.asp|index\.asp', b, re.I) and not re.search(r'name=["\']?Password', b, re.I):
                    return True, "form" + path, base
            except Exception as e: log.append(str(e)[:40])
    return False, "none", " | ".join(log)[:200]

def get_status():
    b = page(["/api/system/info", "/html/main.asp", "/index.asp", "/"])
    if not b: return {"ok": False}
    g = lambda p: (re.search(p, b) or [None, None])[1]
    return {"ok": True, "https": SESSION["base"].startswith("https"), "info": {
        "model": g(r'(?:Model(?:Name)?\s*[:>]\s*|)([A-Z]{2,}[\w\-]{2,})') or "Router",
        "fw": g(r'(V\dR\d[A-Z0-9]+)'), "uptime": g(r'(\d+\s*days?[ ,<\w:\d]*)') or g(r'Up\s?Time[:\s<]*([\d: ]+)'),
        "wan": g(r'WAN[^0-9]{0,40}(\d+\.\d+\.\d+\.\d+)'), "opt": g(r'(-\d{2}\.\d)\s*dBm'),
        "mac": (re.search(r'((?:[\dA-F]{2}[:\-]){5}[\dA-F]{2})', b, re.I) or [None, None])[1]}}

def get_devices():
    b = page(["/api/lan/hosts", "/html/bbsp/common/HostInfo.asp", "/lan_host.asp", "/user/lan_devinfo.asp", "/index.asp"])
    if not b: return {"ok": False}
    devs = []
    for row in re.findall(r'<tr[^>]*>(.*?)</tr>', b, re.S):
        mac = (re.search(r'((?:[\dA-F]{2}[:\-]){5}[\dA-F]{2})', row, re.I) or [None, None])[1]
        ip = (re.search(r'(\d+\.\d+\.\d+\.\d+)', row) or [None, None])[1]
        if not mac and not ip: continue
        txt = re.sub(r'<[^>]+>', ' ', row); txt = re.sub(r'\s+', ' ', txt).strip()
        devs.append({"mac": (mac or "").upper(), "ip": ip or "", "name": txt[:40], "blocked": False})
    if not devs:
        for m in re.finditer(r'"HostName"\s*:\s*"([^"]*)"[^}]*?"IpAddress"\s*:\s*"([\d.]+)"[^}]*?"MacAddress"\s*:\s*"([^"]+)"', b):
            devs.append({"name": m.group(1), "ip": m.group(2), "mac": m.group(3).upper(), "blocked": False})
    return {"ok": True, "devices": devs} if devs else {"ok": False}

def get_wifi():
    b = page(["/api/wlan/basic", "/html/bbsp/common/WlanInfo.asp", "/wlan.asp", "/index.asp"])
    if not b: return {"ok": False}
    ssids = re.findall(r'SSID[^A-Za-z0-9]{0,12}([A-Za-z0-9_\-]{2,32})', b)
    chans = re.findall(r'Channel[:\s<]*([0-9]{1,3})', b)
    bands = [{"ssid": ssids[0] if ssids else None, "ghz": 2.4, "channel": chans[0] if chans else None}]
    if len(ssids) > 1: bands.append({"ssid": ssids[1], "ghz": 5, "channel": chans[1] if len(chans) > 1 else None})
    guest = any("guest" in s.lower() for s in ssids)
    return {"ok": True, "bands": bands, "guest": {"enabled": guest}}

def get_usage():
    b = page(["/api/monitor/wan", "/status/devinfo.asp"])
    nums = [int(x) for x in re.findall(r'(\d{5,})', b)][:2] if b else []
    if len(nums) == 2:
        if USAGE["rx"] is not None:
            USAGE["down_mb"] += max(0, (nums[0] - USAGE["rx"])) / 1e6
            USAGE["up_mb"] += max(0, (nums[1] - USAGE["tx"])) / 1e6
        USAGE["rx"], USAGE["tx"] = nums
        return {"ok": True, "down_mb": USAGE["down_mb"], "up_mb": USAGE["up_mb"]}
    return {"ok": False}

def speedtest():
    import urllib.error
    ts = []
    for _ in range(4):
        t0 = time.time()
        try: urllib.request.urlopen("http://speed.cloudflare.com/__down?bytes=1000", timeout=6).read()
        except Exception: return {"ok": False, "msg": "speed_server_unreachable"}
        ts.append(time.time() - t0)
    ping = min(ts) * 1000; jitter = (max(ts) - min(ts)) * 1000
    t0 = time.time(); d = urllib.request.urlopen("http://speed.cloudflare.com/__down?bytes=20000000", timeout=25).read()
    down = len(d) / (time.time() - t0) / 1e6 * 8
    payload = b"0" * 4000000; t0 = time.time()
    urllib.request.urlopen(urllib.request.Request("http://speed.cloudflare.com/__up", data=payload), timeout=25).read()
    up = len(payload) / (time.time() - t0) / 1e6 * 8
    return {"ok": True, "ping_ms": ping, "jitter_ms": jitter, "loss": 0, "down_mbps": down, "up_mbps": up}

def post_try(paths_json, paths_form, data_form):
    for p in paths_json:
        try:
            r = http(SESSION["base"] + p, data=json.dumps(data_form).encode(),
                     headers={"Content-Type": "application/json", "Referer": SESSION["base"] + "/"})
            b = r.read().decode("utf8", "ignore")
            if re.search(r'"code"\s*:\s*0|success', b, re.I): return True
        except Exception: pass
    for p in paths_form:
        try:
            r = http(SESSION["base"] + p, data=urllib.parse.urlencode(data_form).encode(),
                     headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": SESSION["base"] + "/"})
            if r.status < 400: return True
        except Exception: pass
    return False

def sched_loop():
    while True:
        time.sleep(20)
        now = time.strftime("%H:%M")
        for k in SCHED:
            if not k.get("on"): continue
            inside = k["start"] <= now or now < k["end"] if k["start"] > k["end"] else k["start"] <= now < k["end"]
            if inside != k.get("_applied"):
                if post_try(["/api/security/mac_filter"], ["/index/mac_filter.cgi", "/mac_filter.asp"],
                            {"mac": k["mac"], "block": 1 if inside else 0}):
                    k["_applied"] = inside
threading.Thread(target=sched_loop, daemon=True).start()

class H(BaseHTTPRequestHandler):
    def _json(self, o, code=200):
        b = json.dumps(o, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "POST,GET,OPTIONS")
        self.end_headers(); self.wfile.write(b)
    def do_OPTIONS(self): self._json({})
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
            if not os.path.exists(p): p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netpilot.html")
            try:
                html = open(p, "rb").read()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers(); self.wfile.write(html)
            except FileNotFoundError: self._json({"ok": False, "msg": "index.html not found"})
        elif self.path == "/api/ping": self._json({"ok": True, "session": {"ok": SESSION["ok"]}})
        elif self.path == "/api/status": self._json(get_status())
        elif self.path == "/api/devices": self._json(get_devices())
        elif self.path == "/api/wifi": self._json(get_wifi())
        elif self.path == "/api/usage": self._json(get_usage())
        else: self._json({"ok": False})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/api/login":
            ok, method, base = try_login(body.get("ip", ""), body.get("user", ""), body.get("pass", ""))
            SESSION.update(ok=ok, ip=body.get("ip"), base=base if ok else None, method=method)
            USAGE.update(rx=None, tx=None, t0=time.time(), down_mb=0.0, up_mb=0.0)
            self._json({"ok": ok, "method": method, "info": get_status().get("info") if ok else None,
                        "msg": "" if ok else "الراوتر رفض البيانات أو مش reachable"})
        elif self.path == "/api/speedtest": self._json(speedtest())
        elif self.path == "/api/reboot":
            ok = post_try(["/api/system/reboot"], ["/index/reboot.cgi", "/reboot.asp"], {})
            self._json({"ok": ok})
        elif self.path == "/api/guest":
            ok = post_try(["/api/wlan/guest"], ["/index/wlan_guest.cgi"], {"enable": 1 if body.get("on") else 0})
            self._json({"ok": ok})
        elif self.path == "/api/wifi/pass":
            ok = post_try(["/api/wlan/security"], ["/index/wlan_security.cgi", "/wlan_security.asp"], {"wpaPsk": body.get("pass")})
            self._json({"ok": ok})
        elif self.path == "/api/device/block":
            ok = post_try(["/api/security/mac_filter"], ["/index/mac_filter.cgi", "/mac_filter.asp"],
                          {"mac": body.get("mac"), "block": 1 if body.get("block") else 0})
            self._json({"ok": ok})
        elif self.path == "/api/schedule":
            SCHED[:] = [k for k in SCHED if k["id"] != body.get("id")]; SCHED.append(body)
            self._json({"ok": True})
        else: self._json({"ok": False})
    def log_message(self, *a): pass

if __name__ == "__main__":
    print(f"✅ NetPilot Agent v2 على http://127.0.0.1:{PORT} — عام لكل الراوترات")
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()
