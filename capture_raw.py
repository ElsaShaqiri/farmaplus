"""
Kap kerkesat dhe pergjigjet HTTP (raw) per shtojcen e raportit, nga serveri qe punon ne 127.0.0.1:5000.
Cookie-t dhe token-at maskohen. Nisni serverin ne njerin mod dhe ekzekutoni:

    python tests/capture_raw.py > docs/raw_http_vuln.txt      # serveri ne modin e cenueshem
    python tests/capture_raw.py > docs/raw_http_secure.txt    # serveri me SECURE_MODE=1
"""
import http.client
import json
import re
import urllib.parse

HOST, PORT = "127.0.0.1", 5000


def mask(text):
    text = re.sub(r"session=[^;\s]+", "session=<MASKUAR>", text)
    text = re.sub(r'(csrf_token=)[^&\s]+', r"\1<MASKUAR>", text)
    text = re.sub(r'(X-CSRF-Token: )\S+', r"\1<MASKUAR>", text)
    text = re.sub(r'(name="csrf_token"\n\n)\S+', r"\1<MASKUAR>", text)   # token-i ne trupin multipart
    text = re.sub(r"([A-Za-z]:\\+Users\\+)[^\\]+", r"\1<perdoruesi>", text)   # shtegu lokal ne traceback
    text = re.sub(r"(/home/|/Users/)[^/]+", r"\1<perdoruesi>", text)
    return text


class Client:
    def __init__(self):
        self.cookie = None
        self.csrf = ""

    def send(self, method, path, body=None, ctype=None, extra=None, show=True, label=""):
        headers = {"Host": f"{HOST}:{PORT}"}
        if ctype:
            headers["Content-Type"] = ctype
        if body is not None:
            headers["Content-Length"] = str(len(body.encode()))
        if self.cookie:
            headers["Cookie"] = f"session={self.cookie}"
        headers.update(extra or {})
        conn = http.client.HTTPConnection(HOST, PORT)
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read().decode("utf-8", "replace")
        sc = r.getheader("Set-Cookie")
        if sc and sc.startswith("session="):
            val = sc.split(";", 1)[0].split("=", 1)[1]
            self.cookie = val or None
        m = re.search(r'name="csrf_token" value="([^"]+)"', data) or re.search(r'name="csrf-token" content="([^"]+)"', data)
        if m:
            self.csrf = m.group(1)
        if show:
            req = f"{method} {path} HTTP/1.1\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())
            if body is not None:
                req += "\n\n" + body.replace("\r\n", "\n")
            resp = f"HTTP/1.1 {r.status} {r.reason}\n" + "\n".join(f"{k}: {v}" for k, v in r.getheaders())
            shown = data
            if "text/html" in (r.getheader("Content-Type") or ""):
                shown = summarize_html(data)
            print(f"===== {label}\n--- KERKESA\n{mask(req)}\n--- PERGJIGJJA\n{mask(resp)}\n\n{mask(shown)}\n")
        return r.status, data

    def login(self, user, pw):
        self.send("GET", "/login", show=False)
        body = {"username": user, "password": pw}
        if self.csrf:
            body["csrf_token"] = self.csrf
        self.send("POST", "/login", urllib.parse.urlencode(body), "application/x-www-form-urlencoded", show=False)
        self.send("GET", "/shop", show=False)

    def form(self, path, fields, label):
        if self.csrf:
            fields = dict(fields, csrf_token=self.csrf)
        return self.send("POST", path, urllib.parse.urlencode(fields), "application/x-www-form-urlencoded", label=label)


def summarize_html(html):
    """Vetem pjeset qe kane rendesi per testin (titulli, alert-et, totali, rezultatet e kerkimit)."""
    keep = []
    for pat in [r"<title>.*?</title>", r'<div class="alert">.*?</div>', r"<h1>.*?</h1>",
                r'<p class="search-info">.*?</p>', r'<dt class="tot">.*?</dd>', r"<h3>.*?</h3>",
                r'<div class="ok-line">.*?</div>', r"<b>test123</b>.*",
                r"<pre>.*?</pre>", r"<p>FarmaPlus debug.*?</p>"]:
        keep += re.findall(pat, html, flags=re.S)
    text = "\n".join(k.strip() for k in keep) or html[:400]
    return "[HTML i shkurtuar]\n" + (text if len(text) < 1800 else text[:1800] + "\n...")


a = Client(); a.login("dafina", "dafina123")
d = Client(); d.login("besnik", "besnik123")
v = Client(); v.login("vesa", "vesa123")

# T1 / V1
a.send("GET", "/api/recetat/2401", label="T1a V1 - Dafina: receta e vet 2401")
a.send("GET", "/api/recetat/2402", label="T1b V1 - Dafina: receta e Besnikut 2402")
d.send("GET", "/api/recetat/2402", label="T1c V1 - Besnik: receta e vet 2402 (per Comparer)")
# T2 / V2
a.form("/checkout", {"product_id": 5, "price": "0.99", "quantity": 1}, "T2a V2 - price=0.99")
a.form("/checkout", {"product_id": 5, "price": "39.90", "quantity": -1}, "T2b V2 - quantity=-1")
# T3 / V3
a.send("GET", "/api/porosite/5001", label="T3 V3 - Dafina: porosia 5001 e Besnikut")
# T4 / V4
v.send("GET", "/admin", label="T4a V4 - Vesa (farmacist): GET /admin")
a.send("GET", "/admin", label="T4b V4 - Dafina (klient): GET /admin")
a.form("/admin/recetat/2404/aprovo", {}, "T4c V4 - Dafina aprovon receten e vet 2404")
# T5 / V5
a.form("/checkout", {"product_id": 4, "price": "12.50", "quantity": 1, "coupon": "MIRESEVINI10"}, "T5a V5 - kuponi, hera 1")
a.form("/checkout", {"product_id": 4, "price": "12.50", "quantity": 1, "coupon": "MIRESEVINI10"}, "T5b V5 - kuponi, hera 2")
# T6 / V6
d.form("/checkout", {"product_id": 8, "price": "4.20", "quantity": 1}, "T6 V6 - Besnik: Amoksicilinë pa hapin 1")
# T7 / V7
t = Client()
t.send("GET", "/login", show=False)
body = {"username": "dafina", "password": "dafina123"}
if t.csrf:
    body["csrf_token"] = t.csrf
t.send("POST", "/login", urllib.parse.urlencode(body), "application/x-www-form-urlencoded", label="T7 V7 - Set-Cookie pas kycjes")
# T8 / V8
old = t.cookie
t.send("GET", "/logout", label="T8a V8 - /logout")
t.cookie = old
t.send("GET", "/api/profili", label="T8b V8 - cookie i vjeter pas daljes")
# T9 / V9
a.send("GET", "/shop?q=" + urllib.parse.quote("test123<b>"), label="T9 V9 - q=test123<b>")
# T10 / V10
a.send("GET", "/shop?q=" + urllib.parse.quote("'"), label="T10a V10 - q=' (gabim SQL)")
a.send("GET", "/shop?q=" + urllib.parse.quote("x' OR 1=1 --"), label="T10b V10 - q=x' OR 1=1 --")
# T11 / V11 (header-at shihen te cdo pergjigje; ketu faqja e katalogut)
a.send("GET", "/shop", label="T11 V11 - header-at e pergjigjes")
# T12 / V12
headers = {"X-CSRF-Token": a.csrf} if a.csrf else {}
a.send("PUT", "/api/profili", json.dumps({"phone": "+383 44 000 001", "role": "farmacist"}),
       "application/json", headers, label='T12a V12 - PUT /api/profili me "role":"farmacist"')
a.send("GET", "/admin", label="T12b V12 - Dafina pas mass assignment: GET /admin")
# T13 / V13: ngarkimi i nje skedari HTML si recete (shenja e pademshme test123)
boundary = "----FarmaPlusKufiri7MA4YWxk"
parts = []
if a.csrf:
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{a.csrf}\r\n')
parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="receta.html"\r\n'
             f'Content-Type: text/html\r\n\r\n<b>test123</b> receta\r\n--{boundary}--\r\n')
a.send("POST", "/recetat/ngarko", "".join(parts), f"multipart/form-data; boundary={boundary}",
       label="T13a V13 - ngarkimi i receta.html")
a.send("GET", "/uploads/receta.html", label="T13b V13 - GET /uploads/receta.html")
# U1: POST /checkout pa token CSRF (njesoj si kerkesa qe do ta niste nje sajt tjeter)
a.send("POST", "/checkout", urllib.parse.urlencode({"product_id": 1, "price": "1.80", "quantity": 1}),
       "application/x-www-form-urlencoded", label="U1 - POST /checkout pa csrf_token")
# U2: gjashte kycje te gabuara rresht per llogarine besnik (ne fund, qe bllokimi te mos prishe kapjet e tjera)
u = Client()
for i in range(1, 7):
    u.send("GET", "/login", show=False)
    body = {"username": "besnik", "password": f"gabim{i}"}
    if u.csrf:
        body["csrf_token"] = u.csrf
    u.send("POST", "/login", urllib.parse.urlencode(body), "application/x-www-form-urlencoded",
           show=(i == 6), label="U2 - tentimi i 6-te i gabuar i kycjes (besnik)")
