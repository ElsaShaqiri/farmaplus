"""
Verifikim automatik i cenueshmerive V1-V13, gjetjeve U1-U2 dhe testeve negative.
Nuk e zevendeson testimin me Burp (screenshot-et), por tregon qe cdo rresht i tabeles
sillet njesoj si ne raport, ne te dy modet.

    python tests/verify.py                       # modi i cenueshem: pritet "VULNERABLE"
    SECURE_MODE=1 python tests/verify.py         # modi i rregulluar: pritet "FIXED"
    $env:SECURE_MODE=1; python tests/verify.py   # Windows PowerShell
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["FARMAPLUS_DB"] = os.path.join(tempfile.gettempdir(), "farmaplus_verify.db")
os.environ["FARMAPLUS_UPLOADS"] = os.path.join(tempfile.gettempdir(), "farmaplus_verify_uploads")

import app as farma  # noqa: E402

SECURE = farma.SECURE_MODE
results = []


def check(test_id, title, vulnerable_cond, fixed_cond):
    """vulnerable_cond: e vertete nese sjellja e cenueshme u pa; fixed_cond: e vertete nese u bllokua."""
    ok = fixed_cond if SECURE else vulnerable_cond
    state = ("FIXED" if fixed_cond else "STILL VULNERABLE") if SECURE else ("VULNERABLE" if vulnerable_cond else "NOT REPRODUCED")
    results.append((test_id, title, state, ok))


def new_client():
    farma.init_db()
    farma.FAILED_LOGINS.clear()
    return farma.app.test_client()


def login(c, user, pw):
    return c.post("/login", data={"username": user, "password": pw})


def csrf(c):
    c.get("/shop")
    with c.session_transaction() as s:
        return s.get("csrf", "")


def post(c, url, data):
    data = dict(data)
    if SECURE:
        data["csrf_token"] = csrf(c)
    return c.post(url, data=data)


# ---------------------------------------------------------------- V1 IDOR recetat
c = new_client(); login(c, "dafina", "dafina123")
own = c.get("/api/recetat/2401")
other = c.get("/api/recetat/2402")
check("V1", "IDOR GET /api/recetat/2402 (Dafina -> receta e Besnikut)",
      other.status_code == 200 and other.json["user_id"] == 2,
      other.status_code == 404 and own.status_code == 200)

# ---------------------------------------------------------------- V2 cmimi / sasia
c = new_client(); login(c, "dafina", "dafina123")
r_price = post(c, "/checkout", {"product_id": 5, "price": "0.99", "quantity": 1})
r_neg = post(c, "/checkout", {"product_id": 5, "price": "39.90", "quantity": -1})
r_big = post(c, "/checkout", {"product_id": 3, "price": "4.90", "quantity": 50})
check("V2", "POST /checkout price=0.99 / quantity=-1 / quantity=50",
      b"0.99" in r_price.data and r_neg.status_code == 200 and r_big.status_code == 200,
      b"39.90" in r_price.data and r_neg.status_code == 400 and r_big.status_code == 400)

# ---------------------------------------------------------------- V3 IDOR porosite
c = new_client(); login(c, "dafina", "dafina123")
r = c.get("/api/porosite/5001")
check("V3", "IDOR GET /api/porosite/5001 (porosia e Besnikut, me adresen)",
      r.status_code == 200 and r.json.get("customer") == "Besnik Gashi",
      r.status_code == 404)

# ---------------------------------------------------------------- V4 veprim i farmacistit nga klienti
c = new_client(); login(c, "dafina", "dafina123")
page = c.get("/admin")
r = post(c, "/admin/recetat/2404/aprovo", {})
status_after = c.get("/api/recetat/2404").json["status"]
check("V4", "Klienti: GET /admin dhe POST /admin/recetat/2404/aprovo",
      page.status_code == 200 and status_after == "aprovuar",
      page.status_code == 403 and r.status_code == 403 and status_after == "në pritje")

# ---------------------------------------------------------------- V5 kuponi dy here
c = new_client(); login(c, "dafina", "dafina123")
r1 = post(c, "/checkout", {"product_id": 4, "price": "12.50", "quantity": 1, "coupon": "MIRESEVINI10"})
r2 = post(c, "/checkout", {"product_id": 4, "price": "12.50", "quantity": 1, "coupon": "MIRESEVINI10"})
check("V5", "Kuponi MIRESEVINI10 i perdorur dy here",
      r1.status_code == 200 and r2.status_code == 200 and b"11.25" in r2.data,
      r1.status_code == 200 and r2.status_code == 400)

# ---------------------------------------------------------------- V6 kapercimi i hapit te recetes
c = new_client(); login(c, "dafina", "dafina123")
skip = post(c, "/checkout", {"product_id": 8, "price": "4.20", "quantity": 1})
# rruga normale: hapi 1 me receten 2401 per Loratadine, pastaj hapi 2
step1 = post(c, "/produkt/7/receta", {"prescription_id": 2401})
step2 = post(c, "/checkout", {"product_id": 7, "price": "2.40", "quantity": 1})
check("V6", "POST /checkout product_id=8 pa hapin 1 (receta 2404 ne pritje)",
      skip.status_code == 200 and b"Amoksicilin" in skip.data,
      skip.status_code == 400 and step1.status_code == 200 and step2.status_code == 200)

# ---------------------------------------------------------------- V7 atributet e cookie-t
c = new_client()
r = login(c, "dafina", "dafina123")
cookie = r.headers.get("Set-Cookie", "")
check("V7", "Set-Cookie pa HttpOnly / SameSite",
      "HttpOnly" not in cookie and "SameSite" not in cookie,
      "HttpOnly" in cookie and "SameSite=Lax" in cookie)

# ---------------------------------------------------------------- V8 cookie i vjeter pas daljes
c = new_client(); login(c, "dafina", "dafina123")
old = c.get_cookie("session").value
c.get("/logout")
c.set_cookie("session", old)
r = c.get("/api/profili")
check("V8", "Cookie i vjeter pranohet pas /logout",
      r.status_code == 200, r.status_code == 401)

# ---------------------------------------------------------------- V9 input i reflektuar
c = new_client(); login(c, "dafina", "dafina123")
r = c.get("/shop", query_string={"q": "test123<b>"})
check("V9", "GET /shop?q=test123<b> kthehet pa escaping",
      b"test123<b>" in r.data, b"test123&lt;b&gt;" in r.data and b"test123<b>" not in r.data)

# ---------------------------------------------------------------- V10 SQL injection
c = new_client(); login(c, "dafina", "dafina123")
quote = c.get("/shop", query_string={"q": "'"})
boolean = c.get("/shop", query_string={"q": "x' OR 1=1 --"})
check("V10", "GET /shop?q=' (gabim SQL) dhe q=x' OR 1=1 -- (produkt i fshehur)",
      quote.status_code == 500 and "Kodein".encode() in boolean.data,
      quote.status_code == 200 and "Kodein".encode() not in boolean.data)

# ---------------------------------------------------------------- V11 konfigurimi
c = new_client(); login(c, "dafina", "dafina123")
r = c.get("/shop")
err = c.get("/shop", query_string={"q": "'"})
check("V11", "Header-at e sigurise dhe faqja e gabimit me versione",
      "Content-Security-Policy" not in r.headers and b"Traceback" in err.data and b"Werkzeug" in err.data,
      "Content-Security-Policy" in r.headers and r.headers.get("X-Frame-Options") == "DENY"
      and b"Traceback" not in err.data)

# ---------------------------------------------------------------- V12 mass assignment
c = new_client(); login(c, "dafina", "dafina123")
headers = {"X-CSRF-Token": csrf(c)} if SECURE else {}
r = c.put("/api/profili", json={"phone": "+383 44 999 999", "role": "farmacist"}, headers=headers)
role = c.get("/api/profili").json["role"]
admin_page = c.get("/admin")
check("V12", 'PUT /api/profili me "role":"farmacist"',
      role == "farmacist" and admin_page.status_code == 200,
      r.status_code == 400 and role == "klient")

# ---------------------------------------------------------------- V13 ngarkimi i recetes
import io  # noqa: E402


def upload(c, content, name, ctype):
    data = {"file": (io.BytesIO(content), name, ctype)}
    if SECURE:
        data["csrf_token"] = csrf(c)
    return c.post("/recetat/ngarko", data=data, content_type="multipart/form-data")


c = new_client(); login(c, "dafina", "dafina123")
up = upload(c, b"<b>test123</b> receta", "receta.html", "text/html")
shown = c.get("/uploads/receta.html")
shown_data = shown.get_data()
shown.close()
pdf = upload(c, b"%PDF-1.4\n% receta e skanuar\n", "receta.pdf", "application/pdf")
check("V13", "Ngarkimi i receta.html (text/html) si recete",
      up.status_code == 200 and shown.status_code == 200 and "text/html" in shown.content_type
      and b"<b>test123</b>" in shown_data,
      up.status_code == 400 and shown.status_code == 404 and pdf.status_code == 200)

# ---------------------------------------------------------------- U1 CSRF, U2 kufizimi i tentimeve
c = new_client(); login(c, "dafina", "dafina123")
r = c.post("/checkout", data={"product_id": 1, "price": "1.80", "quantity": 1})
check("U1", "POST /checkout pa token CSRF",
      r.status_code == 200, r.status_code == 403)

c = new_client()
codes = [login(c, "dafina", f"gabim{i}").status_code for i in range(6)]
check("U2", "6 kycje te gabuara rresht",
      429 not in codes, codes[-1] == 429)

# ---------------------------------------------------------------- teste negative (njesoj ne te dy modet)
negatives = []
c = new_client(); login(c, "dafina", "dafina123")
val = c.get_cookie("session").value
payload, rest = val.split(".", 1)
import base64, json  # noqa: E401,E402
data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
data["user_id"], data["role"] = 2, "farmacist"
forged = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
c.set_cookie("session", forged + "." + rest)
negatives.append(("N1", "Cookie i ndryshuar ne Decoder (user_id=2, role=farmacist)",
                  c.get("/api/profili").status_code == 401))

c = new_client()
r = login(c, "dafina", "' OR '1'='1")
negatives.append(("N2", "SQLi ne kycje: password=' OR '1'='1", r.status_code == 200 and b"pasakt" in r.data))

c = new_client()
negatives.append(("N3", "GET /api/recetat/2401 pa cookie", c.get("/api/recetat/2401").status_code == 401))

c = new_client(); login(c, "dafina", "dafina123")
negatives.append(("N4", "GET /api/recetat/9999 (nuk ekziston)", c.get("/api/recetat/9999").status_code == 404))

c = new_client()
before = c.get("/login")
s1 = c.get_cookie("session")
login(c, "dafina", "dafina123")
s2 = c.get_cookie("session")
negatives.append(("N5", "ID e sesionit ndryshon pas kycjes",
                  s2 is not None and (s1 is None or s1.value != s2.value)))

c = new_client(); login(c, "dafina", "dafina123")
r = post(c, "/produkt/8/receta", {"prescription_id": 2404})
negatives.append(("N6", "Hapi 1 me recete ne pritje (2404) refuzohet", r.status_code == 400))

# ---------------------------------------------------------------- raporti
print(f"\nFarmaPlus - SECURE_MODE={'ON' if SECURE else 'OFF'}\n")
for tid, title, state, ok in results:
    print(f"  [{'OK' if ok else '!!'}] {tid:<4} {state:<17} {title}")
print()
for tid, title, ok in negatives:
    print(f"  [{'OK' if ok else '!!'}] {tid:<4} {'NEGATIVE' if ok else 'UNEXPECTED':<17} {title}")
failed = [r for r in results if not r[3]] + [n for n in negatives if not n[2]]
print(f"\n{len(results) + len(negatives) - len(failed)}/{len(results) + len(negatives)} sipas pritjes")
sys.exit(1 if failed else 0)
