"""
FarmaPlus - barnatore online LOKALE, e ndertuar QELLIMISHT me cenueshmeri,
vetem per testimin me Burp Suite (lenda: Siguria ne Internet, FIEK, Opsioni A).

Nisja:
    pip install -r requirements.txt
    python app.py                          # modi i cenueshem  -> http://127.0.0.1:5000
    SECURE_MODE=1 python app.py            # modi i rregulluar (Linux/macOS)
    $env:SECURE_MODE=1; python app.py      # modi i rregulluar (Windows PowerShell)

Databaza SQLite (farmaplus.db) krijohet nga e para ne cdo nisje, qe demonstrimi te jete i perseritshem.

Perdoruesit e testit (te dhena fiktive):
    dafina / dafina123   klient      (user_id = 1)
    besnik / besnik123   klient      (user_id = 2)
    vesa / vesa123   farmacist   (user_id = 3)

Lista e cenueshmerive te qellimshme (V1-V13) eshte te VULNERABILITIES.md.
Cdo rregullim shenohet me "RREGULLIMI Vx" dhe aktivizohet me SECURE_MODE=1.

MOS e hostoni ne internet. Degjon vetem ne 127.0.0.1.
"""
import os
import platform
import secrets
import sqlite3
import time
import mimetypes
import traceback
from importlib.metadata import version as pkg_version

from flask import (Flask, abort, g, jsonify, make_response, redirect, render_template,
                   request, send_from_directory, session, url_for)
from markupsafe import escape
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

SECURE_MODE = os.environ.get("SECURE_MODE") == "1"
HTTPS = os.environ.get("FARMAPLUS_HTTPS") == "1"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("FARMAPLUS_DB", os.path.join(BASE_DIR, "farmaplus.db"))
UPLOAD_DIR = os.environ.get("FARMAPLUS_UPLOADS", os.path.join(BASE_DIR, "uploads"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024   # kufi i pergjithshem per cdo kerkese

if SECURE_MODE:
    # Rregullimi U3: celesi sekret nuk ruhet ne kod; merret nga mjedisi ose gjenerohet ne nisje
    app.secret_key = os.environ.get("FARMAPLUS_SECRET") or secrets.token_hex(32)
    # RREGULLIMI V7: atribute te sigurta per cookie-n e sesionit
    app.config.update(SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=HTTPS,          # Secure kerkon HTTPS
                      PERMANENT_SESSION_LIFETIME=1800)
else:
    # Gjetja U3 (jashte listes): celes sekret i shkruar ne kod dhe ne repository
    app.secret_key = "lab-only-secret-ndryshoje"
    # CENUESHMERIA V7: cookie pa HttpOnly, pa SameSite dhe pa Secure
    app.config.update(SESSION_COOKIE_HTTPONLY=False)


# --------------------------------------------------------------------------- databaza

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'klient',
    email TEXT, phone TEXT, address TEXT
);
CREATE TABLE products (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, pack TEXT, price REAL NOT NULL, cat TEXT,
    icon TEXT, max_qty INTEGER NOT NULL, badge TEXT,
    rx_required INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, note TEXT
);
CREATE TABLE prescriptions (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
    patient TEXT, birth_year INTEGER, doctor TEXT, clinic TEXT, diagnosis TEXT,
    medication TEXT, dosage TEXT, date TEXT, status TEXT NOT NULL, approved_by INTEGER
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
    product_id INTEGER NOT NULL, product TEXT NOT NULL, qty INTEGER NOT NULL, price REAL NOT NULL,
    discount REAL NOT NULL DEFAULT 0, total REAL NOT NULL, coupon TEXT,
    status TEXT NOT NULL DEFAULT 'Në përgatitje', created TEXT NOT NULL
);
CREATE TABLE coupons (code TEXT PRIMARY KEY, percent INTEGER NOT NULL, description TEXT);
CREATE TABLE coupon_uses (user_id INTEGER NOT NULL, code TEXT NOT NULL, order_id INTEGER NOT NULL);
CREATE TABLE sessions (sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
    original TEXT NOT NULL, stored TEXT NOT NULL, ctype TEXT, size INTEGER NOT NULL, created TEXT NOT NULL
);
"""

USERS = [
    (1, "dafina", "dafina123", "Dafina Berisha", "klient", "dafina@farmaplus.test", "+383 44 000 001",
     "Rr. Agim Ramadani 10, Prishtinë"),
    (2, "besnik", "besnik123", "Besnik Gashi", "klient", "besnik@farmaplus.test", "+383 44 000 002",
     "Rr. Garibaldi 4, Prishtinë"),
    (3, "vesa", "vesa123", "Vesa Morina", "farmacist", "vesa@farmaplus.test", "+383 44 000 003",
     "FarmaPlus, Qendra"),
]

# (id, emri, pakoja, cmimi, kategoria, ikona, max_qty, badge, rx_required, active, shenim)
PRODUCTS = [
    (1, "Paracetamol 500 mg", "20 tableta", 1.80, "Dhimbje & temperaturë", "pill", 10, "Pa recetë", 0, 1, None),
    (2, "Ibuprofen 400 mg", "30 tableta", 3.50, "Dhimbje & temperaturë", "pill", 10, "Pa recetë", 0, 1, None),
    (3, "Vitaminë C 1000 mg", "20 tableta shkumëzuese", 4.90, "Vitamina", "tube", 3, "Ofertë: max 3 pako", 0, 1, None),
    (4, "Omega-3 Fish Oil", "60 kapsula", 12.50, "Vitamina", "capsule", 10, "Pa recetë", 0, 1, None),
    (5, "Aparat për matjen e tensionit", "dixhital, për krahun", 39.90, "Pajisje mjekësore", "device", 2,
     "Garanci 2 vjet", 0, 1, None),
    (6, "Krem mbrojtës SPF 50", "50 ml", 15.00, "Kujdesi i lëkurës", "bottle", 10, "Pa recetë", 0, 1, None),
    (7, "Loratadinë 10 mg", "10 tableta", 2.40, "Barna me recetë", "pill", 2, "Me recetë", 1, 1, None),
    (8, "Amoksicilinë 500 mg", "16 kapsula", 4.20, "Barna me recetë", "capsule", 1, "Me recetë", 1, 1, None),
    (9, "Kodeinë 30 mg", "10 tableta", 6.80, "Barna me recetë", "pill", 1, "E tërhequr", 1, 0,
     "E tërhequr nga shitja – vetëm për përdorim të brendshëm të farmacistit"),
]

# Recetat elektronike (te dhena shendetesore -> kategori e ndjeshme). Te gjitha fiktive.
PRESCRIPTIONS = [
    (2401, 1, "Dafina Berisha", 2004, "Dr. Lira Hoxha", "QKMF Prishtinë", "Rinit alergjik",
     "Loratadinë 10 mg", "1 tabletë në ditë, 10 ditë", "2026-11-18", "aprovuar", 3),
    (2402, 2, "Besnik Gashi", 1998, "Dr. Ilir Morina", "QKMF Prishtinë", "Hipertension arterial",
     "Amlodipinë 5 mg", "1 tabletë në mëngjes", "2026-11-19", "aprovuar", 3),
    (2403, 2, "Besnik Gashi", 1998, "Dr. Ilir Morina", "QKMF Prishtinë", "Kontroll periodik",
     "Vitaminë D3 1000 IU", "1 kapsulë në ditë, 30 ditë", "2026-11-20", "aprovuar", 3),
    (2404, 1, "Dafina Berisha", 2004, "Dr. Lira Hoxha", "QKMF Prishtinë", "Faringjit bakterial",
     "Amoksicilinë 500 mg", "1 kapsulë çdo 8 orë, 7 ditë", "2026-12-01", "në pritje", None),
]

SEED_ORDERS = [
    (5001, 2, 4, "Omega-3 Fish Oil", 2, 12.50, 0, 25.00, None, "Dërguar", "2026-11-28 10:14"),
    (5002, 2, 5, "Aparat për matjen e tensionit", 1, 39.90, 0, 39.90, None, "Në përgatitje", "2026-12-02 17:40"),
]


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    con.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
                    [(i, u, generate_password_hash(p), n, r, e, ph, a) for i, u, p, n, r, e, ph, a in USERS])
    con.executemany("INSERT INTO products VALUES (?,?,?,?,?,?,?,?,?,?,?)", PRODUCTS)
    con.executemany("INSERT INTO prescriptions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", PRESCRIPTIONS)
    con.executemany("INSERT INTO orders VALUES (?,?,?,?,?,?,?,?,?,?,?)", SEED_ORDERS)
    con.execute("INSERT INTO coupons VALUES ('MIRESEVINI10', 10, '10% zbritje, vetëm një herë për klient')")
    con.commit()
    con.close()
    # skedaret e ngarkuar (V13) fshihen bashke me databazen
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    for f in os.listdir(UPLOAD_DIR):
        os.remove(os.path.join(UPLOAD_DIR, f))


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


# --------------------------------------------------------------------------- ndihmese

FAILED_LOGINS = {}          # U2: username -> [numri, koha e pare]
MAX_FAILS, LOCK_SECONDS = 5, 300


def page_error(message, status=400, heading="Kërkesa nuk u pranua"):
    return render_template("error.html", heading=heading, message=message), status


def login_required():
    if not g.user:
        abort(redirect(url_for("login")))


def pharmacist_required():
    login_required()
    if SECURE_MODE and g.user["role"] != "farmacist":
        # RREGULLIMI V4: kontrolli i rolit ne server per cdo veprim te farmacistit
        abort(make_response(page_error("Ky veprim lejohet vetëm për farmacistin.", 403, "Qasje e ndaluar")))
    # CENUESHMERIA V4: kontrollohet vetem kycja, jo roli


def get_product(pid):
    return db().execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()


PHOTO_DIR = os.path.join(BASE_DIR, "static", "img", "produkte")


def product_photos():
    """Fotot e produkteve: static/img/produkte/<id>.jpg (ose .png/.webp); pa foto shfaqet ikona."""
    photos = {}
    if os.path.isdir(PHOTO_DIR):
        for f in os.listdir(PHOTO_DIR):
            stem, ext = os.path.splitext(f)
            if stem.isdigit() and ext.lower() in (".jpg", ".jpeg", ".png", ".webp"):
                photos[int(stem)] = f
    return photos


def user_columns():
    return [r["name"] for r in db().execute("PRAGMA table_info(users)")]


@app.before_request
def load_user():
    g.user = None
    uid = session.get("user_id")
    if uid:
        if SECURE_MODE:
            # RREGULLIMI V8: sesioni duhet te ekzistoje ne server; pas daljes fshihet
            row = db().execute("SELECT 1 FROM sessions WHERE sid = ? AND user_id = ?",
                               (session.get("sid", ""), uid)).fetchone()
            if not row:
                session.clear()
                uid = None
        # CENUESHMERIA V8: cookie i nenshkruar pranohet edhe pasi perdoruesi ka dale
        if uid:
            g.user = db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    if SECURE_MODE and g.user and request.method in ("POST", "PUT", "DELETE"):
        # Rregullimi U1: token CSRF per cdo kerkese qe ndryshon gjendjen
        token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(token, expected):
            if request.path.startswith("/api/"):
                return jsonify(error="CSRF token mungon ose është i pavlefshëm"), 403
            return page_error("Token-i CSRF mungon ose është i pavlefshëm.", 403, "Kërkesa u refuzua")


@app.after_request
def security_headers(resp):
    if SECURE_MODE:
        # RREGULLIMI V11: header-at e sigurise
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        resp.headers["Referrer-Policy"] = "same-origin"
        if HTTPS:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
    # CENUESHMERIA V11: asnje header sigurie; header-i Server zbulon Werkzeug dhe Python
    return resp


@app.errorhandler(Exception)
def on_error(e):
    if isinstance(e, HTTPException):
        return e
    if SECURE_MODE:
        # RREGULLIMI V11: gabimi regjistrohet ne server, perdoruesi sheh mesazh te pergjithshem
        app.logger.exception("Gabim i brendshem")
        return page_error("Ndodhi një gabim i brendshëm. Provo përsëri më vonë.", 500, "Gabim i brendshëm")
    # CENUESHMERIA V11: faqja e gabimit zbulon traceback-un, query-n SQL dhe versionet
    body = (
        "<h1>500 Internal Server Error</h1>"
        f"<pre>{escape(traceback.format_exc())}</pre>"
        f"<p>FarmaPlus debug · Flask {pkg_version('flask')} · Werkzeug {pkg_version('werkzeug')} · "
        f"Python {platform.python_version()} · SQLite {sqlite3.sqlite_version} · {platform.system()}</p>"
    )
    return body, 500


@app.context_processor
def inject():
    csrf = None
    if SECURE_MODE:
        csrf = session.setdefault("csrf", secrets.token_urlsafe(32))
    u = g.get("user")
    return {"secure": SECURE_MODE, "user": u["name"] if u else None, "role": u["role"] if u else None,
            "path": request.path, "csrf": csrf}


# --------------------------------------------------------------------------- kycja

@app.route("/")
def index():
    return redirect(url_for("shop") if g.user else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")

        if SECURE_MODE:
            # Rregullimi U2: bllokim i perkohshem pas 5 tentimeve te deshtuara
            count, first = FAILED_LOGINS.get(u, (0, time.time()))
            if time.time() - first > LOCK_SECONDS:
                count, first = 0, time.time()
            if count >= MAX_FAILS:
                return render_template("login.html",
                                       error="Shumë tentime të pasakta. Provo përsëri pas 5 minutash."), 429

        # Query me parametra (kycja NUK eshte e cenueshme ndaj SQLi - test negativ)
        user = db().execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()
        if user and check_password_hash(user["password_hash"], p):
            FAILED_LOGINS.pop(u, None)
            session.clear()
            sid = secrets.token_urlsafe(32)
            db().execute("INSERT INTO sessions VALUES (?,?,?)", (sid, user["id"], time.time()))
            db().commit()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            session["sid"] = sid
            if SECURE_MODE:
                session.permanent = True
            return redirect(url_for("admin") if user["role"] == "farmacist" else url_for("shop"))

        if SECURE_MODE:
            FAILED_LOGINS[u] = (count + 1, first)
        error = "Emri i përdoruesit ose fjalëkalimi është i pasaktë."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    if SECURE_MODE:
        # RREGULLIMI V8: sesioni fshihet edhe ne server
        db().execute("DELETE FROM sessions WHERE sid = ?", (session.get("sid", ""),))
        db().commit()
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------- katalogu dhe porosia

@app.route("/shop")
def shop():
    login_required()
    q = request.args.get("q", "").strip()
    if q:
        if SECURE_MODE:
            # RREGULLIMI V10: query me parametra
            rows = db().execute("SELECT * FROM products WHERE active = 1 AND name LIKE ? ORDER BY id",
                                (f"%{q}%",)).fetchall()
        else:
            # CENUESHMERIA V10: input-i i perdoruesit futet direkt ne SQL
            sql = f"SELECT * FROM products WHERE active = 1 AND name LIKE '%{q}%' ORDER BY id"
            rows = db().execute(sql).fetchall()
    else:
        rows = db().execute("SELECT * FROM products WHERE active = 1 ORDER BY id").fetchall()
    # V9: shabllloni shop.html e shfaq q pa escaping ne modin e cenueshem
    return render_template("shop.html", products=rows, q=q, photos=product_photos())


@app.route("/produkt/<int:pid>/receta", methods=["GET", "POST"])
def rx_step(pid):
    """Hapi 1 i blerjes se barnit me recete: verifikimi i recetes."""
    login_required()
    product = get_product(pid)
    if not product or not product["active"] or not product["rx_required"]:
        abort(404)
    mine = db().execute("SELECT * FROM prescriptions WHERE user_id = ? ORDER BY id", (g.user["id"],)).fetchall()
    if request.method == "GET":
        return render_template("rx_step.html", product=product, items=mine, step=1)

    try:
        rx_id = int(request.form.get("prescription_id", ""))
    except ValueError:
        return page_error("Zgjidh një recetë.")
    rx = db().execute("SELECT * FROM prescriptions WHERE id = ? AND user_id = ?", (rx_id, g.user["id"])).fetchone()
    if not rx or rx["status"] != "aprovuar" or rx["medication"] != product["name"]:
        return page_error("Receta nuk është e vlefshme për këtë barnë ose nuk është aprovuar nga farmacisti.")
    session["rx_verified"] = pid
    return render_template("rx_step.html", product=product, rx=rx, step=2)


@app.route("/checkout", methods=["POST"])
def checkout():
    """Hapi 2 (ose i vetmi hap per produktet pa recete): krijimi i porosise."""
    login_required()
    try:
        pid = int(request.form.get("product_id", ""))
        qty = int(request.form.get("quantity", "1"))
    except ValueError:
        abort(400)
    product = get_product(pid)
    if not product or not product["active"]:
        abort(404)

    if product["rx_required"]:
        if SECURE_MODE:
            # RREGULLIMI V6: hapi 1 (verifikimi i recetes) eshte i detyrueshem
            if session.get("rx_verified") != pid:
                return page_error("Ky barnë kërkon recetë të verifikuar. Fillo nga hapi 1.")
            session.pop("rx_verified", None)
        # CENUESHMERIA V6: serveri nuk kontrollon nese hapi 1 eshte kryer

    if SECURE_MODE:
        # RREGULLIMI V2: sasia validohet ne server, cmimi merret nga databaza
        if qty < 1 or qty > product["max_qty"]:
            return page_error(f"Sasi e pavlefshme. Për këtë produkt lejohen 1–{product['max_qty']} pako.")
        price = product["price"]
    else:
        # CENUESHMERIA V2: serveri i beson cmimit dhe sasise qe vijne nga klienti
        price = float(request.form.get("price", product["price"]))

    subtotal = round(price * qty, 2)
    code = request.form.get("coupon", "").strip().upper()
    discount = 0.0
    if code:
        coupon = db().execute("SELECT * FROM coupons WHERE code = ?", (code,)).fetchone()
        if not coupon:
            return page_error("Kuponi nuk ekziston.")
        if SECURE_MODE:
            # RREGULLIMI V5: kuponi njeperdorimesh kontrollohet ne databaze
            used = db().execute("SELECT 1 FROM coupon_uses WHERE user_id = ? AND code = ?",
                                (g.user["id"], code)).fetchone()
            if used:
                return page_error(f"Kuponin {code} e ke përdorur një herë.")
        # CENUESHMERIA V5: perdorimi i meparshem regjistrohet, por nuk kontrollohet
        discount = round(subtotal * coupon["percent"] / 100, 2)
    total = round(subtotal - discount, 2)

    cur = db().execute(
        "INSERT INTO orders (user_id, product_id, product, qty, price, discount, total, coupon, created) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (g.user["id"], pid, product["name"], qty, price, discount, total, code or None,
         time.strftime("%Y-%m-%d %H:%M")))
    oid = cur.lastrowid
    if code:
        db().execute("INSERT INTO coupon_uses VALUES (?,?,?)", (g.user["id"], code, oid))
    db().commit()
    return render_template("confirm.html", oid=oid, product=product, qty=qty, price=price,
                           discount=discount, code=code, total=total)


@app.route("/porosite")
def orders():
    login_required()
    mine = db().execute("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return render_template("orders.html", orders=mine)


@app.route("/porosite/<int:oid>")
def order_page(oid):
    login_required()
    return render_template("order.html", oid=oid)


@app.route("/api/porosite/<int:oid>")
def api_order(oid):
    if not g.user:
        return jsonify(error="Unauthorized"), 401
    o = db().execute(
        "SELECT o.*, u.name AS customer, u.phone, u.address FROM orders o JOIN users u ON u.id = o.user_id "
        "WHERE o.id = ?", (oid,)).fetchone()
    if not o:
        return jsonify(error="Not found"), 404
    if SECURE_MODE and o["user_id"] != g.user["id"] and g.user["role"] != "farmacist":
        # RREGULLIMI V3: porosia shihet vetem nga pronari ose farmacisti
        return jsonify(error="Not found"), 404
    # CENUESHMERIA V3 (IDOR): nuk kontrollohet kujt i takon porosia
    return jsonify(dict(o))


# --------------------------------------------------------------------------- recetat

@app.route("/recetat")
def prescriptions():
    login_required()
    mine = db().execute("SELECT * FROM prescriptions WHERE user_id = ? ORDER BY id", (g.user["id"],)).fetchall()
    return render_template("prescriptions.html", items=mine)


@app.route("/recetat/<int:rx_id>")
def prescription_page(rx_id):
    login_required()
    # Faqja merr te dhenat me fetch() nga API-ja me poshte
    return render_template("prescription.html", rx_id=rx_id)


@app.route("/api/recetat/<int:rx_id>")
def api_prescription(rx_id):
    if not g.user:
        return jsonify(error="Unauthorized"), 401
    rx = db().execute("SELECT * FROM prescriptions WHERE id = ?", (rx_id,)).fetchone()
    if not rx:
        return jsonify(error="Not found"), 404
    if SECURE_MODE and rx["user_id"] != g.user["id"] and g.user["role"] != "farmacist":
        # RREGULLIMI V1: kontrolli i autorizimit (pronesia e objektit).
        # 404 ne vend te 403 qe te mos zbulohet se receta ekziston.
        return jsonify(error="Not found"), 404
    # CENUESHMERIA V1 (IDOR): nuk kontrollohet nese receta i perket perdoruesit
    return jsonify(dict(rx))


# --------------------------------------------------------------------------- ngarkimi i recetes (V13)

ALLOWED_RX = {".pdf": b"%PDF-", ".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff"}
MAX_RX_BYTES = 2 * 1024 * 1024


@app.route("/recetat/ngarko", methods=["GET", "POST"])
def rx_upload():
    """Klienti ngarkon recetën e letrës (PDF ose foto) që farmacisti ta shohë."""
    login_required()
    if request.method == "GET":
        return render_template("upload.html")
    f = request.files.get("file")
    if not f or not f.filename:
        return page_error("Zgjidh skedarin e recetës.")
    data = f.read()
    original = os.path.basename(f.filename.replace("\\", "/"))
    if SECURE_MODE:
        # RREGULLIMI V13: lejohen vetem PDF, JPG dhe PNG; kontrollohet permbajtja (magic bytes),
        # jo emri ose Content-Type qe dergon klienti; emri ne disk eshte i rastesishem
        ext = os.path.splitext(original)[1].lower()
        magic = ALLOWED_RX.get(ext)
        if not magic or not data.startswith(magic):
            return page_error("Lejohen vetëm skedarë PDF, JPG ose PNG.")
        if len(data) > MAX_RX_BYTES:
            return page_error("Skedari është më i madh se 2 MB.")
        stored = secrets.token_hex(16) + ext
        ctype = mimetypes.types_map.get(ext, "application/octet-stream")
    else:
        # CENUESHMERIA V13: pranohet cdo lloj skedari; ruhet me emrin qe dergon klienti
        # dhe me Content-Type qe deklaron klienti (os.path.basename vetem qe lab-i te mos prishet)
        stored = original
        ctype = f.mimetype
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    with open(os.path.join(UPLOAD_DIR, stored), "wb") as out:
        out.write(data)
    db().execute("INSERT INTO uploads (user_id, original, stored, ctype, size, created) VALUES (?,?,?,?,?,?)",
                 (g.user["id"], original, stored, ctype, len(data), time.strftime("%Y-%m-%d %H:%M")))
    db().commit()
    return render_template("upload.html", done=original, link=url_for("uploaded_file", name=stored))


@app.route("/uploads/<path:name>")
def uploaded_file(name):
    login_required()
    row = db().execute("SELECT * FROM uploads WHERE stored = ?", (name,)).fetchone()
    if not row:
        abort(404)
    if SECURE_MODE:
        # RREGULLIMI V13: skedari shihet vetem nga pronari ose farmacisti dhe shkarkohet si attachment
        if row["user_id"] != g.user["id"] and g.user["role"] != "farmacist":
            abort(404)
        return send_from_directory(UPLOAD_DIR, name, mimetype=row["ctype"], as_attachment=True,
                                   download_name=row["original"])
    # CENUESHMERIA V13: skedari shfaqet ne te njejtin origin, me llojin sipas prapashtesës (.html si faqe)
    return send_from_directory(UPLOAD_DIR, name)


# --------------------------------------------------------------------------- profili (API JSON)

@app.route("/profili")
def profile():
    login_required()
    return render_template("profile.html")


@app.route("/api/profili", methods=["GET", "PUT"])
def api_profile():
    if not g.user:
        return jsonify(error="Unauthorized"), 401
    if request.method == "PUT":
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Pritet JSON"), 400
        if SECURE_MODE:
            # RREGULLIMI V12: lejohen vetem fushat qe perdoruesi ka te drejte t'i ndryshoje
            allowed = {"name", "email", "phone", "address"}
            extra = sorted(set(data) - allowed)
            if extra:
                return jsonify(error="Fusha të palejuara: " + ", ".join(extra)), 400
        else:
            # CENUESHMERIA V12 (mass assignment): pranohet cdo kolone e tabeles users
            allowed = set(user_columns()) - {"id"}
        changes = {k: v for k, v in data.items() if k in allowed}
        for k, v in changes.items():
            if not isinstance(v, str) or not v.strip() or len(v) > 200:
                return jsonify(error=f"Vlerë e pavlefshme për {k}"), 400
        for k, v in changes.items():
            db().execute(f"UPDATE users SET {k} = ? WHERE id = ?", (v.strip(), g.user["id"]))
        db().commit()
        g.user = db().execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        session["name"] = g.user["name"]
    u = g.user
    return jsonify(id=u["id"], username=u["username"], name=u["name"], role=u["role"],
                   email=u["email"], phone=u["phone"], address=u["address"])


# --------------------------------------------------------------------------- paneli i farmacistit

@app.route("/admin")
def admin():
    pharmacist_required()
    pending = db().execute("SELECT * FROM prescriptions WHERE status = 'në pritje' ORDER BY id").fetchall()
    all_orders = db().execute(
        "SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC").fetchall()
    products = db().execute("SELECT * FROM products ORDER BY id").fetchall()
    uploads = db().execute(
        "SELECT up.*, u.name AS customer FROM uploads up JOIN users u ON u.id = up.user_id ORDER BY up.id DESC").fetchall()
    return render_template("admin.html", pending=pending, orders=all_orders, products=products, uploads=uploads,
                           done=request.args.get("ok"))


@app.route("/admin/recetat/<int:rx_id>/aprovo", methods=["POST"])
def admin_approve(rx_id):
    pharmacist_required()
    rx = db().execute("SELECT * FROM prescriptions WHERE id = ?", (rx_id,)).fetchone()
    if not rx:
        abort(404)
    db().execute("UPDATE prescriptions SET status = 'aprovuar', approved_by = ? WHERE id = ?",
                 (g.user["id"], rx_id))
    db().commit()
    return redirect(url_for("admin", ok=f"Receta #{rx_id} u aprovua"))


@app.route("/admin/produktet/<int:pid>/cmimi", methods=["POST"])
def admin_price(pid):
    pharmacist_required()
    if not get_product(pid):
        abort(404)
    try:
        price = round(float(request.form.get("price", "")), 2)
    except ValueError:
        return page_error("Çmim i pavlefshëm.")
    if not 0 < price < 10000:
        return page_error("Çmimi duhet të jetë mes 0 dhe 10000 €.")
    db().execute("UPDATE products SET price = ? WHERE id = ?", (price, pid))
    db().commit()
    return redirect(url_for("admin", ok=f"Çmimi i produktit #{pid} u ndryshua"))


if __name__ == "__main__":
    init_db()
    if SECURE_MODE:
        # RREGULLIMI V11: header-i Server mos ta zbuloje softuerin dhe versionet
        from werkzeug.serving import WSGIRequestHandler
        WSGIRequestHandler.version_string = lambda self: "FarmaPlus"
    print(f"FarmaPlus - SECURE_MODE={'ON' if SECURE_MODE else 'OFF'} - databaza: {DB_PATH}")
    app.run(host="127.0.0.1", port=5000, debug=False)
