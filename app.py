from flask import Flask, request, jsonify, render_template_string, redirect, session, Response, has_request_context, send_from_directory
import sqlite3
import csv
import io
import hashlib
import hmac
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "GaziMediaPanelSecret2026")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ── Veritabanı konumu ─────────────────────────────────────────────────────────
# Railway'de uygulama klasörü her yayınlamada sıfırlanır. Lisansların kaybolmaması için
# veritabanı kalıcı bir Volume'da tutulmalıdır:
#   - Railway'de servise bir Volume ekleyin (ör. mount path: /data)  -> otomatik algılanır
#   - ya da DB_PATH ortam değişkenine tam dosya yolunu yazın.
_ON_RAILWAY = any(k.startswith("RAILWAY_") for k in os.environ)
_VOL = os.environ.get("RAILWAY_VOLUME_MOUNT_PATH", "").strip()
_ENV_DB = os.environ.get("DB_PATH", "").strip()
if _ENV_DB:
    DB_PATH = _ENV_DB
elif _VOL:
    DB_PATH = os.path.join(_VOL, "licenses.db")
else:
    DB_PATH = os.path.join(BASE_DIR, "licenses.db")
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
DB_PERSISTENT = bool(_ENV_DB or _VOL)
DB_WARN = ""
if _ON_RAILWAY and not DB_PERSISTENT:
    DB_WARN = ("DİKKAT: Veritabanı kalıcı bir Volume'da değil. Bir sonraki yayınlamada (deploy) TÜM LİSANSLAR SİLİNİR. "
               "Railway'de bu servise bir Volume ekleyin (ör. /data) ve yeniden yayınlayın.")
BACKUP_DIR = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "backups")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT UNIQUE NOT NULL,
            hw_id TEXT NOT NULL,
            product TEXT DEFAULT 'gazi-hr',
            customer_name TEXT,
            customer_email TEXT,
            customer_phone TEXT,
            issued_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL,
            is_revoked INTEGER DEFAULT 0,
            revoke_reason TEXT,
            last_seen TEXT,
            verify_count INTEGER DEFAULT 0,
            notes TEXT,
            package TEXT DEFAULT 'enterprise'
        )
    """)
    for col, dflt in [("package", "'enterprise'"), ("product", "'gazi-hr'")]:
        try:
            conn.execute(f"ALTER TABLE licenses ADD COLUMN {col} TEXT DEFAULT {dflt}")
            conn.commit()
        except Exception:
            pass

    # Lisans bazlı takip alanları: eski veritabanlarını bozmadan sonradan eklenir.
    # Böylece hangi lisansın ne zaman ve kim tarafından oluşturulduğu / aktifleştirildiği /
    # uzatıldığı / iptal edildiği detay ekranında ve Excel çıktısında izlenebilir.
    for col in [
        "created_by TEXT",
        "activated_at TEXT",
        "activated_by TEXT",
        "activated_ip TEXT",
        "extended_at TEXT",
        "extended_by TEXT",
        "updated_at TEXT",
        "updated_by TEXT",
        "revoked_at TEXT",
        "revoked_by TEXT",
    ]:
        try:
            conn.execute(f"ALTER TABLE licenses ADD COLUMN {col}")
            conn.commit()
        except Exception:
            pass
    conn.execute("""
        CREATE TABLE IF NOT EXISTS admin_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT,
            detail TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Eski veritabanlarıyla uyumlu kalmak için işlem geçmişine ek takip alanları sonradan eklenir.
    # Mevcut kayıtlar bozulmaz; yeni kayıtlar daha detaylı tutulur.
    for col in [
        "username TEXT",
        "ip_address TEXT",
        "user_agent TEXT",
        "path TEXT",
        "method TEXT",
    ]:
        try:
            conn.execute(f"ALTER TABLE audit_log ADD COLUMN {col}")
            conn.commit()
        except Exception:
            pass
    conn.execute("""
        CREATE TABLE IF NOT EXISTS products (
            slug TEXT PRIMARY KEY,
            prefix TEXT UNIQUE NOT NULL,
            label TEXT NOT NULL,
            secret TEXT NOT NULL,
            color TEXT DEFAULT '#475467',
            emoji TEXT DEFAULT '',
            badge TEXT DEFAULT '',
            api_alias TEXT DEFAULT '',
            sort_order INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Varsayılan ürünler yalnızca ilk kurulumda bir kez eklenir; sonrasında ürünler panelden yönetilir.
    if not conn.execute("SELECT value FROM admin_settings WHERE key='products_seeded'").fetchone():
        for i, (slug, prefix, key, label, color, badge, alias, emoji) in enumerate(_DEFAULT_PRODUCTS):
            conn.execute(
                "INSERT OR IGNORE INTO products (slug,prefix,label,secret,color,emoji,badge,api_alias,sort_order) VALUES (?,?,?,?,?,?,?,?,?)",
                (slug, prefix, label, bytes(key).decode("utf-8"), color, emoji, badge, alias, i),
            )
        conn.execute("INSERT OR REPLACE INTO admin_settings VALUES ('products_seeded','1')")
        conn.commit()
    existing = conn.execute("SELECT value FROM admin_settings WHERE key='admin_pass_hash'").fetchone()
    if not existing:
        h = hashlib.sha256("GaziMedia2026!".encode()).hexdigest()
        conn.execute("INSERT INTO admin_settings VALUES ('admin_pass_hash',?)", (h,))
        conn.execute("INSERT OR IGNORE INTO admin_settings VALUES ('admin_user','gazi')")
    conn.commit()
    conn.close()


# ── İmzalama anahtarları ──────────────────────────────────────────────────────
_K_HR = [
    0x47,0x61,0x7A,0x69,0x4D,0x65,0x64,0x79,0x61,0x48,0x52,
    0x32,0x30,0x32,0x36,0x53,0x65,0x63,0x72,0x65,0x74,0x4B,
    0x65,0x79,0x5F,0x44,0x6F,0x4E,0x6F,0x74,0x53,0x68,0x61,0x72,0x65
]
_K_ASC = [
    0x41,0x75,0x74,0x6F,0x53,0x65,0x72,0x76,0x69,0x73,0x43,
    0x52,0x4D,0x2D,0x32,0x30,0x32,0x35,0x2D,0x4C,0x69,0x63,
    0x4B,0x65,0x79,0x2D,0x47,0x61,0x7A,0x69
]
_K_FT = [
    70,105,121,97,116,84,101,107,108,105,102,105,45,69,84,65,
    45,65,110,97,108,105,116,105,107,45,50,48,50,54,45,76,105,99,75,101,121
]
_K_ETA = [
    0x45,0x54,0x41,0x44,0x4B,0x47,0x61,0x7A,0x69,0x4D,0x65,0x64,
    0x79,0x61,0x32,0x30,0x32,0x36,0x53,0x65,0x63,0x72,0x65,0x74,
    0x4B,0x65,0x79,0x5F,0x45,0x54,0x41,0x6E,0x61,0x6C,0x69,0x74
]
_K_KKDIK = [
    75,75,68,73,75,83,117,105,116,101,50,48,50,54,
    71,97,122,105,77,101,100,105,97,83,101,99,114,101,116,75,101,121
]
_K_ETNTK = [
    69,116,97,110,111,109,84,101,107,108,105,102,83,105,115,
    116,101,109,105,50,48,50,54,71,97,122,105,77,101,100,105,
    97,83,101,99,114,101,116,75,101,121
]
_K_ETNFT = [
    69,116,97,110,111,109,70,97,116,117,114,97,83,105,115,116,
    101,109,105,50,48,50,54,71,97,122,105,77,101,100,105,97,83,
    101,99,114,101,116,75,101,121
]
# Etanom Tedarik (ETNTD) — Tedarik Suite utils/license_manager.py ile AYNI olmalı
_K_ETNTD = [
    69,116,97,110,111,109,84,101,100,97,114,105,107,83,105,115,
    116,101,109,105,50,48,50,54,71,97,122,105,77,101,100,105,
    97,83,101,99,114,101,116,75,101,121
]
# Etanom Maliyet (ETNMS) — Maliyet Suite utils/license_manager.py ile AYNI olmalı
_K_ETNMS = [
    69,116,97,110,111,109,77,97,108,105,121,101,116,83,105,115,
    116,101,109,105,50,48,50,54,71,97,122,105,77,101,100,105,
    97,83,101,99,114,101,116,75,101,121
]

# İlk kurulumda otomatik eklenen ürünler: (kod, önek, imza anahtarı, ad, renk, rozet, eski API takma adı, emoji)
_DEFAULT_PRODUCTS = [
    ("gazi-hr",        "GMHR",  _K_HR,    "Gazi HR",                "#3b82f6", "HR", "hr",         "👥"),
    ("autoservis-crm", "ASC",   _K_ASC,   "AutoServis CRM",         "#f97316", "AS", "autoservis", "🔧"),
    ("fiyat-teklifi",  "FTK",   _K_FT,    "Fiyat Teklifi",          "#10b981", "FT", "",           "📊"),
    ("eta-analitik",   "ETADK", _K_ETA,   "ETA Analitik ERP",       "#8b5cf6", "EA", "eta",        "🚢"),
    ("kkdik",          "KKDIK", _K_KKDIK, "KKDİK Suite",            "#06b6d4", "KK", "",           "⚗️"),
    ("etanom-teklif",  "ETNTK", _K_ETNTK, "Etanom Teklif",          "#f59e0b", "ET", "",           "📄"),
    ("etanom-fatura",  "ETNFT", _K_ETNFT, "Etanom Fatura (İhracat)","#dc2626", "EF", "",           "🧾"),
    ("etanom-tedarik", "ETNTD", _K_ETNTD, "Etanom Tedarik",         "#0284c7", "ED", "",           "🛒"),
    ("etanom-maliyet", "ETNMS", _K_ETNMS, "Etanom Maliyet",         "#0d9488", "EM", "",           "📈"),
]

# Çalışma anındaki ürün listesi: veritabanındaki 'products' tablosundan yüklenir.
PRODUCTS = {}


def _load_products():
    conn = get_db()
    rows = conn.execute("SELECT * FROM products ORDER BY sort_order, rowid").fetchall()
    conn.close()
    PRODUCTS.clear()
    for r in rows:
        PRODUCTS[r["slug"]] = {
            "prefix": r["prefix"], "key": (r["secret"] or "").encode("utf-8"), "label": r["label"],
            "color": r["color"] or "#475467", "emoji": r["emoji"] or "",
            "badge": (r["badge"] or r["label"][:2]).upper(), "alias": r["api_alias"] or "",
        }


init_db()
_load_products()


def _sign(key_bytes, data: str) -> str:
    return hmac.new(bytes(key_bytes), data.encode(), hashlib.sha256).hexdigest()


def _to_base36(num: int) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if num <= 0:
        return "0"
    out = ""
    while num:
        out = chars[num % 36] + out
        num //= 36
    return out


def gen_key(hw_id: str, expires_at: str, product: str = "gazi-hr") -> str:
    cfg = PRODUCTS.get(product) or next(iter(PRODUCTS.values()))
    hw_hash = hashlib.sha256(hw_id.encode()).hexdigest()[:6].upper()
    ts = int(datetime.fromisoformat(expires_at).timestamp())
    r = _to_base36(ts)
    prefix = cfg["prefix"]
    data = f"{prefix}-{hw_hash}-{r}"
    chk = _sign(cfg["key"], data)[:8].upper()
    return f"{data}-{chk}"


def validate_key_math(license_key: str, hw_id: str, expires_at: str, product: str):
    cfg = PRODUCTS.get(product)
    if not cfg:
        return False, "Bilinmeyen ürün"
    key = (license_key or "").strip().upper()
    parts = key.split("-")
    if len(parts) != 4:
        return False, "Lisans formatı hatalı"
    prefix, hw_hash, encoded_ts, checksum = parts
    if prefix != cfg["prefix"]:
        return False, "Prefix eşleşmiyor"
    expected_hash = hashlib.sha256(hw_id.encode()).hexdigest()[:6].upper()
    if hw_hash != expected_hash:
        return False, "HW hash eşleşmiyor"
    expected_data = f"{cfg['prefix']}-{expected_hash}-{encoded_ts}"
    expected_checksum = _sign(cfg["key"], expected_data)[:8].upper()
    if checksum != expected_checksum:
        return False, "Checksum eşleşmiyor"
    expected_full = gen_key(hw_id, expires_at, product)
    if expected_full != key:
        return False, f"Beklenen anahtar farklı: {expected_full}"
    return True, "Matematiksel doğrulama başarılı"


def get_admin():
    conn = get_db()
    u = conn.execute("SELECT value FROM admin_settings WHERE key='admin_user'").fetchone()
    p = conn.execute("SELECT value FROM admin_settings WHERE key='admin_pass_hash'").fetchone()
    conn.close()
    return (u[0] if u else "gazi"), (p[0] if p else "")


def _current_admin_user() -> str:
    if has_request_context():
        return (session.get("admin_user", "") or request.form.get("username", "") or "sistem")[:80]
    return "sistem"


def _client_ip() -> str:
    if has_request_context():
        return (request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip())[:80]
    return ""


def log(action, detail=""):
    username = ""
    ip_address = ""
    user_agent = ""
    path = ""
    method = ""
    if has_request_context():
        username = _current_admin_user()
        ip_address = _client_ip()
        user_agent = (request.headers.get("User-Agent", "") or "")[:250]
        path = (request.path or "")[:160]
        method = (request.method or "")[:16]
    conn = get_db()
    conn.execute(
        """
        INSERT INTO audit_log (action,detail,username,ip_address,user_agent,path,method)
        VALUES (?,?,?,?,?,?,?)
        """,
        (action, detail, username, ip_address, user_agent, path, method),
    )
    conn.commit()
    conn.close()


def auth(f):
    @wraps(f)
    def d(*a, **k):
        if not session.get("logged_in"):
            return redirect("/login")
        return f(*a, **k)
    return d


def _verify_core(key: str, hw: str, product: str):
    if product not in PRODUCTS:
        return None, {"valid": False, "message": "Bilinmeyen ürün"}
    conn = get_db()
    lic = conn.execute(
        "SELECT * FROM licenses WHERE license_key=? AND product=?", (key, product)
    ).fetchone()
    if not lic:
        conn.close()
        return None, {"valid": False, "message": "Lisans bulunamadı"}
    if lic["is_revoked"]:
        conn.close()
        return None, {"valid": False, "message": f"İptal edildi: {lic['revoke_reason'] or ''}"}
    if lic["hw_id"].upper() != hw.upper():
        conn.close()
        return None, {"valid": False, "message": "Donanım eşleşmiyor"}
    exp = datetime.fromisoformat(lic["expires_at"])
    if datetime.now() > exp:
        conn.close()
        return None, {"valid": False, "message": f"Süresi doldu ({exp.strftime('%d.%m.%Y')})"}
    ok, math_msg = validate_key_math(lic["license_key"], lic["hw_id"], lic["expires_at"], lic["product"] or product)
    if not ok:
        conn.close()
        return None, {"valid": False, "message": f"Algoritma uyuşmuyor: {math_msg}"}
    conn.execute(
        "UPDATE licenses SET last_seen=?, verify_count=verify_count+1 WHERE id=?",
        (datetime.now().isoformat(), lic["id"]),
    )
    conn.commit()
    conn.close()
    days_left = (exp - datetime.now()).days
    return lic, {
        "valid":     True,
        "expires":   exp.strftime("%d.%m.%Y"),
        "customer":  lic["customer_name"],
        "message":   "Geçerli",
        "package":   lic["package"] or "enterprise",
        "days_left": days_left,
    }


# ── Auth routes ───────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET","POST"])
def login():
    err = ""
    if request.method == "POST":
        admin_user, admin_hash = get_admin()
        given = hashlib.sha256(request.form.get("password","").encode()).hexdigest()
        if request.form.get("username","") == admin_user and given == admin_hash:
            session["logged_in"] = True
            session["admin_user"] = admin_user
            log("GİRİŞ", f"Kullanıcı: {admin_user}")
            return redirect("/")
        err = "Kullanıcı adı veya şifre hatalı"
        log("BAŞARISIZ GİRİŞ")
    return render_template_string(LOGIN_HTML, error=err)

@app.route("/logout")
def logout():
    log("ÇIKIŞ")
    session.clear()
    return redirect("/login")

@app.route("/change-password", methods=["GET","POST"])
@auth
def change_password():
    msg = ""
    err = ""
    if request.method == "POST":
        _, admin_hash = get_admin()
        cur  = request.form.get("current","")
        new  = request.form.get("new_pass","")
        conf = request.form.get("confirm","")
        if hashlib.sha256(cur.encode()).hexdigest() != admin_hash:
            err = "Mevcut şifre hatalı"
        elif len(new) < 8:
            err = "Yeni şifre en az 8 karakter olmalı"
        elif new != conf:
            err = "Şifreler eşleşmiyor"
        else:
            conn = get_db()
            conn.execute("UPDATE admin_settings SET value=? WHERE key='admin_pass_hash'",
                         (hashlib.sha256(new.encode()).hexdigest(),))
            conn.commit()
            conn.close()
            log("ŞİFRE DEĞİŞTİRİLDİ")
            msg = "Şifre başarıyla güncellendi"
    return render_template_string(CHANGE_PASS_HTML, msg=msg, err=err)



def _sidebar_stats(conn):
    now = datetime.now().isoformat()
    soon = (datetime.now() + timedelta(days=30)).isoformat()
    by = {r[0]: r[1] for r in conn.execute("SELECT product, COUNT(*) FROM licenses GROUP BY product").fetchall()}
    return {
        "total":    conn.execute("SELECT COUNT(*) FROM licenses").fetchone()[0],
        "active":   conn.execute("SELECT COUNT(*) FROM licenses WHERE is_revoked=0 AND expires_at>?", (now,)).fetchone()[0],
        "expired":  conn.execute("SELECT COUNT(*) FROM licenses WHERE expires_at<? AND is_revoked=0", (now,)).fetchone()[0],
        "revoked":  conn.execute("SELECT COUNT(*) FROM licenses WHERE is_revoked=1").fetchone()[0],
        "expiring": conn.execute("SELECT COUNT(*) FROM licenses WHERE is_revoked=0 AND expires_at>? AND expires_at<?", (now, soon)).fetchone()[0],
        "by": by,
    }


def _audit_filters():
    q = request.args.get("q", "").strip()
    action = request.args.get("action", "all").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    where = []
    params = []
    if q:
        like = f"%{q}%"
        where.append("(action LIKE ? OR detail LIKE ? OR username LIKE ? OR ip_address LIKE ? OR path LIKE ? OR method LIKE ?)")
        params.extend([like, like, like, like, like, like])
    if action and action != "all":
        where.append("action=?")
        params.append(action)
    if date_from:
        where.append("created_at>=?")
        params.append(date_from + " 00:00:00")
    if date_to:
        where.append("created_at<=?")
        params.append(date_to + " 23:59:59")
    sql_where = (" WHERE " + " AND ".join(where)) if where else ""
    return sql_where, params, {"q": q, "action": action, "date_from": date_from, "date_to": date_to}


@app.route("/audit-log")
@auth
def audit_log_page():
    conn = get_db()
    stats = _sidebar_stats(conn)
    sql_where, params, filters = _audit_filters()
    try:
        page = max(1, int(request.args.get("page", 1)))
    except Exception:
        page = 1
    try:
        per_page = int(request.args.get("per_page", 50))
    except Exception:
        per_page = 50
    per_page = min(max(per_page, 25), 200)
    total_filtered = conn.execute(f"SELECT COUNT(*) FROM audit_log{sql_where}", params).fetchone()[0]
    offset = (page - 1) * per_page
    logs = conn.execute(
        f"""
        SELECT * FROM audit_log
        {sql_where}
        ORDER BY created_at DESC, id DESC
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()
    actions = conn.execute("SELECT DISTINCT action FROM audit_log WHERE action IS NOT NULL AND action<>'' ORDER BY action").fetchall()
    today = datetime.now().strftime("%Y-%m-%d")
    audit_stats = {
        "total": conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0],
        "today": conn.execute("SELECT COUNT(*) FROM audit_log WHERE created_at LIKE ?", (today + "%",)).fetchone()[0],
        "license_ops": conn.execute("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'LİSANS%'").fetchone()[0],
        "failed_login": conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='BAŞARISIZ GİRİŞ'").fetchone()[0],
    }
    conn.close()
    pages = max(1, (total_filtered + per_page - 1) // per_page)
    return render_template_string(
        AUDIT_HTML,
        logs=logs,
        actions=actions,
        filters=filters,
        stats=stats,
        audit_stats=audit_stats,
        total_filtered=total_filtered,
        page=page,
        pages=pages,
        per_page=per_page,
        products=PRODUCTS,
        prod_filter=None,
    )


@app.route("/audit-log/export")
@auth
def audit_log_export():
    conn = get_db()
    sql_where, params, _ = _audit_filters()
    rows = conn.execute(
        f"""
        SELECT id, created_at, action, detail, username, ip_address, method, path, user_agent
        FROM audit_log
        {sql_where}
        ORDER BY created_at DESC, id DESC
        """,
        params,
    ).fetchall()
    conn.close()
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow(["ID", "Tarih", "İşlem", "Detay", "Kullanıcı", "IP", "Metot", "Yol", "Tarayıcı"])
    for r in rows:
        writer.writerow([
            r["id"], r["created_at"], r["action"], r["detail"], r["username"],
            r["ip_address"], r["method"], r["path"], r["user_agent"],
        ])
    filename = f"islem-gecmisi-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
    return Response(
        "\ufeff" + out.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


def _license_filters():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "all").strip()
    product = request.args.get("product", "all").strip()
    now_iso = datetime.now().isoformat()
    soon_iso = (datetime.now() + timedelta(days=30)).isoformat()
    where = []
    params = []
    if product and product != "all" and product in PRODUCTS:
        where.append("product=?")
        params.append(product)
    if q:
        like = f"%{q}%"
        where.append(
            "(customer_name LIKE ? OR customer_email LIKE ? OR customer_phone LIKE ? OR "
            "license_key LIKE ? OR hw_id LIKE ? OR notes LIKE ? OR package LIKE ? OR product LIKE ?)"
        )
        params.extend([like, like, like, like, like, like, like, like])
    if status == "active":
        where.append("is_revoked=0 AND expires_at>?")
        params.append(now_iso)
    elif status == "expired":
        where.append("is_revoked=0 AND expires_at<=?")
        params.append(now_iso)
    elif status == "revoked":
        where.append("is_revoked=1")
    elif status == "expiring":
        where.append("is_revoked=0 AND expires_at>? AND expires_at<?")
        params.extend([now_iso, soon_iso])
    sql_where = (" WHERE " + " AND ".join(where)) if where else ""
    return sql_where, params, {"q": q, "status": status, "product": product}


@app.route("/licenses/export")
@auth
def licenses_export():
    conn = get_db()
    sql_where, params, filters = _license_filters()
    rows = conn.execute(
        f"""
        SELECT *
        FROM licenses
        {sql_where}
        ORDER BY issued_at DESC, id DESC
        """,
        params,
    ).fetchall()
    conn.close()

    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow([
        "ID", "Ürün", "Müşteri/Firma", "E-posta", "Telefon", "Paket",
        "HW ID", "Lisans Anahtarı", "Durum", "Oluşturulma Tarihi", "Oluşturan",
        "Aktifleştirme Tarihi", "Aktifleştiren", "Aktifleştirme IP",
        "Son Geçerlilik", "Son Görülme", "Doğrulama Sayısı",
        "Son Uzatma", "Uzatan", "Son Güncelleme", "Güncelleyen",
        "İptal Tarihi", "İptal Eden", "İptal Sebebi", "Not"
    ])
    now_iso = datetime.now().isoformat()
    for r in rows:
        product_label = PRODUCTS.get(r["product"] or "gazi-hr", {"label": r["product"] or "-"})["label"]
        if r["is_revoked"]:
            status_text = "İptal"
        elif (r["expires_at"] or "") <= now_iso:
            status_text = "Dolmuş"
        else:
            status_text = "Aktif"
        writer.writerow([
            r["id"], product_label, r["customer_name"] or "", r["customer_email"] or "",
            r["customer_phone"] or "", r["package"] or "", r["hw_id"] or "",
            r["license_key"] or "", status_text, r["issued_at"] or "", r["created_by"] or "",
            r["activated_at"] or "", r["activated_by"] or "", r["activated_ip"] or "",
            r["expires_at"] or "", r["last_seen"] or "", r["verify_count"] or 0,
            r["extended_at"] or "", r["extended_by"] or "", r["updated_at"] or "", r["updated_by"] or "",
            r["revoked_at"] or "", r["revoked_by"] or "", r["revoke_reason"] or "", r["notes"] or "",
        ])

    suffix = []
    if filters["product"] and filters["product"] != "all":
        suffix.append(filters["product"])
    if filters["status"] and filters["status"] != "all":
        suffix.append(filters["status"])
    suffix_txt = ("-" + "-".join(suffix)) if suffix else ""
    filename = f"lisanslar{suffix_txt}-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
    return Response(
        "\ufeff" + out.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


# ── Panel routes ──────────────────────────────────────────────────────────────
@app.route("/")
@auth
def index():
    conn = get_db()
    prod_filter = request.args.get("product","all")
    if prod_filter != "all":
        licenses = conn.execute(
            "SELECT * FROM licenses WHERE product=? ORDER BY issued_at DESC, id DESC", (prod_filter,)
        ).fetchall()
    else:
        licenses = conn.execute(
            "SELECT * FROM licenses ORDER BY issued_at DESC, id DESC"
        ).fetchall()
    now  = datetime.now().isoformat()
    soon = (datetime.now() + timedelta(days=30)).isoformat()
    licenses = _decorate(licenses)
    stats = _sidebar_stats(conn)
    logs = conn.execute("SELECT * FROM audit_log ORDER BY created_at DESC, id DESC LIMIT 25").fetchall()
    conn.close()
    # Seçili ürüne göre (görüntüleme amaçlı) sayfa-bazlı istatistikler — mevcut 'stats' hesaplamasına dokunmadan,
    # zaten çekilmiş olan 'licenses' listesinden Python tarafında türetilir.
    fstats = {
        "total":    len(licenses),
        "active":   sum(1 for l in licenses if not l["is_revoked"] and l["expires_at"] > now),
        "expired":  sum(1 for l in licenses if not l["is_revoked"] and l["expires_at"] <= now),
        "revoked":  sum(1 for l in licenses if l["is_revoked"]),
        "expiring": sum(1 for l in licenses if not l["is_revoked"] and now < l["expires_at"] < soon),
    }
    return render_template_string(PANEL_HTML, licenses=licenses, stats=stats, fstats=fstats,
                                  now=now, logs=logs, products=PRODUCTS, prod_filter=prod_filter)


@app.route("/create", methods=["POST"])
@auth
def create():
    hw_id    = request.form.get("hw_id","").strip().upper()
    days     = int(request.form.get("days",365))
    customer = request.form.get("customer_name","").strip()
    email    = request.form.get("customer_email","").strip()
    phone    = request.form.get("customer_phone","").strip()
    notes    = request.form.get("notes","").strip()
    package  = request.form.get("package","enterprise").strip()
    product  = request.form.get("product","gazi-hr").strip()
    if product not in PRODUCTS:
        return "Geçersiz ürün", 400
    if not hw_id:
        return "Donanım ID gerekli", 400
    expires = (datetime.now() + timedelta(days=days)).isoformat()
    conn = get_db()
    now_iso = datetime.now().isoformat()
    existing = conn.execute(
        "SELECT id FROM licenses WHERE hw_id=? AND product=? AND is_revoked=0 AND expires_at>?",
        (hw_id, product, now_iso)
    ).fetchone()
    if existing:
        conn.close()
        return "<script>alert('Bu HW ID ve ürün için AKTİF bir lisans zaten var.');history.back()</script>"
    key = gen_key(hw_id, expires, product)
    try:
        conn.execute(
            """
            INSERT INTO licenses (
                license_key, hw_id, product, customer_name, customer_email, customer_phone,
                expires_at, notes, package, created_by, activated_at, activated_by, activated_ip
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                key, hw_id, product, customer, email, phone, expires, notes, package,
                _current_admin_user(), now_iso, _current_admin_user(), _client_ip()
            ),
        )
        conn.commit()
        log("LİSANS OLUŞTURULDU", f"{customer or '?'} | {PRODUCTS[product]['label']} | {expires[:10]}")
    except sqlite3.IntegrityError:
        conn.close()
        return "<script>alert('Lisans oluşturulamadı.');history.back()</script>"
    conn.close()
    return redirect("/")


@app.route("/extend/<int:lid>", methods=["POST"])
@auth
def extend(lid):
    days = int(request.form.get("days",365))
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    if lic:
        cur = datetime.fromisoformat(lic["expires_at"])
        if cur < datetime.now():
            cur = datetime.now()
        new_exp = cur + timedelta(days=days)
        product = lic["product"] or "gazi-hr"
        new_key = gen_key(lic["hw_id"], new_exp.isoformat(), product)
        now_action = datetime.now().isoformat()
        user_action = _current_admin_user()
        if lic["is_revoked"] or datetime.fromisoformat(lic["expires_at"]) < datetime.now():
            conn.execute(
                """
                UPDATE licenses
                SET license_key=?, expires_at=?, is_revoked=0, revoke_reason=NULL,
                    extended_at=?, extended_by=?, activated_at=?, activated_by=?, activated_ip=?
                WHERE id=?
                """,
                (new_key, new_exp.isoformat(), now_action, user_action, now_action, user_action, _client_ip(), lid),
            )
        else:
            conn.execute(
                """
                UPDATE licenses
                SET license_key=?, expires_at=?, is_revoked=0, revoke_reason=NULL,
                    extended_at=?, extended_by=?
                WHERE id=?
                """,
                (new_key, new_exp.isoformat(), now_action, user_action, lid),
            )
        conn.commit()
        log("LİSANS UZATILDI", f"ID:{lid} | {lic['customer_name'] or '-'} | +{days} gün | {new_exp.strftime('%d.%m.%Y')} | Kullanıcı:{user_action}")
    conn.close()
    return redirect("/")


@app.route("/revoke/<int:lid>", methods=["POST"])
@auth
def revoke(lid):
    reason = request.form.get("reason","").strip()
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    now_action = datetime.now().isoformat()
    user_action = _current_admin_user()
    conn.execute(
        "UPDATE licenses SET is_revoked=1, revoke_reason=?, revoked_at=?, revoked_by=? WHERE id=?",
        (reason, now_action, user_action, lid),
    )
    conn.commit()
    conn.close()
    log("LİSANS İPTAL", f"ID:{lid} | {lic['customer_name'] if lic else ''} | {reason or 'Sebep yok'} | Kullanıcı:{user_action}")
    return redirect("/")


@app.route("/restore/<int:lid>", methods=["POST"])
@auth
def restore(lid):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    now_action = datetime.now().isoformat()
    user_action = _current_admin_user()
    conn.execute(
        """
        UPDATE licenses
        SET is_revoked=0, revoke_reason=NULL, activated_at=?, activated_by=?, activated_ip=?
        WHERE id=?
        """,
        (now_action, user_action, _client_ip(), lid),
    )
    conn.commit()
    conn.close()
    log("LİSANS AKTİFLEŞTİRİLDİ", f"ID:{lid} | {lic['customer_name'] if lic else ''} | Kullanıcı:{user_action}")
    return redirect("/")


@app.route("/edit/<int:lid>", methods=["POST"])
@auth
def edit(lid):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    if lic:
        pkg = request.form.get("package","enterprise").strip()
        now_action = datetime.now().isoformat()
        user_action = _current_admin_user()
        conn.execute(
            """
            UPDATE licenses
            SET customer_name=?, customer_email=?, customer_phone=?, notes=?, package=?,
                updated_at=?, updated_by=?
            WHERE id=?
            """,
            (
                request.form.get("customer_name","").strip(), request.form.get("customer_email","").strip(),
                request.form.get("customer_phone","").strip(), request.form.get("notes","").strip(), pkg,
                now_action, user_action, lid
            ),
        )
        conn.commit()
        log("LİSANS DÜZENLENDİ", f"ID:{lid} | Paket:{pkg} | Kullanıcı:{user_action}")
    conn.close()
    return redirect("/")


@app.route("/delete/<int:lid>", methods=["POST"])
@auth
def delete(lid):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    conn.execute("DELETE FROM licenses WHERE id=?", (lid,))
    conn.commit()
    conn.close()
    log("LİSANS SİLİNDİ", f"ID:{lid} | {lic['customer_name'] if lic else ''}")
    return redirect("/")


# ── API Endpoints ─────────────────────────────────────────────────────────────
def _product_from_api_slug(slug):
    slug = (slug or "").strip().lower()
    for k, p in PRODUCTS.items():
        if p.get("alias") and p["alias"] == slug:
            return k
    return slug if slug in PRODUCTS else None


@app.route("/api/<slug>-license", methods=["POST"])
def verify_api(slug):
    """Tüm ürünlerin doğrulama adresi: /api/<ürün-kodu>-license (eski adresler de aynen çalışır)."""
    product = _product_from_api_slug(slug)
    d = request.get_json(silent=True) or {}
    _, result = _verify_core(d.get("license_key", "").strip().upper(), d.get("hw_id", "").strip(), product or "")
    return jsonify(result)


@app.route("/health")
def health():
    return jsonify({"ok": True, "service": "license-panel", "db_persistent": DB_PERSISTENT})



PANEL_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><script>(function(){try{var t=localStorage.getItem('gm-theme')||'light';document.documentElement.setAttribute('data-theme',t)}catch(e){document.documentElement.setAttribute('data-theme','light')}})();
function toggleTheme(){var h=document.documentElement,t=h.getAttribute('data-theme')==='dark'?'light':'dark';h.setAttribute('data-theme',t);try{localStorage.setItem('gm-theme',t)}catch(e){}}
function toggleNav(){document.body.classList.toggle('nav-open')}</script>
<title>Gazi Medya Lisans Paneli</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>__CSS__</style></head>
<body>
<div class="shell">
  <div class="scrim" onclick="toggleNav()"></div>
  <aside class="sidebar">
    <div class="side-brand">
      <div class="b">GM</div>
      <div><h1>Gazi Medya</h1><small>Lisans Paneli</small></div>
    </div>
    <div class="side-section">
      <div class="side-label">Ürünler</div>
      {{ nav_products(prod_filter, stats, products) }}
    </div>
    {{ nav_admin('') }}
    <div class="side-spacer"></div>
    <div class="side-foot">
      <a href="/change-password">Şifre Değiştir</a>
      <a href="/logout">Çıkış Yap</a>
    </div>
  </aside>

  <main class="main">
    <div class="appbar">
      <button class="icon-btn menu-btn" type="button" onclick="toggleNav()" aria-label="Menüyü aç"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <div class="crumb">Lisanslar</div>
      <div class="appbar-r"><button class="icon-btn" type="button" onclick="toggleTheme()" aria-label="Temayı değiştir" title="Açık / koyu tema"><svg class="i-moon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg><svg class="i-sun" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button></div>
    </div>
    {% if db_warn %}<div class="notice er">{{ db_warn }}</div>{% endif %}
    <div class="topbar">
      <div>
        <h2>
          {% if prod_filter in products %}{{ products[prod_filter].label }} Lisansları
          {% else %}Tüm Lisanslar{% endif %}
        </h2>
        <p>
          {% if prod_filter in products %}Bu sayfada yalnızca {{ products[prod_filter].label }} ürününe ait lisanslar listelenir.
          {% else %}Tüm ürün portföyünüzdeki lisansları buradan yönetin.{% endif %}
        </p>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <a class="btn btn-muted" href="/audit-log">İşlem Geçmişi</a>
        <button class="btn btn-green" type="button" onclick="exportLicenses()">Excel'e aktar</button>
        <button class="btn btn-main" type="button" onclick="openM('yeniLisans')">Yeni lisans ekle</button>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Toplam</div><div class="v">{{ fstats.total }}</div></div>
      <div class="stat"><div class="k">Aktif</div><div class="v">{{ fstats.active }}</div></div>
      <div class="stat"><div class="k">Dolmuş</div><div class="v">{{ fstats.expired }}</div></div>
      <div class="stat"><div class="k">İptal</div><div class="v">{{ fstats.revoked }}</div></div>
      <div class="stat"><div class="k">Yaklaşan (30 Gün)</div><div class="v">{{ fstats.expiring }}</div></div>
    </div>
    <div class="stats-note">
      {% if prod_filter in products %}Bu sayılar yalnızca {{ products[prod_filter].label }} lisanslarını kapsar &middot; Portföy genelinde {{ stats.total }} lisans bulunuyor.
      {% else %}Bu sayılar tüm ürün portföyünü kapsar.{% endif %}
    </div>

    <div class="card">
      <div class="card-head">
        <h3>Lisanslar</h3>
        <div class="note">{{ licenses|length }} kayıt listeleniyor</div>
      </div>
      <div class="toolbar">
        <input class="search" id="srch" placeholder="Müşteri, lisans anahtarı veya HW ID ara..." oninput="flt()">
        <div class="filter-tabs">
          <button class="ftab on" type="button" onclick="setF('all',this)">Tümü</button>
          <button class="ftab" type="button" onclick="setF('active',this)">Aktif</button>
          <button class="ftab" type="button" onclick="setF('expired',this)">Dolmuş</button>
          <button class="ftab" type="button" onclick="setF('revoked',this)">İptal</button>
          <button class="ftab" type="button" onclick="exportLicenses()">Excel</button>
        </div>
      </div>
      <div class="card-body table-wrap" style="padding:0">
        <table>
          <thead>
            <tr>
              <th>ID</th><th>Müşteri</th><th>Lisans anahtarı</th><th>Kalan süre</th><th>Durum</th><th>İşlemler</th>
            </tr>
          </thead>
          <tbody>
            {% for l in licenses %}
            {% set is_exp = l.expires_at < now %}
            {% set status = 'revoked' if l.is_revoked else ('expired' if is_exp else 'active') %}
            <tr data-s="{{ status }}" data-q="{{ ((l.customer_name or '')~' '~(l.customer_email or '')~' '~(l.customer_phone or '')~' '~(l.license_key or '')~' '~(l.hw_id or '')~' '~(l.notes or '')~' '~(l.package or ''))|lower }}">
              <td class="col-id">{{ l.id }}</td>
              <td class="col-cust"><span class="custname" title="{{ l.customer_name or '-' }}">{{ l.customer_name or '-' }}</span><span class="subhw" onclick="copyText('{{ l.hw_id }}')" title="Donanım ID. Kopyalamak için tıklayın">{{ l.hw_id }}</span></td>
              <td><span class="kbox" onclick="copyText('{{ l.license_key }}')" title="Kopyala">{{ l.license_key }}</span></td>
              <td><div class="exp {{ l.tone }}"><span class="exp-bar"><i style="width:{{ l.pct }}%"></i></span><span class="exp-t">{{ l.exp_text }}</span></div></td>
              <td>
                {% if l.is_revoked %}<span class="pill red">İptal</span>
                {% elif is_exp %}<span class="pill amber">Dolmuş</span>
                {% else %}<span class="pill green">Aktif</span>{% endif %}
              </td>
              <td>
                <div class="actions-row">
                  <button class="btn btn-muted btn-xs" type="button" onclick="openM('detay{{ l.id }}')">Detay</button>
                  <button class="btn btn-green btn-xs" type="button" onclick="openM('uzat{{ l.id }}')">Uzat</button>
                  <button class="btn btn-main btn-xs" type="button" onclick="openM('duz{{ l.id }}')">Düzenle</button>
                  {% if not l.is_revoked %}
                    <button class="btn btn-orange btn-xs" type="button" onclick="openM('ipt{{ l.id }}')">İptal</button>
                  {% else %}
                    <form method="POST" action="/restore/{{ l.id }}" style="display:inline">
                      <button class="btn btn-green btn-xs" type="submit">Aktifleştir</button>
                    </form>
                  {% endif %}
                  <form method="POST" action="/delete/{{ l.id }}" style="display:inline" onsubmit="return confirm('Kalıcı silinecek. Devam?')">
                    <button class="btn btn-red btn-xs" type="submit">Sil</button>
                  </form>
                </div>
              </td>
            </tr>
            {% else %}
            <tr><td colspan="7" class="empty">Henüz lisans yok. Sağ üstten “Yeni lisans ekle” ile ilk lisansı oluşturun.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
  </main>
</div>

<div id="yeniLisans" class="modal" onclick="if(event.target===this)closeM('yeniLisans')">
  <div class="modal-box">
    <div class="modal-head"><h4>Yeni Lisans Ekle</h4><button class="modal-close" type="button" onclick="closeM('yeniLisans')">&times;</button></div>
    <div class="modal-body">
      <form method="POST" action="/create">
        <div class="form-grid">
          <div>
            <label>Ürün</label>
            <select name="product">
              {% for k, p in products.items() %}<option value="{{ k }}" {{ 'selected' if prod_filter==k else '' }}>{{ p.label }}</option>{% endfor %}
            </select>
          </div>
          <div>
            <label>Lisans Süresi</label>
            <select name="days">
              <option value="365">1 Yıl</option>
              <option value="730">2 Yıl</option>
              <option value="180">6 Ay</option>
              <option value="90">90 Gün</option>
              <option value="30">30 Gün</option>
              <option value="9999">Süresiz</option>
            </select>
          </div>
          <div class="full">
            <label>Donanım ID (HW ID)</label>
            <input name="hw_id" required placeholder="A1B2C3-D4E5F6-A1B2C3-D4E5F6">
          </div>
          <div>
            <label>Müşteri / Firma</label>
            <input name="customer_name" placeholder="ABC Ltd. Şti.">
          </div>
          <div>
            <label>Paket</label>
            <select name="package">
              <option value="starter">Başlangıç</option>
              <option value="standard">Standart</option>
              <option value="enterprise" selected>Kurumsal</option>
            </select>
          </div>
          <div>
            <label>E-posta</label>
            <input name="customer_email" placeholder="info@firma.com">
          </div>
          <div>
            <label>Telefon</label>
            <input name="customer_phone" placeholder="+90 ...">
          </div>
          <div class="full">
            <label>Not</label>
            <textarea name="notes" placeholder="Sipariş no, temsilci, ödeme notu..."></textarea>
          </div>
        </div>
        <div class="actions">
          <button class="btn btn-muted" type="button" onclick="closeM('yeniLisans')">Vazgeç</button>
          <button class="btn btn-main" type="submit">Lisans Oluştur</button>
        </div>
      </form>
    </div>
  </div>
</div>

{% for l in licenses %}
{% set prod = l.product or 'gazi-hr' %}
<div id="detay{{ l.id }}" class="modal" onclick="if(event.target===this)closeM('detay{{ l.id }}')">
  <div class="modal-box">
    <div class="modal-head"><h4>Lisans Detayı &middot; #{{ l.id }}</h4><button class="modal-close" type="button" onclick="closeM('detay{{ l.id }}')">&times;</button></div>
    <div class="modal-body">
      <div class="info-section">Lisans Bilgileri</div>
      <div class="info-row"><div class="ik">Ürün</div><div class="iv">
        {{ products[prod].label if prod in products else prod }}
      </div></div>
      <div class="info-row"><div class="ik">Müşteri / Firma</div><div class="iv">{{ l.customer_name or '-' }}</div></div>
      <div class="info-row"><div class="ik">E-posta</div><div class="iv">{{ l.customer_email or '-' }}</div></div>
      <div class="info-row"><div class="ik">Telefon</div><div class="iv">{{ l.customer_phone or '-' }}</div></div>
      <div class="info-row"><div class="ik">Paket</div><div class="iv">
        {% if l.package=='starter' %}Başlangıç{% elif l.package=='standard' %}Standart{% else %}Kurumsal{% endif %}
      </div></div>
      <div class="info-row"><div class="ik">Son Geçerlilik</div><div class="iv">{{ l.expires_at[:10] }}</div></div>
      <div class="info-row"><div class="ik">Son Görülme</div><div class="iv">{{ l.last_seen[:16].replace('T',' ') if l.last_seen else 'Henüz yok' }}</div></div>
      <div class="info-row"><div class="ik">Doğrulama Sayısı</div><div class="iv">{{ l.verify_count or 0 }}</div></div>

      <div class="info-section">Aktifleştirme ve Yetkili Takibi</div>
      <div class="info-row"><div class="ik">Oluşturulma Tarihi</div><div class="iv">{{ l.issued_at[:16].replace('T',' ') if l.issued_at else '-' }}</div></div>
      <div class="info-row"><div class="ik">Oluşturan Kullanıcı</div><div class="iv">{{ l.created_by or 'Eski kayıt / bilinmiyor' }}</div></div>
      <div class="info-row"><div class="ik">Aktifleştirme Tarihi</div><div class="iv">{{ l.activated_at[:16].replace('T',' ') if l.activated_at else 'Eski kayıt / bilinmiyor' }}</div></div>
      <div class="info-row"><div class="ik">Aktifleştiren Kullanıcı</div><div class="iv">{{ l.activated_by or 'Eski kayıt / bilinmiyor' }}</div></div>
      <div class="info-row"><div class="ik">Aktifleştirme IP</div><div class="iv">{{ l.activated_ip or '-' }}</div></div>
      <div class="info-row"><div class="ik">Son Uzatma</div><div class="iv">{{ l.extended_at[:16].replace('T',' ') if l.extended_at else '-' }}</div></div>
      <div class="info-row"><div class="ik">Uzatan Kullanıcı</div><div class="iv">{{ l.extended_by or '-' }}</div></div>
      <div class="info-row"><div class="ik">Son Düzenleme</div><div class="iv">{{ l.updated_at[:16].replace('T',' ') if l.updated_at else '-' }}</div></div>
      <div class="info-row"><div class="ik">Düzenleyen Kullanıcı</div><div class="iv">{{ l.updated_by or '-' }}</div></div>
      {% if l.is_revoked %}
      <div class="info-row"><div class="ik">İptal Tarihi</div><div class="iv">{{ l.revoked_at[:16].replace('T',' ') if l.revoked_at else '-' }}</div></div>
      <div class="info-row"><div class="ik">İptal Eden</div><div class="iv">{{ l.revoked_by or '-' }}</div></div>
      <div class="info-row"><div class="ik">İptal Sebebi</div><div class="iv">{{ l.revoke_reason or '-' }}</div></div>
      {% endif %}

      <div class="info-section">Notlar</div>
      <div class="info-row"><div class="ik">Not</div><div class="iv">{{ l.notes or '-' }}</div></div>
    </div>
  </div>
</div>
<div id="uzat{{ l.id }}" class="modal" onclick="if(event.target===this)closeM('uzat{{ l.id }}')">
  <div class="modal-box">
    <div class="modal-head"><h4>Süre Uzat</h4><button class="modal-close" type="button" onclick="closeM('uzat{{ l.id }}')">&times;</button></div>
    <div class="modal-body">
      <form method="POST" action="/extend/{{ l.id }}">
        <label>Uzatma Süresi</label>
        <select name="days">
          <option value="365">+ 1 Yıl</option><option value="730">+ 2 Yıl</option>
          <option value="180">+ 6 Ay</option><option value="90">+ 90 Gün</option><option value="30">+ 30 Gün</option>
        </select>
        <div class="actions"><button class="btn btn-green" type="submit">Uzat</button></div>
      </form>
    </div>
  </div>
</div>
<div id="duz{{ l.id }}" class="modal" onclick="if(event.target===this)closeM('duz{{ l.id }}')">
  <div class="modal-box">
    <div class="modal-head"><h4>Lisansı Düzenle</h4><button class="modal-close" type="button" onclick="closeM('duz{{ l.id }}')">&times;</button></div>
    <div class="modal-body">
      <form method="POST" action="/edit/{{ l.id }}">
        <label>Müşteri Adı</label><input name="customer_name" value="{{ l.customer_name or '' }}">
        <label>E-posta</label><input name="customer_email" value="{{ l.customer_email or '' }}">
        <label>Telefon</label><input name="customer_phone" value="{{ l.customer_phone or '' }}">
        <label>Paket</label>
        <select name="package">
          <option value="starter" {{ 'selected' if l.package=='starter' else '' }}>Başlangıç</option>
          <option value="standard" {{ 'selected' if l.package=='standard' else '' }}>Standart</option>
          <option value="enterprise" {{ 'selected' if not l.package or l.package=='enterprise' else '' }}>Kurumsal</option>
        </select>
        <label>Not</label><textarea name="notes">{{ l.notes or '' }}</textarea>
        <div class="actions"><button class="btn btn-main" type="submit">Kaydet</button></div>
      </form>
    </div>
  </div>
</div>
{% if not l.is_revoked %}
<div id="ipt{{ l.id }}" class="modal" onclick="if(event.target===this)closeM('ipt{{ l.id }}')">
  <div class="modal-box">
    <div class="modal-head"><h4>Lisansı İptal Et</h4><button class="modal-close" type="button" onclick="closeM('ipt{{ l.id }}')">&times;</button></div>
    <div class="modal-body">
      <form method="POST" action="/revoke/{{ l.id }}">
        <label>İptal Sebebi</label>
        <textarea name="reason" placeholder="Ödeme yapılmadı, iptal talebi..."></textarea>
        <div class="actions"><button class="btn btn-orange" type="submit">İptal Et</button></div>
      </form>
    </div>
  </div>
</div>
{% endif %}
{% endfor %}

<div class="toast" id="toast">Kopyalandı</div>
<script>
let cf='all';
function setF(f,btn){cf=f;document.querySelectorAll('.ftab').forEach(b=>b.classList.remove('on'));btn.classList.add('on');flt();}
function flt(){const q=document.getElementById('srch').value.toLowerCase();document.querySelectorAll('tbody tr[data-s]').forEach(tr=>{const ms=cf==='all'||tr.dataset.s===cf;const mq=!q||tr.dataset.q.includes(q);tr.style.display=(ms&&mq)?'':'none';});}
function openM(id){const el=document.getElementById(id);if(el)el.classList.add('open');}
function closeM(id){const el=document.getElementById(id);if(el)el.classList.remove('open');}
function copyText(text){navigator.clipboard.writeText(text).then(()=>{const t=document.getElementById('toast');t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1800);});}
function exportLicenses(){
  const q=document.getElementById('srch') ? document.getElementById('srch').value.trim() : '';
  const params=new URLSearchParams();
  params.set('product', {{ prod_filter|tojson }});
  params.set('status',cf);
  if(q) params.set('q',q);
  window.location.href='/licenses/export?'+params.toString();
}
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.modal.open').forEach(m=>m.classList.remove('open'));});
</script>
</body></html>"""


AUDIT_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><script>(function(){try{var t=localStorage.getItem('gm-theme')||'light';document.documentElement.setAttribute('data-theme',t)}catch(e){document.documentElement.setAttribute('data-theme','light')}})();
function toggleTheme(){var h=document.documentElement,t=h.getAttribute('data-theme')==='dark'?'light':'dark';h.setAttribute('data-theme',t);try{localStorage.setItem('gm-theme',t)}catch(e){}}
function toggleNav(){document.body.classList.toggle('nav-open')}</script>
<title>İşlem Geçmişi | Gazi Medya Lisans Paneli</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>__CSS__</style></head>
<body>
<div class="shell">
  <div class="scrim" onclick="toggleNav()"></div>
  <aside class="sidebar">
    <div class="side-brand"><div class="b">GM</div><div><h1>Gazi Medya</h1><small>Lisans Paneli</small></div></div>
    <div class="side-section">
      <div class="side-label">Ürünler</div>
      {{ nav_products(prod_filter, stats, products) }}
    </div>
    {{ nav_admin('audit') }}
    <div class="side-spacer"></div>
    <div class="side-foot"><a href="/change-password">Şifre Değiştir</a><a href="/logout">Çıkış Yap</a></div>
  </aside>

  <main class="main">
    <div class="appbar">
      <button class="icon-btn menu-btn" type="button" onclick="toggleNav()" aria-label="Menüyü aç"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <div class="crumb">İşlem geçmişi</div>
      <div class="appbar-r"><button class="icon-btn" type="button" onclick="toggleTheme()" aria-label="Temayı değiştir" title="Açık / koyu tema"><svg class="i-moon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg><svg class="i-sun" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button></div>
    </div>
    {% if db_warn %}<div class="notice er">{{ db_warn }}</div>{% endif %}
    <div class="topbar">
      <div>
        <h2>İşlem Geçmişi</h2>
        <p>Panel üzerinde yapılan giriş, lisans oluşturma, düzenleme, süre uzatma, iptal, silme ve şifre işlemlerini detaylı şekilde takip edin.</p>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <a class="btn btn-muted" href="/">Panele Dön</a>
        <a class="btn btn-main" href="/audit-log/export?q={{ filters.q }}&action={{ filters.action }}&date_from={{ filters.date_from }}&date_to={{ filters.date_to }}">CSV Dışa Aktar</a>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Toplam Kayıt</div><div class="v">{{ audit_stats.total }}</div></div>
      <div class="stat"><div class="k">Bugünkü İşlem</div><div class="v">{{ audit_stats.today }}</div></div>
      <div class="stat"><div class="k">Lisans İşlemi</div><div class="v">{{ audit_stats.license_ops }}</div></div>
      <div class="stat"><div class="k">Başarısız Giriş</div><div class="v">{{ audit_stats.failed_login }}</div></div>
    </div>

    <div class="card">
      <div class="card-head"><h3>Detaylı Kayıtlar</h3><div class="note">{{ total_filtered }} kayıt eşleşti</div></div>
      <form class="filters" method="GET" action="/audit-log">
        <div><label>Arama</label><input name="q" value="{{ filters.q }}" placeholder="İşlem, detay, kullanıcı, IP veya yol ara..."></div>
        <div><label>İşlem Tipi</label><select name="action"><option value="all">Tüm İşlemler</option>{% for a in actions %}<option value="{{ a.action }}" {{ 'selected' if filters.action==a.action else '' }}>{{ a.action }}</option>{% endfor %}</select></div>
        <div><label>Başlangıç</label><input type="date" name="date_from" value="{{ filters.date_from }}"></div>
        <div><label>Bitiş</label><input type="date" name="date_to" value="{{ filters.date_to }}"></div>
        <div><button class="btn btn-main" type="submit">Filtrele</button></div>
      </form>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Tarih</th><th>İşlem</th><th>Detay</th><th>Kullanıcı</th><th>IP</th><th>Metot</th><th>Yol</th><th>Tarayıcı</th></tr></thead>
          <tbody>
            {% for lg in logs %}
            <tr>
              <td class="mono">#{{ lg.id }}</td>
              <td class="mono">{{ lg.created_at }}</td>
              <td>
                {% if 'BAŞARISIZ' in (lg.action or '') %}<span class="pill p-red">{{ lg.action }}</span>
                {% elif 'GİRİŞ' in (lg.action or '') or 'ÇIKIŞ' in (lg.action or '') %}<span class="pill p-blue">{{ lg.action }}</span>
                {% elif 'LİSANS' in (lg.action or '') %}<span class="pill p-green">{{ lg.action }}</span>
                {% else %}<span class="pill p-amber">{{ lg.action or '-' }}</span>{% endif %}
              </td>
              <td class="detail">{{ lg.detail or '-' }}</td>
              <td>{{ lg.username or '-' }}</td>
              <td class="mono">{{ lg.ip_address or '-' }}</td>
              <td class="mono">{{ lg.method or '-' }}</td>
              <td class="path">{{ lg.path or '-' }}</td>
              <td class="ua">{{ lg.user_agent or '-' }}</td>
            </tr>
            {% else %}
            <tr><td colspan="9" class="empty">Seçili filtrelerle eşleşen işlem kaydı bulunamadı.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <div class="page-text">Sayfa {{ page }} / {{ pages }} · Sayfa başına {{ per_page }} kayıt</div>
        <div class="pager">
          {% if page > 1 %}<a class="btn btn-muted" href="/audit-log?q={{ filters.q }}&action={{ filters.action }}&date_from={{ filters.date_from }}&date_to={{ filters.date_to }}&page={{ page-1 }}&per_page={{ per_page }}">Önceki</a>{% endif %}
          {% if page < pages %}<a class="btn btn-main" href="/audit-log?q={{ filters.q }}&action={{ filters.action }}&date_from={{ filters.date_from }}&date_to={{ filters.date_to }}&page={{ page+1 }}&per_page={{ per_page }}">Sonraki</a>{% endif %}
        </div>
      </div>
    </div>
  </main>
</div>
</body></html>"""


def _decorate(rows):
    now = datetime.now()
    out = []
    for r in rows:
        d = dict(r)
        tone, pct, txt = "ok", 100, ""
        try:
            exp = datetime.fromisoformat(d["expires_at"])
            try:
                iss = datetime.fromisoformat(d.get("issued_at") or d["expires_at"])
            except Exception:
                iss = exp - timedelta(days=365)
            total = max((exp - iss).total_seconds(), 86400)
            left = (exp - now).total_seconds()
            days = int(left // 86400)
            if d.get("is_revoked"):
                tone, pct, txt = "bad", 0, "İptal"
            elif left <= 0:
                tone, pct, txt = "bad", 0, "Doldu"
            elif days > 3000:
                tone, pct, txt = "none", 100, "Süresiz"
            else:
                pct = max(3, min(100, round(left / total * 100)))
                tone = "warn" if days <= 30 else "ok"
                txt = f"{days} gün"
        except Exception:
            tone, pct, txt = "none", 0, "-"
        d["tone"], d["pct"], d["exp_text"] = tone, pct, txt
        out.append(d)
    return out


# ══ Ürün yönetimi, yedek, içe aktarma ═════════════════════════════════════════
_NAV_MACROS = """{% macro nav_products(prod_filter, stats, products) %}
      <a href="/?product=all" class="nav-link {{ 'on' if prod_filter=='all' else '' }}"><span class="lbl"><span class="badge badge-all">TÜM</span>Tümü</span><span class="cnt">{{ stats.total }}</span></a>
      {% for k, p in products.items() %}
      <a href="/?product={{ k }}" class="nav-link {{ 'on' if prod_filter==k else '' }}"><span class="lbl"><span class="badge" style="background:{{ p.color }}">{{ p.badge }}</span>{{ p.label }}</span><span class="cnt">{{ stats.by.get(k, 0) }}</span></a>
      {% endfor %}
{% endmacro %}
{% macro nav_admin(active) %}
    <div class="side-section">
      <div class="side-label">Yönetim</div>
      <a href="/audit-log" class="nav-link {{ 'on' if active=='audit' else '' }}"><span class="lbl"><span class="badge badge-all">LOG</span>İşlem Geçmişi</span></a>
      <a href="/products" class="nav-link {{ 'on' if active=='products' else '' }}"><span class="lbl"><span class="badge badge-all">ÜRN</span>Ürün Yönetimi</span></a>
      <a href="/backup" class="nav-link {{ 'on' if active=='backup' else '' }}"><span class="lbl"><span class="badge badge-all">YDK</span>Yedek / İçe Aktar</span></a>
    </div>
{% endmacro %}
"""

_CSS = r""":root{
  color-scheme:light;
  --bg:#f3f5f7;--surface:#ffffff;--surface-2:#f8fafb;--line:#e1e6eb;--line-2:#cdd6dd;
  --ink:#0e1a24;--muted:#5d6e7c;--muted-2:#8795a2;
  --accent:#0a6c74;--accent-2:#085860;--accent-soft:#e1f1f2;--on-accent:#ffffff;
  --ok:#1a7f4b;--ok-soft:#e6f5ec;--warn:#b25e06;--warn-soft:#fdf1df;--bad:#c2332f;--bad-soft:#fcebea;--info:#2563b8;--info-soft:#e8f0fb;
  --rail:#0e1a24;--rail-hover:rgba(255,255,255,.06);--rail-line:rgba(255,255,255,.09);--rail-text:#a6b5c1;--rail-strong:#f2f6f9;--rail-accent:#4fd1d6;
  --r1:6px;--r2:10px;--r3:14px;
  --font:'IBM Plex Sans','Segoe UI',system-ui,-apple-system,'Helvetica Neue',Arial,sans-serif;
  --mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,Consolas,monospace;
  --pop:0 24px 70px rgba(8,18,28,.30);
  --sidebar-w:264px;
}
[data-theme="dark"]{
  color-scheme:dark;
  --bg:#0a1117;--surface:#111b23;--surface-2:#15212b;--line:#21303b;--line-2:#2d3f4d;
  --ink:#e7eef3;--muted:#93a4b2;--muted-2:#6b7d8b;
  --accent:#4fd1d6;--accent-2:#7fe0e4;--accent-soft:rgba(79,209,214,.12);--on-accent:#04242a;
  --ok:#4cd08a;--ok-soft:rgba(76,208,138,.12);--warn:#f0a13a;--warn-soft:rgba(240,161,58,.13);--bad:#ff7d76;--bad-soft:rgba(255,125,118,.13);--info:#7db3ff;--info-soft:rgba(125,179,255,.13);
  --rail:#070d12;--pop:0 24px 70px rgba(0,0,0,.65);
}
*{box-sizing:border-box;margin:0;padding:0}
html{-webkit-text-size-adjust:100%;scrollbar-color:var(--line-2) transparent}
body{background:var(--bg);color:var(--ink);font-family:var(--font);font-size:14px;line-height:1.5;min-height:100vh;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
::-webkit-scrollbar{height:10px;width:10px}::-webkit-scrollbar-thumb{background:var(--line-2);border-radius:99px;border:2px solid transparent;background-clip:content-box}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
a{color:inherit}

/* ── Kenar menü (iki temada da koyu) ── */
.shell{display:flex;min-height:100vh;min-width:0}
.sidebar{width:var(--sidebar-w);flex-shrink:0;background:var(--rail);color:var(--rail-text);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto;z-index:40}
.side-brand{display:flex;align-items:center;gap:12px;padding:22px 20px 18px}
.side-brand .b{width:34px;height:34px;border-radius:9px;background:var(--rail-accent);color:#062a2e;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:600;letter-spacing:-.02em;flex-shrink:0}
.side-brand h1{font-size:15px;font-weight:600;color:var(--rail-strong);letter-spacing:-.01em;line-height:1.2}
.side-brand small{display:block;color:var(--rail-text);font-size:12px;margin-top:1px;opacity:.8}
.side-section{padding:6px 12px 6px}
.side-label{font-size:12px;font-weight:500;color:var(--rail-text);opacity:.65;padding:12px 10px 6px}
.nav-link{display:flex;align-items:center;justify-content:space-between;gap:10px;color:var(--rail-text);text-decoration:none;font-size:13.5px;font-weight:450;padding:8px 10px;border-radius:var(--r1);margin-bottom:1px;position:relative;transition:background .12s,color .12s}
.nav-link:hover{background:var(--rail-hover);color:var(--rail-strong)}
.nav-link.on{background:rgba(79,209,214,.12);color:var(--rail-strong);font-weight:500}
.nav-link.on::before{content:"";position:absolute;left:-12px;top:8px;bottom:8px;width:3px;border-radius:0 3px 3px 0;background:var(--rail-accent)}
.nav-link .lbl{display:flex;align-items:center;gap:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.badge{width:9px;height:9px;border-radius:3px;flex-shrink:0;font-size:0;color:transparent;background:#64788a;display:inline-block;overflow:hidden}
.badge-all{background:transparent;border:1.5px solid var(--rail-text);opacity:.8}
.nav-link .cnt{font-size:12px;color:var(--rail-text);opacity:.8;font-variant-numeric:tabular-nums}
.nav-link.on .cnt{color:var(--rail-accent);opacity:1}
.side-spacer{flex:1}
.side-log{padding:8px 12px 10px;border-top:1px solid var(--rail-line);margin-top:8px}
.side-log .side-label{padding:10px 10px 6px}
.side-log .list{max-height:240px;overflow-y:auto;display:flex;flex-direction:column}
.side-log .log-item{padding:8px 10px;border-top:1px solid var(--rail-line);font-size:12px;line-height:1.4}
.side-log .log-item:first-child{border-top:0}
.side-log .log-item strong{display:block;font-weight:500;color:var(--rail-strong);font-size:12px}
.side-log .log-item div{color:var(--rail-text);word-break:break-word;margin-top:1px}
.side-log .log-item small{color:var(--rail-text);opacity:.55;font-size:11px}
.side-foot{padding:10px 12px 14px;border-top:1px solid var(--rail-line)}
.side-foot a{display:flex;align-items:center;gap:8px;color:var(--rail-text);text-decoration:none;font-size:13px;padding:8px 10px;border-radius:var(--r1)}
.side-foot a:hover{background:var(--rail-hover);color:var(--rail-strong)}
.scrim{display:none}

/* ── İçerik ── */
.main{flex:1;min-width:0;padding:0 40px 56px;max-width:100%}
.appbar{display:flex;align-items:center;gap:12px;height:56px;border-bottom:1px solid var(--line);margin:0 -40px 28px;padding:0 40px;position:sticky;top:0;z-index:20;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px)}
.crumb{font-size:13px;color:var(--muted);font-weight:500}
.appbar-r{margin-left:auto;display:flex;gap:6px}
.icon-btn{width:34px;height:34px;border-radius:var(--r1);border:1px solid var(--line);background:var(--surface);color:var(--muted);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;transition:color .12s,border-color .12s,background .12s}
.icon-btn:hover{color:var(--ink);border-color:var(--line-2)}
.menu-btn{display:none}
.i-sun{display:none}[data-theme="dark"] .i-sun{display:block}[data-theme="dark"] .i-moon{display:none}
.topbar{display:flex;justify-content:space-between;align-items:flex-end;gap:20px;flex-wrap:wrap;margin-bottom:24px;background:none;border:0;padding:0;box-shadow:none}
.topbar h2{font-size:28px;line-height:1.15;font-weight:600;letter-spacing:-.025em;color:var(--ink);margin-bottom:6px}
.topbar p{color:var(--muted);font-size:14px;max-width:640px;line-height:1.55}
.topbar>div:last-child{display:flex;gap:8px;flex-wrap:wrap}

/* ── Düğmeler ── */
.btn{border:1px solid transparent;border-radius:var(--r1);padding:0 14px;height:36px;font-family:inherit;font-size:13.5px;font-weight:500;cursor:pointer;color:var(--ink);text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:7px;white-space:nowrap;transition:background .12s,border-color .12s,color .12s}
.btn:active{transform:translateY(1px)}
.btn-main{background:var(--accent);color:var(--on-accent)}
.btn-main:hover{background:var(--accent-2)}
.btn-muted{background:var(--surface);border-color:var(--line-2);color:var(--ink)}
.btn-muted:hover{background:var(--surface-2)}
.btn-green{background:var(--surface);border-color:var(--line-2);color:var(--ink)}
.btn-green:hover{background:var(--ok-soft);border-color:var(--ok);color:var(--ok)}
.btn-orange{background:var(--warn-soft);color:var(--warn);border-color:transparent}
.btn-orange:hover{border-color:var(--warn)}
.btn-red{background:var(--bad-soft);color:var(--bad);border-color:transparent}
.btn-red:hover{border-color:var(--bad)}
.btn-xs{height:28px;padding:0 9px;font-size:12.5px;background:transparent;border-color:transparent;color:var(--muted)}
.btn-xs:hover{background:var(--surface-2);color:var(--ink);border-color:var(--line)}
.btn-xs.btn-green:hover{color:var(--ok);background:var(--ok-soft);border-color:transparent}
.btn-xs.btn-main:hover{color:var(--accent);background:var(--accent-soft);border-color:transparent}
.btn-xs.btn-orange{background:transparent;color:var(--muted)}.btn-xs.btn-orange:hover{color:var(--warn);background:var(--warn-soft);border-color:transparent}
.btn-xs.btn-red{background:transparent;color:var(--muted)}.btn-xs.btn-red:hover{color:var(--bad);background:var(--bad-soft);border-color:transparent}
.btn-xs.btn-muted{background:transparent;border-color:transparent}.btn-xs.btn-muted:hover{background:var(--surface-2);border-color:var(--line)}

/* ── Özet şeridi ── */
.stats{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;background:var(--surface);border:1px solid var(--line);border-radius:var(--r3);overflow:hidden;margin-bottom:10px}
.stat{padding:16px 20px;border-right:1px solid var(--line);min-width:0;background:none;border-radius:0;box-shadow:none}
.stat:last-child{border-right:0}
.stat .k{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px;margin-bottom:6px;font-weight:450;text-transform:none;letter-spacing:0}
.stat .k::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--muted-2)}
.stat:nth-child(2) .k::before{background:var(--ok)}.stat:nth-child(3) .k::before{background:var(--warn)}.stat:nth-child(4) .k::before{background:var(--bad)}.stat:nth-child(5) .k::before{background:var(--info)}
.stat .v{font-size:28px;font-weight:500;letter-spacing:-.03em;line-height:1.1;color:var(--ink)}
.stats-note{font-size:12.5px;color:var(--muted);margin-bottom:24px}

/* ── Yüzey (tablo vb.) ── */
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r3);overflow:hidden;min-width:0;box-shadow:none}
.card-head{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px;background:none}
.card-head h3{font-size:15px;font-weight:600;letter-spacing:-.01em}
.card-body{padding:20px}
.note{font-size:13px;color:var(--muted);font-weight:400}
.toolbar{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;padding:12px 20px;border-bottom:1px solid var(--line);background:none}
.search{min-width:240px;flex:1;max-width:460px;height:36px;background:var(--surface-2);border:1px solid var(--line);border-radius:var(--r1);color:var(--ink);padding:0 12px;font-size:13.5px;font-family:inherit;outline:none;transition:border-color .12s,box-shadow .12s}
.search:focus{background:var(--surface);border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.filter-tabs{display:flex;gap:2px;flex-wrap:wrap;background:var(--surface-2);border:1px solid var(--line);border-radius:var(--r1);padding:2px}
.ftab{border:0;background:transparent;color:var(--muted);border-radius:5px;padding:0 12px;height:30px;font-size:13px;font-weight:500;font-family:inherit;cursor:pointer;transition:background .12s,color .12s}
.ftab:hover{color:var(--ink)}
.ftab.on{background:var(--surface);color:var(--ink);box-shadow:0 0 0 1px var(--line)}
.table-wrap{overflow-x:auto;max-width:100%}
table{width:100%;border-collapse:collapse}
th,td{padding:12px 16px;border-bottom:1px solid var(--line);text-align:left;font-size:13.5px;vertical-align:middle}
th{color:var(--muted);font-size:12.5px;font-weight:500;background:var(--surface-2);white-space:nowrap;text-transform:none;letter-spacing:0;position:sticky;top:0}
tbody tr:last-child td{border-bottom:0}
tbody tr{transition:background .1s}
tbody tr:hover td{background:var(--surface-2)}
td.col-id{width:48px;color:var(--muted-2);font-variant-numeric:tabular-nums}
td.col-cust{max-width:280px}
.subhw{display:block;font-family:var(--mono);font-size:11.5px;color:var(--muted-2);cursor:pointer;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.subhw:hover{color:var(--accent)}
.custname{font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block;color:var(--ink)}
.kbox{display:inline-flex;align-items:center;max-width:250px;overflow:hidden;text-overflow:ellipsis;padding:4px 8px;border-radius:var(--r1);background:var(--surface-2);border:1px solid var(--line);font-family:var(--mono);font-size:12px;cursor:pointer;white-space:nowrap;color:var(--ink);transition:border-color .12s,color .12s}
.kbox:hover{border-color:var(--accent);color:var(--accent)}
.empty{padding:44px 20px;color:var(--muted);text-align:center}
.pill{display:inline-flex;align-items:center;gap:7px;padding:0;border:0;background:none;font-size:13px;font-weight:500;white-space:nowrap;text-transform:none;letter-spacing:0}
.pill::before{content:"";width:7px;height:7px;border-radius:50%;flex-shrink:0}
.green{color:var(--ok)}.green::before{background:var(--ok)}
.amber{color:var(--warn)}.amber::before{background:var(--warn)}
.red{color:var(--bad)}.red::before{background:var(--bad)}
.gray{color:var(--muted)}.gray::before{background:var(--muted-2)}
.actions-row{display:flex;gap:0;flex-wrap:nowrap;align-items:center}
.actions-row .btn-xs{padding:0 7px}
td:last-child{padding-right:12px}
.actions-row form{display:inline}

/* kalan süre çubuğu */
.exp{display:flex;align-items:center;gap:10px;min-width:128px}
.exp-bar{flex:1;height:5px;border-radius:99px;background:var(--line);overflow:hidden;min-width:48px}
.exp-bar i{display:block;height:100%;border-radius:99px;background:var(--ok)}
.exp.warn .exp-bar i{background:var(--warn)}.exp.bad .exp-bar i{background:var(--bad)}.exp.none .exp-bar i{background:var(--muted-2)}
.exp-t{font-size:12.5px;color:var(--muted);white-space:nowrap;min-width:58px;text-align:right}
.exp.warn .exp-t{color:var(--warn);font-weight:500}.exp.bad .exp-t{color:var(--bad);font-weight:500}

/* ── Form ── */
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.full{grid-column:1/-1}
label{display:block;font-size:13px;font-weight:500;color:var(--ink);margin-bottom:6px}
input,select,textarea{width:100%;background:var(--surface);border:1px solid var(--line-2);color:var(--ink);border-radius:var(--r1);padding:0 12px;height:38px;font-size:14px;outline:none;font-family:inherit;transition:border-color .12s,box-shadow .12s}
textarea{height:auto;min-height:88px;padding:10px 12px;resize:vertical;line-height:1.5}
select{appearance:auto}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
input[type=checkbox]{width:auto;height:auto;accent-color:var(--accent)}
input[type=file]{height:auto;padding:8px 10px}
input[type=color]{padding:3px}
textarea.code{font-family:var(--mono);font-size:12.5px;min-height:150px}
.mini{font-size:12.5px;color:var(--muted);line-height:1.55;margin-top:6px}
.actions{margin-top:18px;display:flex;justify-content:flex-end;gap:8px}
.notice{padding:12px 16px;border-radius:var(--r2);margin-bottom:18px;font-size:13.5px;font-weight:450;line-height:1.5;border:1px solid transparent}
.notice.ok{background:var(--ok-soft);color:var(--ok)}
.notice.er{background:var(--bad-soft);color:var(--bad)}
.notice.wn{background:var(--warn-soft);color:var(--warn)}

/* ── Pencereler: yalnızca tıklamaya yanıt veren hareket ── */
.modal{position:fixed;inset:0;background:rgba(6,14,22,.5);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;z-index:999;padding:18px}
.modal.open{display:flex}
.modal-box{width:100%;max-width:480px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r3);box-shadow:var(--pop);overflow:hidden;max-height:88vh;display:flex;flex-direction:column;animation:pop .16s ease-out}
@keyframes pop{from{transform:translateY(8px);opacity:0}to{transform:none;opacity:1}}
.modal-head{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;flex-shrink:0}
.modal-head h4{font-size:15px;font-weight:600;letter-spacing:-.01em}
.modal-close{border:0;background:transparent;color:var(--muted);font-size:20px;cursor:pointer;width:30px;height:30px;border-radius:var(--r1);line-height:1}
.modal-close:hover{background:var(--surface-2);color:var(--ink)}
.modal-body{padding:20px;overflow-y:auto}
.modal-body label{margin-top:12px}.modal-body label:first-child{margin-top:0}
.info-section{margin:18px 0 4px;padding-top:14px;border-top:1px solid var(--line);font-size:13px;font-weight:600;color:var(--ink)}
.info-section:first-child{margin-top:0;padding-top:0;border-top:none}
.info-row{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-bottom:1px solid var(--line);font-size:13.5px}
.info-row:last-child{border-bottom:none}
.info-row .ik{color:var(--muted);flex-shrink:0}
.info-row .iv{text-align:right;word-break:break-word;font-weight:500}
.toast{position:fixed;right:24px;bottom:24px;z-index:1200;background:var(--ink);color:var(--bg);padding:10px 16px;border-radius:var(--r2);font-size:13.5px;font-weight:500;opacity:0;transform:translateY(8px);transition:.18s;pointer-events:none}
.toast.show{opacity:1;transform:none}

/* ── İşlem geçmişi ── */
.filters{display:grid;grid-template-columns:2fr 1fr 1fr 1fr auto;gap:12px;padding:16px 20px;border-bottom:1px solid var(--line);align-items:end}
.mono{font-family:var(--mono);font-size:12px}
.detail{max-width:420px;line-height:1.45;color:var(--ink)}
.path{max-width:220px;word-break:break-word;color:var(--muted)}
.ua{max-width:280px;word-break:break-word;color:var(--muted-2);font-size:12px}
.pill.p-green{color:var(--ok)}.pill.p-green::before{background:var(--ok)}
.pill.p-amber{color:var(--warn)}.pill.p-amber::before{background:var(--warn)}
.pill.p-red{color:var(--bad)}.pill.p-red::before{background:var(--bad)}
.pill.p-blue{color:var(--info)}.pill.p-blue::before{background:var(--info)}
.pagination{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:14px 20px;border-top:1px solid var(--line)}
.pagination .page-text{font-size:13px;color:var(--muted)}
.pagination .pager{display:flex;gap:8px}

@media(max-width:1180px){.stats{grid-auto-flow:row;grid-template-columns:repeat(2,1fr)}.stat{border-bottom:1px solid var(--line)}.filters{grid-template-columns:1fr 1fr}}
@media(max-width:980px){
  .sidebar{position:fixed;left:0;top:0;bottom:0;transform:translateX(-100%);transition:transform .2s ease}
  body.nav-open .sidebar{transform:none;box-shadow:var(--pop)}
  body.nav-open .scrim{display:block;position:fixed;inset:0;background:rgba(6,14,22,.5);z-index:30}
  .menu-btn{display:inline-flex}
  .main{padding:0 20px 40px}.appbar{margin:0 -20px 22px;padding:0 20px}
}
@media(max-width:740px){.stats{grid-template-columns:1fr}.form-grid{grid-template-columns:1fr}.filters{grid-template-columns:1fr}.topbar h2{font-size:24px}.search{min-width:100%;max-width:none}.filter-tabs{width:100%}.ftab{flex:1}.actions{flex-direction:column}.actions .btn{width:100%}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""
PANEL_HTML = PANEL_HTML.replace("__CSS__", _CSS)
AUDIT_HTML = AUDIT_HTML.replace("__CSS__", _CSS)
_AUTH_HEAD = ('<!DOCTYPE html>\n<html lang="tr">\n<head>\n<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
  '<script>(function(){try{var t=localStorage.getItem(\'gm-theme\')||\'light\';document.documentElement.setAttribute(\'data-theme\',t)}catch(e){document.documentElement.setAttribute(\'data-theme\',\'light\')}})();</script>'
  '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
  '<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">\n'
  '<title>__TITLE__ | Gazi Medya</title>\n<style>' + _CSS + """
body.auth{display:block}
.auth-shell{min-height:100vh;display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,.95fr)}
.auth-art{background:var(--rail);color:var(--rail-text);padding:44px 52px;display:flex;flex-direction:column;justify-content:space-between;position:relative;overflow:hidden}
.auth-art .wordmark{display:flex;align-items:center;gap:12px;color:var(--rail-strong);font-weight:600;font-size:16px;letter-spacing:-.01em}
.auth-art .mark{width:34px;height:34px;border-radius:9px;background:var(--rail-accent);color:#062a2e;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:600}
.auth-art h1{font-size:40px;line-height:1.1;font-weight:600;letter-spacing:-.03em;color:var(--rail-strong);max-width:420px}
.auth-art p{margin-top:14px;font-size:15px;line-height:1.6;max-width:400px;color:var(--rail-text)}
.keyfig{display:flex;align-items:flex-start;gap:6px;margin-top:44px;font-family:var(--mono);font-size:17px;color:var(--rail-strong);flex-wrap:wrap}
.keyfig .seg{display:flex;flex-direction:column;gap:8px}
.keyfig code{font-family:var(--mono);padding:8px 11px;border:1px solid var(--rail-line);border-radius:8px;background:rgba(255,255,255,.04);line-height:1}
.keyfig .seg:nth-child(1) code{border-color:rgba(79,209,214,.5);color:var(--rail-accent)}
.keyfig small{font-family:var(--font);font-size:12px;color:var(--rail-text);opacity:.75;padding-left:2px}
.keyfig i{font-style:normal;padding-top:8px;color:var(--rail-text);opacity:.5}
.auth-art .art-foot{font-size:12.5px;opacity:.65}
.auth-form{display:flex;align-items:center;justify-content:center;padding:40px 28px;background:var(--bg);position:relative}
.auth-card{width:100%;max-width:380px}
.auth-card h2{font-size:26px;font-weight:600;letter-spacing:-.025em;margin-bottom:6px}
.auth-card .sub{color:var(--muted);font-size:14px;margin-bottom:26px;line-height:1.55}
.auth-card .field{margin-bottom:16px}
.auth-card .btn{width:100%;height:42px;margin-top:6px;font-size:14px}
.auth-card .err{background:var(--bad-soft);color:var(--bad);border-radius:var(--r2);padding:11px 14px;font-size:13.5px;margin-bottom:18px}
.auth-card .okm{background:var(--ok-soft);color:var(--ok);border-radius:var(--r2);padding:11px 14px;font-size:13.5px;margin-bottom:18px}
.auth-theme{position:absolute;top:18px;right:18px}
.auth-back{display:inline-block;margin-top:18px;color:var(--muted);font-size:13.5px;text-decoration:none}.auth-back:hover{color:var(--ink)}
.auth-note{margin-top:22px;font-size:12.5px;color:var(--muted-2);line-height:1.55}
@media(max-width:900px){.auth-shell{grid-template-columns:1fr}.auth-art{display:none}}
</style>
</head>
""")
_THEME_BTN = '<button class="icon-btn auth-theme" type="button" onclick="toggleTheme()" aria-label="Temayı değiştir"><svg class="i-moon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg><svg class="i-sun" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button>'
_AUTH_JS = "<script>function toggleTheme(){var h=document.documentElement,t=h.getAttribute('data-theme')==='dark'?'light':'dark';h.setAttribute('data-theme',t);try{localStorage.setItem('gm-theme',t)}catch(e){}}</script>"

LOGIN_HTML = _AUTH_HEAD.replace("__TITLE__", "Giriş") + """<body class="auth">
<div class="auth-shell">
  <section class="auth-art">
    <div class="wordmark"><span class="mark">GM</span>Gazi Medya</div>
    <div>
      <h1>Lisans paneli</h1>
      <p>Etanom ürünlerinin lisanslarını oluşturun, uzatın ve iptal edin.</p>
      <div class="keyfig" aria-hidden="true">
        <div class="seg"><code>ETNTD</code><small>Ürün</small></div><i>-</i>
        <div class="seg"><code>1A2B3C</code><small>Cihaz</small></div><i>-</i>
        <div class="seg"><code>ABC123</code><small>Bitiş tarihi</small></div><i>-</i>
        <div class="seg"><code>9F8E7D6C</code><small>İmza</small></div>
      </div>
    </div>
    <div class="art-foot">Yetkili kullanıcılar içindir. Girişler kayıt altına alınır.</div>
  </section>
  <section class="auth-form">
    """ + _THEME_BTN + """
    <div class="auth-card">
      <h2>Giriş yap</h2>
      <div class="sub">Lisans paneline erişmek için kullanıcı bilgilerinizi girin.</div>
      {% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
      <form method="POST">
        <div class="field"><label for="u">Kullanıcı adı</label><input id="u" name="username" autocomplete="username" required autofocus></div>
        <div class="field"><label for="p">Şifre</label><input id="p" name="password" type="password" autocomplete="current-password" required></div>
        <button class="btn btn-main" type="submit">Giriş yap</button>
      </form>
    </div>
  </section>
</div>
""" + _AUTH_JS + """
</body></html>"""

CHANGE_PASS_HTML = _AUTH_HEAD.replace("__TITLE__", "Şifre değiştir") + """<body class="auth">
<div class="auth-shell" style="grid-template-columns:1fr">
  <section class="auth-form">
    """ + _THEME_BTN + """
    <div class="auth-card">
      <h2>Şifre değiştir</h2>
      <div class="sub">Yeni şifre en az 8 karakter olmalı.</div>
      {% if msg %}<div class="okm" role="status">{{ msg }}</div>{% endif %}
      {% if err %}<div class="err" role="alert">{{ err }}</div>{% endif %}
      <form method="POST">
        <div class="field"><label for="c">Mevcut şifre</label><input id="c" type="password" name="current" autocomplete="current-password" required></div>
        <div class="field"><label for="n">Yeni şifre</label><input id="n" type="password" name="new_pass" autocomplete="new-password" required minlength="8"></div>
        <div class="field"><label for="f">Yeni şifre (tekrar)</label><input id="f" type="password" name="confirm" autocomplete="new-password" required></div>
        <button class="btn btn-main" type="submit">Şifreyi güncelle</button>
      </form>
      <a class="auth-back" href="/">Panele dön</a>
    </div>
  </section>
</div>
""" + _AUTH_JS + """
</body></html>"""

_PANEL_BASE = PANEL_HTML
_SHELL_HEAD = _NAV_MACROS + _PANEL_BASE[:_PANEL_BASE.index("<body>")].replace(
    "<title>Gazi Medya Lisans Paneli</title>", "<title>{{ title }} | Gazi Medya Lisans Paneli</title>")
_SHELL_OPEN = """<body>
<div class="shell">
  <div class="scrim" onclick="toggleNav()"></div>
  <aside class="sidebar">
    <div class="side-brand"><div class="b">GM</div><div><h1>Gazi Medya</h1><small>Lisans paneli</small></div></div>
    <div class="side-section">
      <div class="side-label">Ürünler</div>
      {{ nav_products(prod_filter, stats, products) }}
    </div>
    {{ nav_admin(active_page) }}
    <div class="side-spacer"></div>
    <div class="side-foot"><a href="/change-password">Şifre Değiştir</a><a href="/logout">Çıkış Yap</a></div>
  </aside>
  <main class="main">
    <div class="appbar">
      <button class="icon-btn menu-btn" type="button" onclick="toggleNav()" aria-label="Menüyü aç"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <div class="crumb">{{ title }}</div>
      <div class="appbar-r"><button class="icon-btn" type="button" onclick="toggleTheme()" aria-label="Temayı değiştir" title="Açık / koyu tema"><svg class="i-moon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg><svg class="i-sun" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button></div>
    </div>
    {% if db_warn %}<div class="notice er">{{ db_warn }}</div>{% endif %}
"""
_SHELL_CLOSE = """
  </main>
</div>
<div class="toast" id="toast">Kopyalandı</div>
<script>
function openM(id){const el=document.getElementById(id);if(el)el.classList.add('open');}
function closeM(id){const el=document.getElementById(id);if(el)el.classList.remove('open');}
function copyText(text){navigator.clipboard.writeText(text).then(()=>{const t=document.getElementById('toast');t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1800);});}
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.modal.open').forEach(m=>m.classList.remove('open'));});
</script>
</body></html>"""

PANEL_HTML = _NAV_MACROS + PANEL_HTML
AUDIT_HTML = _NAV_MACROS + AUDIT_HTML

PRODUCTS_BODY = """
<div class="topbar">
  <div><h2>Ürünler</h2><p>Yeni ürünleri kod değiştirmeden buradan ekleyin. Ürün eklenince yan menü, lisans oluşturma listesi ve doğrulama adresi otomatik oluşur.</p></div>
  <div><button class="btn btn-main" type="button" onclick="openM('yeniUrun')">Yeni ürün ekle</button></div>
</div>
{% if msg %}<div class="notice ok">{{ msg }}</div>{% endif %}
{% if err %}<div class="notice er">{{ err }}</div>{% endif %}
<div class="card">
  <div class="card-head"><h3>Ürünler</h3><div class="note">{{ products|length }} ürün</div></div>
  <div class="card-body table-wrap" style="padding:0">
    <table>
      <thead><tr><th>Ürün</th><th>Kod</th><th>Önek</th><th>Doğrulama Adresi</th><th>Lisans</th><th>İşlemler</th></tr></thead>
      <tbody>
      {% for k, p in products.items() %}
      <tr>
        <td><span class="lbl" style="display:flex;align-items:center;gap:9px"><span class="badge" style="background:{{ p.color }};width:30px;height:24px;border-radius:9px;display:flex;align-items:center;justify-content:center;color:#fff;font-size:10px;font-weight:900">{{ p.badge }}</span><b>{{ p.label }}</b></span></td>
        <td><span class="kbox" onclick="copyText('{{ k }}')">{{ k }}</span></td>
        <td><span class="kbox">{{ p.prefix }}</span></td>
        <td><span class="kbox" onclick="copyText('{{ urls[k] }}')" title="Kopyala">{{ urls[k] }}</span></td>
        <td>{{ stats.by.get(k, 0) }}</td>
        <td><div class="actions-row">
          <button class="btn btn-muted btn-xs" type="button" onclick="openM('kod_{{ loop.index }}')">İstemci Kodu</button>
          <button class="btn btn-main btn-xs" type="button" onclick="openM('duz_{{ loop.index }}')">Düzenle</button>
          {% if stats.by.get(k, 0) == 0 %}
          <form method="POST" action="/products/{{ k }}/delete" style="display:inline" onsubmit="return confirm('Ürün silinecek. Devam?')"><button class="btn btn-red btn-xs" type="submit">Sil</button></form>
          {% endif %}
        </div></td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</div>
<div class="mini">İmza anahtarı ve önek ürün oluşturulduktan sonra değiştirilemez (mevcut lisanslar geçersiz kalırdı). Lisansı olan ürün silinemez.</div>

<div id="yeniUrun" class="modal" onclick="if(event.target===this)closeM('yeniUrun')">
  <div class="modal-box"><div class="modal-head"><h4>Yeni Ürün Ekle</h4><button class="modal-close" type="button" onclick="closeM('yeniUrun')">&times;</button></div>
  <div class="modal-body"><form method="POST" action="/products/add">
    <div class="form-grid">
      <div class="full"><label>Ürün Adı</label><input name="label" required placeholder="Etanom Ödeme"></div>
      <div><label>Ürün Kodu</label><input name="slug" required pattern="[a-z0-9-]{3,40}" placeholder="etanom-odeme"><div class="mini">Küçük harf, rakam, tire. Adres: /api/&lt;kod&gt;-license</div></div>
      <div><label>Lisans Öneki</label><input name="prefix" required pattern="[A-Z]{2,8}" placeholder="ETNOD"><div class="mini">2-8 BÜYÜK harf</div></div>
      <div><label>Rozet (2 harf)</label><input name="badge" maxlength="3" placeholder="EO"></div>
      <div><label>Renk</label><input name="color" type="color" value="#475467" style="height:42px;padding:4px"></div>
      <div class="full"><label>İmza Anahtarı</label><input name="secret" placeholder="Boş bırakın: otomatik güçlü anahtar üretilir"><div class="mini">Boş bırakırsanız rastgele 40 karakterlik anahtar oluşturulur. Ürün eklenince "İstemci Kodu" ile programa yapıştıracağınız kodu alırsınız.</div></div>
    </div>
    <div class="actions"><button class="btn btn-muted" type="button" onclick="closeM('yeniUrun')">Vazgeç</button><button class="btn btn-main" type="submit">Ürünü Ekle</button></div>
  </form></div></div>
</div>
{% for k, p in products.items() %}
<div id="kod_{{ loop.index }}" class="modal" onclick="if(event.target===this)closeM('kod_{{ loop.index }}')">
  <div class="modal-box" style="max-width:620px"><div class="modal-head"><h4>{{ p.label }} · İstemci Kodu</h4><button class="modal-close" type="button" onclick="closeM('kod_{{ loop.index }}')">&times;</button></div>
  <div class="modal-body">
    <div class="mini" style="margin:0 0 10px">Programın <b>utils/license_manager.py</b> dosyasındaki anahtar, önek ve panel adresini bununla aynı yapın. Bu bilgiyi kimseyle paylaşmayın.</div>
    <textarea class="code" readonly onclick="this.select()">{{ snippets[k] }}</textarea>
    <div class="actions"><button class="btn btn-main" type="button" onclick="copyText(this.parentNode.previousElementSibling.value)">Kopyala</button></div>
  </div></div>
</div>
<div id="duz_{{ loop.index }}" class="modal" onclick="if(event.target===this)closeM('duz_{{ loop.index }}')">
  <div class="modal-box"><div class="modal-head"><h4>{{ p.label }} · Düzenle</h4><button class="modal-close" type="button" onclick="closeM('duz_{{ loop.index }}')">&times;</button></div>
  <div class="modal-body"><form method="POST" action="/products/{{ k }}/edit">
    <label>Ürün Adı</label><input name="label" value="{{ p.label }}" required>
    <label>Rozet</label><input name="badge" value="{{ p.badge }}" maxlength="3">
    <label>Renk</label><input name="color" type="color" value="{{ p.color }}" style="height:42px;padding:4px">
    <div class="actions"><button class="btn btn-main" type="submit">Kaydet</button></div>
  </form></div></div>
</div>
{% endfor %}
"""

BACKUP_BODY = """
<div class="topbar">
  <div><h2>Yedek ve içe aktarma</h2><p>Veritabanının tam yedeğini indirin, eski bir yedeği geri yükleyin ya da kaybolan lisansları listeden yeniden oluşturun.</p></div>
  <div><a class="btn btn-main" href="/backup/download">Yedeği indir</a></div>
</div>
{% if msg %}<div class="notice ok">{{ msg }}</div>{% endif %}
{% if err %}<div class="notice er">{{ err }}</div>{% endif %}
{% if not persistent %}<div class="notice wn">Veritabanı konumu: kalıcı Volume tanımlı değil (yerel / geçici disk).</div>{% endif %}
{% if result %}
<div class="card" style="margin-bottom:18px"><div class="card-head"><h3>İçe Aktarma Sonucu {{ '(ÖNİZLEME - kaydedilmedi)' if dry else '' }}</h3></div>
<div class="card-body">
  <div class="mini" style="margin:0 0 8px">Eklenen: <b>{{ result.added }}</b> &middot; Zaten var: <b>{{ result.exists }}</b> &middot; Hatalı: <b>{{ result.errors|length }}</b></div>
  {% for e in result.errors %}<div class="mini" style="color:#b42318">{{ e }}</div>{% endfor %}
</div></div>
{% endif %}
<div class="card" style="margin-bottom:18px">
  <div class="card-head"><h3>Lisansları Listeden Geri Yükle</h3></div>
  <div class="card-body">
    <form method="POST" action="/import" enctype="multipart/form-data">
      <label>Lisans listesi (Excel/CSV dışa aktarımı ya da satır satır: Lisans anahtarı ; Donanım ID ; Müşteri)</label>
      <textarea class="code" name="text" placeholder="ETNTD-1A2B3C-ABC123-9F8E7D6C;A1B2C3-D4E5F6-A1B2C3-D4E5F6;Müşteri A"></textarea>
      <div class="mini">Ürün, anahtarın önekinden otomatik bulunur. Anahtar imzası ve Donanım ID uyumu doğrulanır; hatalı satırlar eklenmez. Anahtarın içindeki bitiş tarihi korunur, müşteri yeni anahtar almaz.</div>
      <div style="margin-top:10px"><label>veya dosya (.csv / .txt)</label><input type="file" name="file" accept=".csv,.txt"></div>
      <label style="margin-top:12px;display:flex;gap:8px;align-items:center"><input type="checkbox" name="dry" value="1" style="width:auto"> Önce önizle (kaydetme, sadece kontrol et)</label>
      <div class="actions"><button class="btn btn-main" type="submit">İçe Aktar</button></div>
    </form>
  </div>
</div>
<div class="card" style="margin-bottom:18px">
  <div class="card-head"><h3>Yedekten Geri Yükle (.db)</h3></div>
  <div class="card-body">
    <form method="POST" action="/restore-db" enctype="multipart/form-data" onsubmit="return confirm('Mevcut veritabanının yerine yüklenen yedek geçecek (mevcut olan önce yedeklenir). Devam?')">
      <input type="file" name="file" accept=".db" required>
      <div class="mini">Yüklenen yedek mevcut veritabanının yerine geçer; geri yüklemeden önce mevcut hâl otomatik yedeklenir. Yönetici şifresi de yedekteki hâline döner.</div>
      <div class="actions"><button class="btn btn-orange" type="submit">Geri Yükle</button></div>
    </form>
  </div>
</div>
<div class="card">
  <div class="card-head"><h3>Otomatik Yedekler</h3><div class="note">Günde bir, son 14 yedek tutulur</div></div>
  <div class="card-body table-wrap" style="padding:0">
    <table><thead><tr><th>Dosya</th><th>Boyut</th><th>Tarih</th><th></th></tr></thead><tbody>
    {% for b in backups %}<tr><td>{{ b.name }}</td><td>{{ b.size }} KB</td><td>{{ b.date }}</td><td><a class="btn btn-muted btn-xs" href="/backup/file/{{ b.name }}">İndir</a></td></tr>
    {% else %}<tr><td colspan="4" style="padding:26px;color:var(--muted)">Henüz otomatik yedek yok.</td></tr>{% endfor %}
    </tbody></table>
  </div>
</div>
"""


def _page(title, body, **ctx):
    conn = get_db()
    stats = _sidebar_stats(conn)
    conn.close()
    tpl = _SHELL_HEAD + _SHELL_OPEN + body + _SHELL_CLOSE
    ctx.setdefault("active_page", "")
    return render_template_string(tpl, title=title, stats=stats, products=PRODUCTS, prod_filter=None, **ctx)


@app.context_processor
def _inject_globals():
    return {"db_warn": DB_WARN}


def _base_url():
    proto = request.headers.get("X-Forwarded-Proto", request.scheme).split(",")[0].strip()
    return f"{proto}://{request.host}"


def _api_path(slug):
    p = PRODUCTS.get(slug, {})
    return f"/api/{(p.get('alias') or slug)}-license"


def _client_snippet(slug):
    p = PRODUCTS[slug]
    ints = list(p["key"])
    rows = [",".join(str(x) for x in ints[i:i + 16]) for i in range(0, len(ints), 16)]
    body = ",\n    ".join(rows)
    return (f"_K_{p['prefix']} = [\n    {body}\n]\nPREFIX = \"{p['prefix']}\"\n"
            f"PANEL_URL = \"{_base_url()}{_api_path(slug)}\"\n")


@app.route("/products")
@auth
def products_page():
    urls = {k: _base_url() + _api_path(k) for k in PRODUCTS}
    snippets = {k: _client_snippet(k) for k in PRODUCTS}
    return _page("Ürün Yönetimi", PRODUCTS_BODY, active_page="products", urls=urls, snippets=snippets,
                 msg=request.args.get("msg", ""), err=request.args.get("err", ""))


def _prod_redirect(msg="", err=""):
    from urllib.parse import quote
    q = f"?msg={quote(msg)}" if msg else (f"?err={quote(err)}" if err else "")
    return redirect("/products" + q)


@app.route("/products/add", methods=["POST"])
@auth
def products_add():
    label = request.form.get("label", "").strip()[:60]
    slug = request.form.get("slug", "").strip().lower()
    prefix = request.form.get("prefix", "").strip().upper()
    badge = (request.form.get("badge", "").strip() or label[:2]).upper()[:3]
    color = request.form.get("color", "#475467").strip()
    secret = request.form.get("secret", "").strip()
    if not label:
        return _prod_redirect(err="Ürün adı gerekli.")
    if not re.fullmatch(r"[a-z0-9-]{3,40}", slug):
        return _prod_redirect(err="Ürün kodu 3-40 karakter, küçük harf/rakam/tire olmalı.")
    if not re.fullmatch(r"[A-Z]{2,8}", prefix):
        return _prod_redirect(err="Lisans öneki 2-8 büyük harften oluşmalı.")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
        color = "#475467"
    if not secret:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        secret = "".join(secrets.choice(alphabet) for _ in range(40))
    if len(secret) < 16 or not secret.isascii():
        return _prod_redirect(err="İmza anahtarı en az 16 karakter ve yalnızca ASCII olmalı.")
    if slug in PRODUCTS or any(p.get("alias") == slug for p in PRODUCTS.values()):
        return _prod_redirect(err="Bu ürün kodu zaten var.")
    if any(p["prefix"] == prefix for p in PRODUCTS.values()):
        return _prod_redirect(err="Bu önek başka bir üründe kullanılıyor.")
    conn = get_db()
    nxt = (conn.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM products").fetchone()[0])
    conn.execute(
        "INSERT INTO products (slug,prefix,label,secret,color,emoji,badge,api_alias,sort_order) VALUES (?,?,?,?,?,?,?,?,?)",
        (slug, prefix, label, secret, color, "", badge, "", nxt))
    conn.commit()
    conn.close()
    _load_products()
    log("ÜRÜN EKLENDİ", f"{label} | {slug} | {prefix}")
    return _prod_redirect(msg=f"'{label}' eklendi. 'İstemci Kodu' düğmesiyle programa yapıştıracağınız kodu alın.")


@app.route("/products/<slug>/edit", methods=["POST"])
@auth
def products_edit(slug):
    if slug not in PRODUCTS:
        return _prod_redirect(err="Ürün bulunamadı.")
    label = request.form.get("label", "").strip()[:60] or PRODUCTS[slug]["label"]
    badge = (request.form.get("badge", "").strip() or label[:2]).upper()[:3]
    color = request.form.get("color", "").strip()
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
        color = PRODUCTS[slug]["color"]
    conn = get_db()
    conn.execute("UPDATE products SET label=?, badge=?, color=? WHERE slug=?", (label, badge, color, slug))
    conn.commit()
    conn.close()
    _load_products()
    log("ÜRÜN DÜZENLENDİ", f"{label} | {slug}")
    return _prod_redirect(msg="Ürün güncellendi.")


@app.route("/products/<slug>/delete", methods=["POST"])
@auth
def products_delete(slug):
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) FROM licenses WHERE product=?", (slug,)).fetchone()[0]
    if slug not in PRODUCTS:
        conn.close()
        return _prod_redirect(err="Ürün bulunamadı.")
    if n:
        conn.close()
        return _prod_redirect(err="Lisansı olan ürün silinemez.")
    conn.execute("DELETE FROM products WHERE slug=?", (slug,))
    conn.commit()
    conn.close()
    _load_products()
    log("ÜRÜN SİLİNDİ", slug)
    return _prod_redirect(msg="Ürün silindi.")


# ── Yedek ─────────────────────────────────────────────────────────────────────
def _make_backup_file(path):
    src = get_db()
    dst = sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _auto_backup_once():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    today = os.path.join(BACKUP_DIR, f"licenses-{datetime.now().strftime('%Y%m%d')}.db")
    if not os.path.exists(today):
        _make_backup_file(today)
    files = sorted(f for f in os.listdir(BACKUP_DIR) if re.fullmatch(r"licenses-\d{8}\.db", f))
    for old in files[:-14]:
        try:
            os.remove(os.path.join(BACKUP_DIR, old))
        except OSError:
            pass


def _auto_backup_loop():
    time.sleep(5)
    while True:
        try:
            _auto_backup_once()
        except Exception as e:
            print("Otomatik yedek hatası:", e)
        time.sleep(3600)


def _list_backups():
    out = []
    if os.path.isdir(BACKUP_DIR):
        for f in sorted(os.listdir(BACKUP_DIR), reverse=True):
            if re.fullmatch(r"(licenses|onceki)-[0-9-]+\.db", f):
                p = os.path.join(BACKUP_DIR, f)
                out.append({"name": f, "size": max(1, os.path.getsize(p) // 1024),
                            "date": datetime.fromtimestamp(os.path.getmtime(p)).strftime("%d.%m.%Y %H:%M")})
    return out


@app.route("/backup")
@auth
def backup_page():
    return _page("Yedek / İçe Aktar", BACKUP_BODY, active_page="backup", backups=_list_backups(),
                 persistent=DB_PERSISTENT, msg=request.args.get("msg", ""), err=request.args.get("err", ""),
                 result=None, dry=False)


@app.route("/backup/download")
@auth
def backup_download():
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        _make_backup_file(tmp)
        data = open(tmp, "rb").read()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    log("YEDEK İNDİRİLDİ", "")
    name = f"licenses-yedek-{datetime.now().strftime('%Y%m%d-%H%M')}.db"
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@app.route("/backup/file/<name>")
@auth
def backup_file(name):
    if not re.fullmatch(r"(licenses|onceki)-[0-9-]+\.db", name):
        return "Geçersiz dosya", 400
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)


@app.route("/restore-db", methods=["POST"])
@auth
def restore_db():
    f = request.files.get("file")
    if not f or not f.filename:
        return redirect("/backup?err=Dosya+seçilmedi")
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        f.save(tmp)
        chk = sqlite3.connect(tmp)
        try:
            n = chk.execute("SELECT COUNT(*) FROM licenses").fetchone()[0]
        except Exception:
            chk.close()
            return redirect("/backup?err=Bu%20dosya%20ge%C3%A7erli%20bir%20lisans%20yede%C4%9Fi%20de%C4%9Fil")
        os.makedirs(BACKUP_DIR, exist_ok=True)
        _make_backup_file(os.path.join(BACKUP_DIR, f"onceki-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db"))
        dst = get_db()
        chk.backup(dst)
        dst.close()
        chk.close()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    init_db()
    _load_products()
    log("YEDEKTEN GERİ YÜKLENDİ", f"{n} lisans")
    return redirect(f"/backup?msg={n}+lisans+geri+y%C3%BCklendi.")


# ── Toplu içe aktarma ─────────────────────────────────────────────────────────
_KEY_RE = re.compile(r"[A-Z]{2,8}-[0-9A-F]{6}-[0-9A-Z]+-[0-9A-F]{8}")
_HW_RE = re.compile(r"[0-9A-F]{6}(?:-[0-9A-F]{6}){3}")


def _parse_import(text):
    import csv as _csv
    text = (text or "").replace("\ufeff", "").strip()
    if not text:
        return []
    first = text.splitlines()[0]
    delim = max(";\t,", key=lambda d: first.count(d)) if any(d in first for d in ";\t,") else ";"
    rows = list(_csv.reader(io.StringIO(text), delimiter=delim))
    hmap = None
    out = []
    for n, cells in enumerate(rows, 1):
        cells = [c.strip() for c in cells]
        if not any(cells):
            continue
        if hmap is None and n == 1 and any("Lisans Anahtar" in c for c in cells):
            hmap = {c: i for i, c in enumerate(cells)}
            continue
        d = {"line": n, "raw": " ".join(cells)[:90]}
        if hmap:
            g = lambda name: cells[hmap[name]] if name in hmap and hmap[name] < len(cells) else ""
            d.update(key=g("Lisans Anahtarı").upper(), hw=g("HW ID").upper(), customer=g("Müşteri/Firma"),
                     email=g("E-posta"), phone=g("Telefon"), package=g("Paket"), notes=g("Not"))
        else:
            joined = " ".join(cells).upper()
            km = _KEY_RE.search(joined)
            key = km.group(0) if km else ""
            rest = joined.replace(key, " ") if key else joined
            hm = _HW_RE.search(rest)
            hw = hm.group(0) if hm else ""
            cust = ""
            for c in cells:
                cu = c.upper()
                if c and cu != key and cu != hw and not _KEY_RE.fullmatch(cu) and not _HW_RE.fullmatch(cu):
                    cust = c
                    break
            d.update(key=key, hw=hw, customer=cust, email="", phone="", package="", notes="")
        out.append(d)
    return out


def _import_rows(rows, dry):
    prefix_map = {p["prefix"]: k for k, p in PRODUCTS.items()}
    res = {"added": 0, "exists": 0, "errors": []}
    conn = get_db()
    now_iso = datetime.now().isoformat()
    who = "içe aktarma:" + _current_admin_user()
    for r in rows:
        tag = f"Satır {r['line']}"
        key, hw = r.get("key", ""), r.get("hw", "")
        if not _KEY_RE.fullmatch(key or ""):
            res["errors"].append(f"{tag}: lisans anahtarı bulunamadı ({r['raw']})")
            continue
        if not _HW_RE.fullmatch(hw or ""):
            res["errors"].append(f"{tag}: Donanım ID bulunamadı ({key})")
            continue
        prod = prefix_map.get(key.split("-")[0])
        if not prod:
            res["errors"].append(f"{tag}: önek tanınmıyor ({key})")
            continue
        try:
            ts = int(key.split("-")[2], 36)
            expires = datetime.fromtimestamp(ts).isoformat()
        except Exception:
            res["errors"].append(f"{tag}: bitiş tarihi çözülemedi ({key})")
            continue
        ok, msg = validate_key_math(key, hw, expires, prod)
        if not ok:
            res["errors"].append(f"{tag}: {msg} ({key})")
            continue
        if conn.execute("SELECT 1 FROM licenses WHERE license_key=?", (key,)).fetchone():
            res["exists"] += 1
            continue
        pkg = r.get("package") if r.get("package") in ("starter", "standard", "enterprise") else "enterprise"
        if not dry:
            conn.execute(
                """INSERT INTO licenses (license_key,hw_id,product,customer_name,customer_email,customer_phone,
                   expires_at,notes,package,created_by,activated_at,activated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (key, hw, prod, r.get("customer", ""), r.get("email", ""), r.get("phone", ""), expires,
                 (r.get("notes") or "") or "İçe aktarıldı", pkg, who, now_iso, who))
        res["added"] += 1
    if not dry:
        conn.commit()
    conn.close()
    res["errors"] = res["errors"][:100]
    return res


@app.route("/import", methods=["POST"])
@auth
def import_licenses():
    text = request.form.get("text", "")
    f = request.files.get("file")
    if f and f.filename:
        raw = f.read()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1254", errors="replace")
    dry = request.form.get("dry") == "1"
    rows = _parse_import(text)
    if not rows:
        return redirect("/backup?err=Liste+bo%C5%9F")
    res = _import_rows(rows, dry)
    if not dry:
        log("LİSANS İÇE AKTARILDI", f"{res['added']} eklendi, {res['exists']} zaten vardı, {len(res['errors'])} hatalı")
    return _page("Yedek / İçe Aktar", BACKUP_BODY, active_page="backup", backups=_list_backups(),
                 persistent=DB_PERSISTENT, msg="", err="", result=res, dry=dry)


threading.Thread(target=_auto_backup_loop, daemon=True).start()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"Gazi Medya Lisans Paneli basliyor - port {port}")
    app.run(host="0.0.0.0", port=port, debug=False)
