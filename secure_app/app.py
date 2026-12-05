import os
import secrets
import sqlite3
import time
from collections import defaultdict
from flask import Flask, render_template, request, redirect, url_for, session, abort
from werkzeug.security import check_password_hash, generate_password_hash
from init_db import DB_PATH, init_db

app = Flask(__name__)

# HƏLL #5: Kriptoqrafik güclü, 256-bit təsadüfi secret key (və ya mühit dəyişənindən oxunur)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# HƏLL #5: Təhlükəsiz Cookie bayraqları
app.config["SESSION_COOKIE_HTTPONLY"] = True        # JavaScript (XSS) cookie-ni oxuya bilməz
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"       # CSRF riskini azaldır
# Real HTTPS serverdə FLASK_HTTPS=1 təyin edildikdə Secure bayrağı aktivləşir
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_HTTPS") == "1"

# Timing attack (zamanlama analizi ilə hesab adı tapma) qarşısını almaq üçün saxta hash
DUMMY_PASSWORD_HASH = generate_password_hash("dummy_constant_time_check")

# HƏLL #3: Brute-Force qorunması (IP əsaslı Sliding-Window Rate Limiting)
# Eyni IP-dən 60 saniyə ərzində maksimum 5 uğursuz giriş cəhdinə icazə verilir.
RATE_LIMIT_WINDOW_SECONDS = 60
MAX_FAILED_ATTEMPTS_PER_IP = 5
failed_login_attempts = defaultdict(list)


def get_db_connection():
    if not os.path.exists(DB_PATH):
        init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_csrf_token():
    """HƏLL #5: Sessiya üçün unikal CSRF token yaradır və qaytarır."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def verify_csrf_token():
    """POST sorğularında CSRF tokenin düzgünlüyünü yoxlayır."""
    session_token = session.get("csrf_token", "")
    form_token = request.form.get("csrf_token", "")
    if not session_token or not secrets.compare_digest(session_token, form_token):
        abort(403)


def check_rate_limit(client_ip):
    """HƏLL #3: Son 60 saniyədəki uğursuz cəhdləri yoxlayır.
    Limit keçilibsə (True, qalan_saniyə), keçilməyibsə (False, 0) qaytarır.
    """
    now = time.time()
    # Köhnə (60 saniyədən əvvəlki) qeydləri təmizləyirik
    recent_attempts = [
        ts for ts in failed_login_attempts[client_ip]
        if now - ts < RATE_LIMIT_WINDOW_SECONDS
    ]
    failed_login_attempts[client_ip] = recent_attempts

    if len(recent_attempts) >= MAX_FAILED_ATTEMPTS_PER_IP:
        retry_after = int(RATE_LIMIT_WINDOW_SECONDS - (now - recent_attempts[0])) + 1
        return True, max(retry_after, 1)
    return False, 0


def record_failed_attempt(client_ip):
    failed_login_attempts[client_ip].append(time.time())


@app.after_request
def set_security_headers(response):
    """HƏLL #4 və #5: HTTP Təhlükəsizlik Başlıqları (Security Headers)."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    status_code = 200
    client_ip = request.remote_addr or "127.0.0.1"

    if request.method == "POST":
        # 1. CSRF yoxlaması
        verify_csrf_token()

        # 2. Brute-force (Rate Limit) yoxlaması
        is_limited, retry_after = check_rate_limit(client_ip)
        if is_limited:
            error = (
                f"Çox sayda uğursuz giriş cəhdi! "
                f"Zəhmət olmasa {retry_after} saniyə sonra yenidən yoxlayın."
            )
            response = app.make_response(
                render_template("login.html", error=error, csrf_token=get_csrf_token())
            )
            response.status_code = 429
            response.headers["Retry-After"] = str(retry_after)
            return response

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # 3. HƏLL #1: Parameterized Query (Prepared Statement) — SQL Injection tam bağlanır!
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            )
            user = cursor.fetchone()
        finally:
            conn.close()

        # 4. HƏLL #2: Hash müqayisəsi (istifadəçi tapılmasa da timing fərqi yaranmaması üçün yoxlama aparılır)
        if user is not None:
            password_ok = check_password_hash(user["password_hash"], password)
        else:
            check_password_hash(DUMMY_PASSWORD_HASH, password)
            password_ok = False

        if user is not None and password_ok:
            # Uğurlu girişdə həmin IP üçün uğursuz cəhd sayğacını sıfırlayırıq
            failed_login_attempts.pop(client_ip, None)

            # Session Fixation qorunması: köhnə sessiyanı təmizləyib yenisini yaradırıq
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            get_csrf_token()
            return redirect(url_for("dashboard"))
        else:
            record_failed_attempt(client_ip)
            # HƏLL #4: Ümumi (generic) xəta mesajı — daxil edilən ad geri qaytarılmır
            # (Həm Reflected XSS, həm də Username Enumeration qarşısı alınır)
            error = "İstifadəçi adı və ya şifrə yanlışdır."
            status_code = 401

    return (
        render_template("login.html", error=error, csrf_token=get_csrf_token()),
        status_code,
    )


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html",
        username=session.get("username"),
        role=session.get("role"),
        csrf_token=get_csrf_token(),
    )


@app.route("/logout", methods=["POST"])
def logout():
    verify_csrf_token()
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
    # Təhlükəsiz versiya paralel müqayisə üçün 5001 portunda işləyir
    app.run(host="127.0.0.1", port=5001, debug=False)
