import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session
from init_db import DB_PATH, init_db

app = Flask(__name__)

# ZƏİFLİK #5: Çox zəif, kodun içində açıq yazılmış (hardcoded) secret key
app.secret_key = "12345"

# ZƏİFLİK #5: Təhlükəsizlik bayraqları söndürülüb (JavaScript cookie-ni oxuya bilir)
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_SAMESITE"] = None


def get_db_connection():
    if not os.path.exists(DB_PATH):
        init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    # Sessiya cookie-sinin brauzerdə görünməsi üçün ilkin dəyər
    session.setdefault("client_status", "guest")
    error = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # ZƏİFLİK #3: Brute-force qorunması (Rate Limiting / gecikmə) YOXDUR!
        # İstənilən sayda şifrə yoxlamaq mümkündür.

        # ZƏİFLİK #1: SQL Injection (SQLi)
        # İstifadəçi daxiletməsi birbaşa f-string ilə SQL sorğusuna birləşdirilir!
        query = (
            f"SELECT id, username, password, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )

        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(query)
            user = cursor.fetchone()
        except sqlite3.Error as db_err:
            # Əlavə problem: Daxili baza xətasının detalları istifadəçiyə göstərilir
            user = None
            error = f"Verilənlər bazası xətası: {db_err}"
        finally:
            conn.close()

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        elif error is None:
            # ZƏİFLİK #4: Reflected XSS üçün zəmin — username təmizlənmədən xəta mesajına qoyulur
            # (login.html faylında '| safe' filtri ilə ekrana verilir)
            error = f"Giriş uğursuz oldu: '{username}' üçün istifadəçi adı və ya şifrə yanlışdır."

    return render_template("login.html", error=error)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html",
        username=session.get("username"),
        role=session.get("role"),
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
    # Lokal mühit qaydası: Yalnız 127.0.0.1 (localhost) üzərində işə düşür
    app.run(host="127.0.0.1", port=5000, debug=False)
