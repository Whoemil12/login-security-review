import os
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users_secure.db")


def init_db():
    """Təhlükəsiz versiya üçün SQLite verilənlər bazasını yaradır.
    HƏLL #2: Şifrələr açıq mətnlə DEYİL, güclü duzlanmış (salted scrypt) hash kimi saxlanılır!
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("DROP TABLE IF EXISTS users")
    cursor.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
        """
    )

    # HƏLL #2: generate_password_hash() şifrəni avtomatik random salt + scrypt ilə hash-ləyir
    sample_users = [
        ("admin", generate_password_hash("AdminSecret2026!"), "Administrator"),
        ("elvin", generate_password_hash("elvin12345"), "Employee"),
    ]

    cursor.executemany(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        sample_users,
    )

    conn.commit()
    conn.close()
    print(f"[+] Təhlükəsiz verilənlər bazası yaradıldı: {DB_PATH}")


if __name__ == "__main__":
    init_db()
