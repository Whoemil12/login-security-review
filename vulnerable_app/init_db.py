import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")


def init_db():
    """Zəif versiya üçün SQLite verilənlər bazasını yaradır.
    DİQQƏT (Zəiflik #2): Şifrələr heç bir hash istifadə edilmədən AÇIQ MƏTN (plaintext) kimi saxlanılır!
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("DROP TABLE IF EXISTS users")
    cursor.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
        """
    )

    # ZƏİFLİK #2: Şifrələr açıq şəkildə (plaintext) bazaya yazılır
    sample_users = [
        ("admin", "AdminSecret2026!", "Administrator"),
        ("elvin", "elvin12345", "Employee"),
    ]

    cursor.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        sample_users,
    )

    conn.commit()
    conn.close()
    print(f"[+] Zəif verilənlər bazası yaradıldı: {DB_PATH}")


if __name__ == "__main__":
    init_db()
