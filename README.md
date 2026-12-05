# Login Page Security Review — NV ProjectLab Cybersecurity Task

Sadə bir istifadəçi giriş (login) sisteminin sıfırdan hazırlanması, lokal mühitdə təhlükəsizlik analizinin aparılması, aşkar edilən zəifliklərin risk qiymətləndirilməsi və düzəldilmiş (hardened) versiyanın tətbiqi.

> **Qeyd (Etik Qayda):** Bütün sınaqlar və təhlükəsizlik yoxlamaları **yalnız öz lokal mühitimizdə (`127.0.0.1`)** bu tapşırıq üçün sıfırdan yazılmış test tətbiqi üzərində aparılmışdır.

---

## Mündəricat

1. [Layihə Haqqında](#1-layihə-haqqında)
2. [Test Mühiti və Quraşdırılma](#2-test-mühiti-və-quraşdırılma)
3. [Tapılan Zəifliklər və Risk Səviyyələri (Xülasə)](#3-tapılan-zəifliklər-və-risk-səviyyələri)
4. [Detallı Analiz və Həll Yolları (Kod Nümunələri ilə)](#4-detallı-analiz-və-həll-yolları)
5. [Düzəldilmiş Versiyanın Yoxlanılması](#5-düzəldilmiş-versiyanın-yoxlanılması)
6. [Kiçik Düşünmə Hissəsi: Brute-Force (1000 cəhd/dəq) və UX Balansı](#6-kiçik-düşünmə-hissəsi-brute-force-1000-cəhddəq-və-ux-balansı)

---

## 1. Layihə Haqqında

Bu layihənin əsas məqsədi sadə bir autentifikasiya (giriş) mexanizmində rast gəlinən kritik və orta səviyyəli təhlükəsizlik boşluqlarını müəyyən etmək, onların sistemə təsirini (risk dərəcəsini) düzgün qiymətləndirmək və praktiki kod düzəlişləri ilə təhlükəsiz memarlıq qurmaqdır.

Müqayisənin aydın görünməsi üçün layihə **iki ayrı versiyada** tərtib edilmişdir:

```text
login-security-review/
├── vulnerable_app/          # Bilərəkdən zəifliklərlə yazılmış minimal login sistemi (Port 5000)
│   ├── init_db.py           # Açıq (plaintext) şifrələrlə SQLite bazası yaradır
│   ├── app.py               # Zəif Flask serveri
│   └── templates/           # Zəif HTML şablonları
├── secure_app/              # Bütün zəifliklərin bağlandığı təhlükəsiz versiya (Port 5001)
│   ├── init_db.py           # Salted scrypt hash ilə SQLite bazası yaradır
│   ├── app.py               # Qorunan Flask serveri (SQLi, Hash, Rate Limit, XSS, CSRF, Headers)
│   └── templates/           # Təhlükəsiz HTML şablonları
├── screenshots/             # Lokal testlər zamanı çəkilmiş sübut görüntüləri
├── requirements.txt         # Asılılıqlar (Flask, Werkzeug)
└── README.md                # Təhlükəsizlik analizi hesabatı
```

---

## 2. Test Mühiti və Quraşdırılma

### İstifadə olunan texnologiyalar
- **Backend:** Python 3 + Flask
- **Verilənlər bazası:** SQLite (`sqlite3`)
- **Frontend:** HTML5 / CSS3 (Jinja2 şablon mühərriki)
- **Analiz və Yoxlama:** Browser DevTools, HTTP başlıq/sessiya analizi və lokal test sorğuları (`127.0.0.1`)

### Lokal mühitdə işə salma qaydası

1. Repozitoriyanı klonlayın və asılılıqları quraşdırın:
   ```bash
   git clone https://github.com/Whoemil12/login-security-review.git
   cd login-security-review
   pip install -r requirements.txt
   ```

2. **Zəif versiyanı (`vulnerable_app`)** işə salmaq üçün:
   ```bash
   cd vulnerable_app
   python init_db.py
   python app.py
   # Brauzerdə açın: http://127.0.0.1:5000
   ```

3. **Düzəldilmiş təhlükəsiz versiyanı (`secure_app`)** işə salmaq üçün:
   ```bash
   cd secure_app
   python init_db.py
   python app.py
   # Brauzerdə açın: http://127.0.0.1:5001
   ```

**Test hesabları (hər iki versiya üçün):**
- `admin` / `AdminSecret2026!` *(Administrator)*
- `elvin` / `elvin12345` *(Employee)*

---

## 3. Tapılan Zəifliklər və Risk Səviyyələri

Lokal analiz zamanı zəif login sistemində **5 əsas təhlükəsizlik zəifliyi** müəyyən edilmişdir:

| # | Zəiflik | OWASP Kateqoriyası | Risk Səviyyəsi | Qısa Təsir (Impact) |
| :-: | :--- | :--- | :---: | :--- |
| **1** | **SQL Injection (SQLi)** | A03: Injection | **Critical** | Şifrəni bilmədən istənilən hesaba (`admin`) tam giriş əldə edilir. |
| **2** | **Şifrələrin açıq (hash-siz) saxlanması** | A02: Cryptographic Failures | **High** | Verilənlər bazası sızdıqda bütün istifadəçi şifrələri dərhal ələ keçir. |
| **3** | **Brute-Force qorunmasının olmaması** | A07: Auth Failures | **High** | Avtomatlaşdırılmış şəkildə limitsiz şifrə yoxlanılmasına imkan verir. |
| **4** | **Reflected XSS və Username Enumeration** | A03: Injection | **Medium** | Xəta mesajında təmizlənməmiş HTML/JS işə düşür, sessiya oğurlana bilir. |
| **5** | **Zəif Sessiya/Cookie, CSRF və HTTPS/Header çatışmazlığı** | A05: Security Misconfiguration | **Medium** | `HttpOnly`/`SameSite`/`Secure` və CSRF yoxluğu sessiya ələ keçirilməsini asanlaşdırır. |

---

## 4. Detallı Analiz və Həll Yolları

### Zəiflik 1: SQL Injection (SQLi)
- **Risk Səviyyəsi:** `Critical`
- **İzahı:** İstifadəçinin daxil etdiyi `username` və `password` dəyərləri heç bir filtrasiya və ya parametrləşdirmə olmadan birbaşa `f-string` vasitəsilə SQL sorğusuna birləşdirilir. Hücumçu istifadəçi adı xanasına `admin' --` daxil etdikdə `--` ifadəsi SQL sorğusunun qalan hissəsini (şifrə yoxlamasını) şərhə çevirərək ləğv edir.

**Zəif kod (`vulnerable_app/app.py`):**
```python
query = (
    f"SELECT id, username, password, role FROM users "
    f"WHERE username = '{username}' AND password = '{password}'"
)
cursor.execute(query)
```

**Sübut (Lokal Test):**
İstifadəçi adına `admin' --` və ixtiyari yanlış şifrə daxil edildikdə sistem şifrəni yoxlamadan birbaşa `Administrator` sessiyası açır:

![SQLi Input](screenshots/02_vulnerable_sqli_input.png)
![SQLi Bypass Dashboard](screenshots/03_vulnerable_sqli_bypass.png)

**Həlli (`secure_app/app.py`):**
Sorğular **Parameterized Query (Prepared Statement)** vasitəsilə `?` placeholder-i ilə icra olunur. Bu zaman verilənlər bazası daxil edilən dəyəri icra olunan SQL kodu kimi deyil, yalnız mətn parametri kimi emal edir:
```python
cursor.execute(
    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
    (username,),
)
user = cursor.fetchone()
```

---

### Zəiflik 2: Şifrələrin Açıq (Plaintext / Hash-siz) Saxlanması
- **Risk Səviyyəsi:** `High`
- **İzahı:** `users.db` verilənlər bazasında şifrələr heç bir kriptoqrafik hash funksiyasından keçirilmədən birbaşa açıq mətn (`AdminSecret2026!`, `elvin12345`) şəklində saxlanılır. Hər hansı SQL Injection, backup sızması və ya fayl oxuma zəifliyi baş verdikdə bütün şifrələr dərhal oxunur.

**Zəif kod (`vulnerable_app/init_db.py`):**
```python
sample_users = [
    ("admin", "AdminSecret2026!", "Administrator"),
    ("elvin", "elvin12345", "Employee"),
]
```
*Bazada görünüşü:* `(1, 'admin', 'AdminSecret2026!', 'Administrator')`

**Həlli (`secure_app/init_db.py` və `secure_app/app.py`):**
Şifrələr bazaya yazılmazdan əvvəl `werkzeug.security.generate_password_hash` vasitəsilə avtomatik təsadüfi **salt (duz)** əlavə edilərək yaddaş-intensiv **`scrypt`** alqoritmi ilə hash-lənir (`bcrypt` və ya `Argon2` də eyni məqsədlə tövsiyə olunur). Giriş zamanı isə `check_password_hash()` funksiyası istifadə edilir:
```python
# Bazaya yazılarkən (init_db.py):
sample_users = [
    ("admin", generate_password_hash("AdminSecret2026!"), "Administrator"),
    ("elvin", generate_password_hash("elvin12345"), "Employee"),
]
# Bazada saxlanılan format: scrypt:32768:8:1$lo74R8GH0GeannXT$9b84ec47062c...

# Girişdə yoxlanılarkən (app.py):
if user is not None:
    password_ok = check_password_hash(user["password_hash"], password)
else:
    # Timing attack ilə hesab adının təxmin edilməməsi üçün saxta hash yoxlaması
    check_password_hash(DUMMY_PASSWORD_HASH, password)
    password_ok = False
```

---

### Zəiflik 3: Brute-Force Qorunmasının Olmaması (No Rate Limiting)
- **Risk Səviyyəsi:** `High`
- **İzahı:** Zəif versiyada `/login` ünvanına göndərilən uğursuz `POST` sorğularının sayına və tezliyinə heç bir məhdudiyyət qoyulmayıb. Lokal sınaqda ard-arda göndərilən 20 uğursuz şifrə cəhdinin hamısı maneəsiz `HTTP 200` cavabı qaytarmışdır.

**Həlli (`secure_app/app.py`):**
IP ünvanı üzrə sürüşən zaman pəncərəsi (**Sliding-Window Rate Limiting**) tətbiq edildi: eyni IP-dən 60 saniyə ərzində maksimum **5 uğursuz cəhdə** icazə verilir. 6-cı cəhddə server `HTTP 429 Too Many Requests` və `Retry-After` başlığı qaytarır:
```python
RATE_LIMIT_WINDOW_SECONDS = 60
MAX_FAILED_ATTEMPTS_PER_IP = 5

is_limited, retry_after = check_rate_limit(client_ip)
if is_limited:
    response.status_code = 429
    response.headers["Retry-After"] = str(retry_after)
    return response
```

---

### Zəiflik 4: Reflected XSS və İstifadəçi Adı Sızması (Username Enumeration)
- **Risk Səviyyəsi:** `Medium`
- **İzahı:** Uğursuz giriş zamanı istifadəçinin yazdığı `username` dəyəri birbaşa xəta mesajına daxil edilir və `login.html` şablonunda `{{ error | safe }}` filtri ilə HTML auto-escaping söndürülərək ekrana verilir. Nəticədə daxil edilən HTML/JavaScript teqləri brauzer tərəfindən icra olunur.

**Zəif kod (`vulnerable_app/templates/login.html`):**
```html
<div class="error-box">{{ error | safe }}</div>
```

**Sübut (Lokal Test):**
İstifadəçi adı xanasına `<u><b>RenderTest</b></u>` yazıldıqda xəta qutusunda teqlər təmizlənmir və HTML kimi emal olunur:

![Reflected HTML/XSS](screenshots/04_vulnerable_xss_html_injection.png)

**Həlli (`secure_app/app.py` və `secure_app/templates/login.html`):**
1. Şablondan `| safe` filtri silindi (Jinja2 bütün xüsusi simvolları avtomatik escape edir).
2. İstifadəçi daxiletməsi xəta mesajında geri qaytarılmır — vahid `"İstifadəçi adı və ya şifrə yanlışdır."` mesajı göstərilir.
3. Əlavə müdafiə qatı kimi `Content-Security-Policy` başlığı əlavə edildi.
```html
<div class="error-box">{{ error }}</div>
```

---

### Zəiflik 5: Zəif Sessiya/Cookie Konfiqurasiyası, CSRF və Təhlükəsizlik Başlıqlarının (HTTPS) Olmaması
- **Risk Səviyyəsi:** `Medium`
- **İzahı:**
  - `app.secret_key = "12345"` kimi proqnozlaşdırılan açar sessiya cookie-lərinin saxtalaşdırılmasına (session forgery) şərait yaradır.
  - `SESSION_COOKIE_HTTPONLY = False` olduğu üçün XSS zəifliyi zamanı `document.cookie` vasitəsilə sessiya oğurlana bilir.
  - Formada CSRF token yoxdur və HTTP cavablarında təhlükəsizlik başlıqları (`CSP`, `X-Frame-Options`, `HSTS`) çatışmır; şifrələrin açıq HTTP üzərindən ötürülməsi şəbəkə dinlənməsi (MITM) riski yaradır.

**Həlli (`secure_app/app.py`):**
```python
# 1. Güclü kriptoqrafik açar
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# 2. Qorunan Cookie bayraqları
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_HTTPS") == "1"  # Production HTTPS üçün True

# 3. Hər POST sorğusunda kriptoqrafik CSRF token yoxlaması (əks halda HTTP 403)
verify_csrf_token()

# 4. Uğurlu girişdə Session Fixation qarşısını almaq üçün sessiyanın yenilənməsi
session.clear()

# 5. Təhlükəsizlik başlıqları və HTTPS məcburiyyəti (HSTS)
response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
response.headers["X-Frame-Options"] = "DENY"
response.headers["X-Content-Type-Options"] = "nosniff"
response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
```

---

## 5. Düzəldilmiş Versiyanın Yoxlanılması

Bütün düzəlişlər tətbiq edildikdən sonra `secure_app` (`http://127.0.0.1:5001`) üzərində təkrar sınaqlar aparılmışdır:

1. **Düzgün məlumatlarla təhlükəsiz giriş (`HttpOnly` + `SameSite=Lax` + `CSRF` aktiv):**
   ![Secure Valid Login](screenshots/05_secure_valid_login.png)

2. **SQL Injection (`admin' --`) cəhdinin tam bloklanması (`HTTP 401`):**
   ![Secure SQLi Blocked](screenshots/06_secure_sqli_blocked.png)

3. **Ardıcıl uğursuz şifrə cəhdlərində Rate Limiter-in işə düşməsi (`HTTP 429`):**
   ![Secure Rate Limited](screenshots/07_secure_rate_limited.png)

---

## 6. Kiçik Düşünmə Hissəsi: Brute-Force (1000 cəhd/dəq) və UX Balansı

> **Sual:** *Hücumçu eyni hesaba dəqiqədə 1000 dəfə şifrə yoxlayırsa, bunun qarşısını necə alardınız? İstifadəçi təcrübəsini (UX) pozmadan necə qoruyardınız?*

### Niyə sadəcə "hesabı bloklamaq" (Hard Account Lockout) düzgün həll deyil?
Əgər sistem *"5 uğursuz cəhddən sonra hesabı 30 dəqiqəlik bağla"* qaydası ilə işləsə, hücumçu qəsdən real istifadəçilərin (məsələn, `admin` və ya müştərilərin) adlarını yazaraq onların hesablarını kütləvi şəkildə kilidləyə bilər (**Account Lockout Denial-of-Service**). Bu zaman həqiqi istifadəçi öz düzgün şifrəsi ilə belə sistemə daxil ola bilmir və **istifadəçi təcrübəsi (UX) ciddi şəkildə pozulur**.

### İstifadəçi təcrübəsini pozmadan çoxqatlı (Layered) müdafiə strategiyam:

1. **IP və Şəbəkə əsaslı Rate Limiting (İlk sədd):**
   - Dəqiqədə 1000 sorğu insan davranışı deyil, avtomatlaşdırılmış bot trafikidir. Hesabın özünü kilidləmək əvəzinə, **eyni IP-dən** dəqiqədə maksimum 5–10 giriş cəhdinə icazə verilir (`HTTP 429`). Beləliklə, hücumçunun IP-si bloklandığı halda, real istifadəçi öz ev/ofis şəbəkəsindən maneəsiz daxil olur.
2. **Artan Gecikmə — Progressive Delay (Exponential Backoff):**
   - Eyni `(IP + hesab)` cütü üzrə ardıcıl səhvlərdə cavab müddəti tədricən artırılır (`1 san -> 2 san -> 4 san -> 8 san`). Şifrəsini təsadüfən 1–2 dəfə səhv yazan normal istifadəçi heç bir narahatlıq hiss etmir, lakin botun dəqiqədə 1000 şifrə yoxlaması riyazi olaraq mümkünsüzləşir.
3. **Risk-əsaslı (Adaptive) CAPTCHA və MFA:**
   - CAPTCHA hər girişdə göstərilib istifadəçini yormur; yalnız şübhəli sürət, yeni/naməlum IP və ya 3+ uğursuz cəhd qeydə alındıqda aktivləşir (məsələn, görünməz *Cloudflare Turnstile*).
   - Hesab üzərində yüksək həcmli bot hücumu (məsələn, fərqli IP-lərdən *distributed brute-force*) müşahidə edilərsə, **tanınan cihazlardan (trusted device cookie/token)** gələn real istifadəçilər normal daxil olur, yalnız **tanınmayan yeni cihazlardan** gələn girişlərdə əlavə təsdiq (2FA / e-poçt kodu) tələb olunur.
4. **Yavaş Kriptoqrafik Hash (`scrypt` / `Argon2id`) və Xəbərdarlıq:**
   - Hər şifrə yoxlamasının ~100–200 ms CPU/RAM sərf etməsi həm kütləvi yoxlamanı yavaşladır, həm də hesab sahibinə *"Hesabınıza şübhəli giriş cəhdləri qeydə alındı"* bildirişi göndərilərək təhlükəsizlik şəffaflığı təmin edilir.
