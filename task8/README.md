# Secure Login Web Application

A Python Flask web application implementing secure user registration, **bcrypt** salted password hashing, parameterized SQL queries against SQL injection, session management with logout, and Two-Factor Authentication (2FA).

## Security Features Implemented
* **Salted Password Hashing (`bcrypt`):** Hashes all user passwords with `bcrypt.gensalt(rounds=12)` before storing them in SQLite.
* **Input Validation & SQL Injection Prevention:** Enforces strict alphanumeric regex validation (`^[A-Za-z0-9_]{3,20}$`) on usernames and uses parameterized queries (`?` placeholders) for all database operations.
* **Two-Factor Authentication (2FA):** Generates a cryptographically random 6-digit one-time passcode (`secrets.randbelow`) after password verification and validates it in constant time (`secrets.compare_digest`).
* **Session Management & Logout:** Uses signed Flask sessions and clears all session keys (`session.clear()`) upon logout.

## How to Run
```bash
pip install flask bcrypt
python app.py
```
Open `http://127.0.0.1:5000` in your browser to register, log in, complete the 2FA prompt, and test logout.
