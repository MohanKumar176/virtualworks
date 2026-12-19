import os
import re
import secrets
import sqlite3
import bcrypt
from flask import Flask, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
DB_PATH = "secure_users.db"

HTML_TEMPLATE = """
<!doctype html>
<html>
<head><title>Secure Login Web App</title></head>
<body style="font-family: Arial, sans-serif; max-width: 480px; margin: 40px auto;">
  <h2>Secure Login System</h2>
  {% if message %}<p style="color: darkblue;"><strong>{{ message }}</strong></p>{% endif %}

  {% if session.get('user') %}
    <p>Welcome, <strong>{{ session['user'] }}</strong>! Your session is authenticated (2FA Verified).</p>
    <form method="post" action="/logout"><button type="submit">Logout</button></form>
  {% elif session.get('pending_2fa_user') %}
    <p>Enter your 6-digit 2FA verification code (Demo OTP shown in server console):</p>
    <form method="post" action="/verify-2fa">
      <input type="text" name="otp" placeholder="6-digit OTP" required><br><br>
      <button type="submit">Verify 2FA</button>
    </form>
  {% else %}
    <h3>Login</h3>
    <form method="post" action="/login">
      <input type="text" name="username" placeholder="Username" required><br><br>
      <input type="password" name="password" placeholder="Password" required><br><br>
      <button type="submit">Login</button>
    </form>
    <hr>
    <h3>Register</h3>
    <form method="post" action="/register">
      <input type="text" name="username" placeholder="New Username (alphanumeric)" required><br><br>
      <input type="password" name="password" placeholder="Strong Password (8+ chars)" required><br><br>
      <button type="submit">Register</button>
    </form>
  {% endif %}
</body>
</html>
"""

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash BLOB NOT NULL
            )
        """)

def is_valid_username(username: str) -> bool:
    return bool(re.match(r"^[A-Za-z0-9_]{3,20}$", username))

@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE, message=request.args.get("msg"))

@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not is_valid_username(username) or len(password) < 8:
        return redirect(url_for("index", msg="Invalid input: Username must be 3-20 alphanumeric chars and password 8+ chars."))

    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    try:
        # Parameterized SQL query prevents SQL injection
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, hashed))
    except sqlite3.IntegrityError:
        return redirect(url_for("index", msg="Username already taken."))

    return redirect(url_for("index", msg="Registration successful! Please log in."))

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not is_valid_username(username):
        return redirect(url_for("index", msg="Invalid username or password."))

    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()

    if row and bcrypt.checkpw(password.encode("utf-8"), row[0]):
        otp = f"{secrets.randbelow(1000000):06d}"
        session["pending_2fa_user"] = username
        session["pending_2fa_otp"] = otp
        print(f"[2FA DEMO OTP for {username}]: {otp}")
        return redirect(url_for("index", msg="Password verified. Enter 6-digit 2FA code."))

    return redirect(url_for("index", msg="Invalid username or password."))

@app.route("/verify-2fa", methods=["POST"])
def verify_2fa():
    entered_otp = request.form.get("otp", "").strip()
    expected_otp = session.get("pending_2fa_otp")
    pending_user = session.get("pending_2fa_user")

    if pending_user and expected_otp and secrets.compare_digest(entered_otp, expected_otp):
        session.pop("pending_2fa_otp", None)
        session.pop("pending_2fa_user", None)
        session["user"] = pending_user
        return redirect(url_for("index", msg="2FA verified! Logged in securely."))

    return redirect(url_for("index", msg="Invalid 2FA code."))

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index", msg="You have been securely logged out."))

if __name__ == "__main__":
    init_db()
    app.run(debug=False)
