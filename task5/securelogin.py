import datetime
import getpass
import hashlib
import hmac
import json
import os
import time

USERS_FILE = "users.json"
LOG_FILE = "login_attempts.log"
MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 300  # 5 minutes
ITERATIONS = 600_000

GENERIC_ERROR = "Invalid username or password."


def hash_password(password: str, salt: bytes = None) -> tuple[str, str]:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return salt.hex(), dk.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Verify password using constant-time hmac.compare_digest."""
    salt = bytes.fromhex(salt_hex)
    _, computed_hash_hex = hash_password(password, salt)
    return hmac.compare_digest(computed_hash_hex, expected_hash_hex)


def load_users() -> dict:
    """Load users from disk or initialize a default demo account with salted hash."""
    if not os.path.exists(USERS_FILE):
        salt_hex, hash_hex = hash_password("SecurePass#2026")
        default_users = {
            "analyst1": {
                "salt": salt_hex,
                "password_hash": hash_hex,
                "failed_attempts": 0,
                "lock_until": 0.0
            }
        }
        save_users(default_users)
        return default_users

    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users: dict) -> None:
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def log_attempt(username: str, status: str) -> None:
    """Append timestamped login attempt to login_attempts.log."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] username={username} status={status}\n")


def register_user(users: dict) -> None:
    username = input("Choose a new username: ").strip()
    if not username:
        print("Username cannot be empty.")
        return
    if username in users:
        print("Username already exists.")
        return

    password = getpass.getpass("Choose a password (hidden): ")
    if not password:
        print("Password cannot be empty.")
        return

    salt_hex, hash_hex = hash_password(password)
    users[username] = {
        "salt": salt_hex,
        "password_hash": hash_hex,
        "failed_attempts": 0,
        "lock_until": 0.0
    }
    save_users(users)
    print(f"User '{username}' registered with a salted PBKDF2-SHA256 hash.")


def login_user(users: dict) -> None:
    username = input("Username: ").strip()
    password = getpass.getpass("Password (hidden): ")
    now = time.time()

    # Unknown username: verify against a dummy hash to match timing and show identical error
    if username not in users:
        dummy_salt, dummy_hash = hash_password("dummy_password")
        verify_password(password, dummy_salt, dummy_hash)
        log_attempt(username, "FAILURE")
        print(GENERIC_ERROR)
        return

    user = users[username]

    # Check if account is currently locked
    if now < user["lock_until"]:
        remaining = int(user["lock_until"] - now)
        mins, secs = divmod(remaining, 60)
        log_attempt(username, "FAILURE (LOCKED)")
        print(f"Account is locked due to multiple failed attempts. Try again in {mins}m {secs}s.")
        return

    # If lock expired previously, reset lock timestamp
    if user["lock_until"] != 0.0 and now >= user["lock_until"]:
        user["lock_until"] = 0.0
        user["failed_attempts"] = 0

    # Verify salted password hash
    if verify_password(password, user["salt"], user["password_hash"]):
        user["failed_attempts"] = 0
        user["lock_until"] = 0.0
        save_users(users)
        log_attempt(username, "SUCCESS")
        print(f"Login successful! Welcome, {username}.")
    else:
        user["failed_attempts"] += 1
        if user["failed_attempts"] >= MAX_ATTEMPTS:
            user["lock_until"] = now + LOCKOUT_SECONDS
            save_users(users)
            log_attempt(username, "FAILURE (ACCOUNT LOCKED)")
            print(f"{GENERIC_ERROR} Account locked for 5 minutes (300 seconds).")
        else:
            save_users(users)
            log_attempt(username, "FAILURE")
            print(GENERIC_ERROR)


def main():
    users = load_users()
    while True:
        print("\n=== Secure Authentication System ===")
        print("1. Login")
        print("2. Register New User")
        print("3. Exit")
        choice = input("Select an option (1-3): ").strip()

        if choice == "1":
            login_user(users)
        elif choice == "2":
            register_user(users)
        elif choice == "3":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()
