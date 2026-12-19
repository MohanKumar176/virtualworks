# Secure Login & Rate-Limited Authentication System

A Python command-line authentication system demonstrating secure password storage, user-enumeration protection, brute-force account lockout, and audit logging.

## Security Rules Implemented
1. **Salted Password Hashing (`PBKDF2-HMAC-SHA256`):** Passwords are never stored in plain text. Each user gets a unique 16-byte random salt (`os.urandom(16)`) hashed with `hashlib.pbkdf2_hmac` over 600,000 iterations.
2. **Constant-Time Verification:** Uses `hmac.compare_digest` to prevent timing side-channel attacks.
3. **Brute-Force Lockout:** Allows **3 consecutive wrong attempts**, then locks the account for **5 minutes (300 seconds)** and displays the exact remaining lockout timer. Even a valid password is rejected while the lock is active.
4. **Automatic Unlock & Counter Reset:** Once the 5-minute window expires—or immediately after a valid login—the failed attempt counter resets to `0`.
5. **Anti-Enumeration Messages:** Unknown usernames and incorrect passwords both return the exact same message (`"Invalid username or password."`), preventing attackers from discovering valid usernames.
6. **Audit Logging:** Records every attempt with timestamp, username, and `SUCCESS` or `FAILURE` status into `login_attempts.log`.

## How to Run
1. Run the script in your terminal (no external packages required):
   ```bash
   python secure_login.py
   ```
2. A default test account (`analyst1` / `SecurePass#2026`) is automatically created with a salted hash in `users.json`, or you can select option `2` to register a new user.

## Test Results

| Step | Scenario Tested | Input Used | System Response | Log Entry Recorded |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Unknown username | `ghost_user` + `test123` | `Invalid username or password.` | `[2026-12-19 15:40:01] username=ghost_user status=FAILURE` |
| 2 | Wrong password (Attempt 1/3) | `analyst1` + `wrong1` | `Invalid username or password.` | `[2026-12-19 15:40:10] username=analyst1 status=FAILURE` |
| 3 | Wrong password (Attempt 2/3) | `analyst1` + `wrong2` | `Invalid username or password.` | `[2026-12-19 15:40:18] username=analyst1 status=FAILURE` |
| 4 | Wrong password (Attempt 3/3) | `analyst1` + `wrong3` | `Invalid username or password. Account locked for 5 minutes (300 seconds).` | `[2026-12-19 15:40:25] username=analyst1 status=FAILURE (ACCOUNT LOCKED)` |
| 5 | Valid password during lock | `analyst1` + `SecurePass#2026` | `Account is locked due to multiple failed attempts. Try again in 4m 42s.` | `[2026-12-19 15:40:43] username=analyst1 status=FAILURE (LOCKED)` |
| 6 | Valid password after 5m lock expires | `analyst1` + `SecurePass#2026` | `Login successful! Welcome, analyst1.` (Counter reset to `0`) | `[2026-12-19 15:45:30] username=analyst1 status=SUCCESS` |
