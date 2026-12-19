# Password Strength Checker

A Python command-line utility that securely evaluates password strength using `getpass` and provides specific, actionable security advice without printing or storing the entered password.

## How the Score Works (Max: 6 Points)
* **Length:** `+2` points for 12+ characters, `+1` point for 8–11 characters, `0` points for under 8 characters.
* **Lowercase (`a-z`):** `+1` point.
* **Uppercase (`A-Z`):** `+1` point.
* **Digits (`0-9`):** `+1` point.
* **Special Characters (`!@#$...`):** `+1` point.
* **Penalties:**
  * Common passwords (e.g., `password123`, `qwerty`, `123456`) are automatically reset to `0` points.
  * Repeating the same character 3 or more times in a row (e.g., `aaa`) deducts `1` point.

### Rating Labels
* **Strong:** `6` points
* **Medium:** `4–5` points
* **Weak:** `0–3` points

## How to Run
1. Make sure Python 3 is installed.
2. Run the script in your terminal:
   ```bash
   python password_checker.py
   ```
3. Type a password when prompted (characters remain hidden for security) and press **Enter**.

## Test Results Table

| Test Case | Password Pattern Tested | Score | Rating | Advice Returned |
| :--- | :--- | :---: | :---: | :--- |
| 1 | `password123` | 0/6 | **Weak** | Increase length to 12+, add uppercase, add special characters, avoid common passwords |
| 2 | `abc` | 1/6 | **Weak** | Use at least 12 characters, add uppercase, numbers, and special characters |
| 3 | `MyPass2026` | 4/6 | **Medium** | Increase password length to at least 12 characters, add special characters |
| 4 | `aaaaBBBB1111` | 3/6 | **Weak** | Add special characters, avoid repeating the same character 3+ times |
| 5 | `CyberSec2026` | 5/6 | **Medium** | Add special characters (e.g., !, @, #, $, %) |
| 6 | `Cyb3r!Guard#2026` | 6/6 | **Strong** | Excellent! Your password meets all security guidelines |
