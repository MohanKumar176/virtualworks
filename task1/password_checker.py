import getpass
import re

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "password123", "admin", "letmein", "welcome", "iloveyou"
}

def evaluate_password(password: str):
    score = 0
    advice = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        advice.append("Increase password length to at least 12 characters.")
    else:
        advice.append("Password is too short; use at least 12 characters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        advice.append("Add lowercase letters (a-z).")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        advice.append("Add uppercase letters (A-Z).")

    if re.search(r"\d", password):
        score += 1
    else:
        advice.append("Add numbers (0-9).")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        advice.append("Add special characters (e.g., !, @, #, $, %).")

    if password.lower() in COMMON_PASSWORDS:
        score = 0
        advice.append("Avoid very common passwords (such as 'password123' or 'qwerty').")

    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 1)
        advice.append("Avoid repeating the same character 3 or more times in a row.")

    if score >= 6:
        rating = "Strong"
    elif score >= 4:
        rating = "Medium"
    else:
        rating = "Weak"

    return rating, score, advice

def main():
    print("=== Password Strength Checker ===")
    user_password = getpass.getpass("Enter a password to evaluate (input hidden): ")

    if not user_password:
        print("No password entered.")
        return

    rating, score, advice = evaluate_password(user_password)

    print(f"\nRating: {rating} (Score: {score}/6)")
    if advice:
        print("How to make it stronger:")
        for item in advice:
            print(f" - {item}")
    else:
        print("Excellent! Your password meets all security guidelines.")

if __name__ == "__main__":
    main()
