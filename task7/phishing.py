import re
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split
from scipy.sparse import hstack, csr_matrix

DATA = [
    ("Team meeting tomorrow at 10 AM via https://example.org", "Safe"),
    ("Monthly library newsletter and weekend reading events", "Safe"),
    ("Your order #4091 has shipped. Track at https://example.com", "Safe"),
    ("Office closed this Friday for scheduled building maintenance", "Safe"),
    ("Pull request #14 merged cleanly on GitHub repository", "Safe"),
    ("Please review the attached project timeline before Monday", "Safe"),
    ("Lunch menu updated for the campus cafeteria this week", "Safe"),
    ("Reminder: Submit your lab assignment on the college portal", "Safe"),
    ("URGENT: Account suspended! Verify password and OTP at http://paypa1.com", "Phishing"),
    ("Action required: Update bank details immediately at http://192.168.1", "Phishing"),
    ("Congratulations! Claim your prize now at https://bit.ly", "Phishing"),
    ("Security alert: Confirm your password right away via http://micros0ft-auth.net", "Phishing"),
    ("Final warning: Tax refund expires today, submit OTP at https://tinyurl.com", "Phishing"),
    ("Unusual sign-in detected! Reset password immediately or face account closure", "Phishing"),
    ("Verify your bank PIN and OTP immediately at http://10.0.0", "Phishing"),
    ("Urgent invoice overdue! Open link http://example.com to pay now", "Phishing"),
]

URGENT_KEYWORDS = ("urgent", "immediately", "suspended", "otp", "password", "bank", "verify", "warning")

def extract_custom_features(texts: list[str]):
    features = []
    for text in texts:
        lower = text.lower()
        urls = re.findall(r"https?://[^\s]+", lower)
        url_count = len(urls)
        has_ip_or_shortener = int(any(
            re.search(r"\d{1,3}(\.\d{1,3}){3}", u) or "bit.ly" in u or "tinyurl.com" in u
            for u in urls
        ))
        keyword_hits = sum(1 for kw in URGENT_KEYWORDS if kw in lower)
        features.append([url_count, has_ip_or_shortener, keyword_hits])
    return csr_matrix(features)

def main():
    df = pd.DataFrame(DATA, columns=["email_text", "label"])
    X_train_text, X_test_text, y_train, y_test = train_test_split(
        df["email_text"], df["label"], test_size=0.25, random_state=42, stratify=df["label"]
    )

    vectorizer = TfidfVectorizer(stop_words="english")
    X_train_tfidf = vectorizer.fit_transform(X_train_text)
    X_test_tfidf = vectorizer.transform(X_test_text)

    X_train = hstack([X_train_tfidf, extract_custom_features(X_train_text.tolist())])
    X_test = hstack([X_test_tfidf, extract_custom_features(X_test_text.tolist())])

    model = LogisticRegression()
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    acc = accuracy_score(y_test, predictions)
    cm = confusion_matrix(y_test, predictions, labels=["Safe", "Phishing"])

    print("=== Phishing Email Detection Model (Scikit-learn) ===")
    print(f"Model Accuracy : {acc * 100:.2f}%")
    print("\nConfusion Matrix (Rows: Actual [Safe, Phishing], Cols: Predicted [Safe, Phishing]):")
    print(cm)

if __name__ == "__main__":
    main()
