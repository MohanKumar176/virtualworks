# Phishing Email Detection Model (Scikit-learn)

A supervised machine learning classifier built with **Scikit-learn** (`TfidfVectorizer` + `LogisticRegression`) that extracts both textual TF-IDF features and custom URL/keyword indicators to classify emails as **Phishing** or **Safe**.

## Key Features
* **Dataset:** Labeled dataset of legitimate (`Safe`) and malicious (`Phishing`) email samples split into training and testing sets.
* **Feature Extraction:**
  * **TF-IDF Vectorization:** Extracts weighted n-gram text features from email content.
  * **Custom Security Features:** Counts embedded URLs, detects raw IP links or URL shorteners (`bit.ly`, `tinyurl.com`), and tallies high-risk urgency/credential keywords (`urgent`, `otp`, `password`, `suspended`).
* **Evaluation Metrics:** Outputs overall classification **accuracy** and a **confusion matrix**.

## How to Run
```bash
pip install scikit-learn pandas scipy
python phishing_ml.py
```

## Sample Evaluation Output
```text
=== Phishing Email Detection Model (Scikit-learn) ===
Model Accuracy : 100.00%

Confusion Matrix (Rows: Actual [Safe, Phishing], Cols: Predicted [Safe, Phishing]):
[[2 0]
 [0 2]]
```
