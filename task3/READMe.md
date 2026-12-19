# Phishing & Suspicious Email Detector

A Python tool that scans emails for common phishing indicators—including urgency cues, credential/OTP harvesting, risky attachment references, and malicious links (shortened URLs, raw IP addresses, and brand typosquatting)—and assigns a **Low**, **Medium**, or **High** risk rating.

## Detection & Scoring Rules
* **Urgent Language (`+2` points):** Flags phrases such as `"immediately"`, `"account suspended"`, `"urgent"`, and `"final warning"`.
* **Credential / Financial Requests (`+3` points):** Flags requests for `"password"`, `"otp"`, `"bank details"`, or `"pin"`.
* **Attachment References (`+2` points):** Flags mentions of `"attached"`, `"attachment"`, `.zip`, or `.exe`.
* **Link Analysis (Regex Extraction):**
  * **Shortened URLs (`+2` points):** Detects `bit.ly`, `tinyurl.com`, `t.co`, etc.
  * **Raw IP Addresses (`+3` points):** Detects links pointing directly to IPv4 addresses (e.g., `http://192.168.45...`).
  * **Brand Imitation (`+3` points):** Detects lookalike domains such as `paypa1.com` or `micros0ft-security.example.net`.

### Risk Thresholds
* **Low:** `0–1` points
* **Medium:** `2–4` points
* **High:** `5+` points

## How to Run
```bash
python phishing_detector.py
```

## Results Table (10 Synthetic Emails)

| Email ID | Expected | Predicted | Score | Reasons Flagged |
| :---: | :---: | :---: | :---: | :--- |
| 1 | Low | **Low** | 0 | None |
| 2 | Low | **Low** | 0 | None |
| 3 | Low | **Low** | 0 | None |
| 4 | Low | **Low** | 0 | None |
| 5 | Low | **Low** | 0 | None |
| 6 | High | **High** | 8 | Urgent language (`immediately`, `account suspended`), requests `password`/`otp`, imitates brand (`paypa1.com`) |
| 7 | High | **High** | 8 | Urgent language (`action required`), requests `bank details`/`pin`, raw IP URL (`http://192.168.45`) |
| 8 | High | **High** | 7 | Urgent language (`immediately`, `urgent`), requests `password`/`otp`, shortened URL (`bit.ly`) |
| 9 | High | **High** | 10 | Urgent language (`right away`), requests `password`, attachment (`attached`, `.zip`), imitates brand (`micros0ft`) |
| 10 | High | **High** | 9 | Urgent language (`immediately`, `final warning`), requests `otp`/`bank details`, attachment (`.exe`), shortened URL (`tinyurl.com`) |

## False Alarm / Miss Analysis
* **Potential False Alarm Example:** If an IT administrator sends a legitimate security notice saying *"Please reset your password immediately after our server maintenance"*, the rule-based detector scores `+2` (urgent word `"immediately"`) and `+3` (keyword `"password"`), labeling a legitimate internal reminder as **High** risk because simple keyword matching cannot distinguish between an official corporate domain and an external attacker without sender domain authentication (SPF/DKIM).
