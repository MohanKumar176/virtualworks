# Mini Vulnerability Scanner

A lightweight Python vulnerability assessment script that scans common network ports for weak configurations, inspects HTTP `Server` banners for exposed/outdated software versions, checks for missing web security headers, and generates a structured vulnerability report (`vulnerability_report.txt`).

> **Authorization Notice:** Run this tool strictly against your own local system (`127.0.0.1`) or explicitly authorized testing targets (`scanme.nmap.org`).

## Key Features
* **Open Port & Weak Configuration Scan:** Checks high-risk ports (Telnet `23`, FTP `21`, HTTP `80`, MySQL `3306`, etc.) and flags insecure protocols.
* **Software Banner Inspection:** Reads the HTTP `Server` header to identify exposed software versions that could indicate outdated packages.
* **Security Header Audit:** Checks for missing hardening headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`).
* **Automated Report Generation:** Outputs findings to both the console and `vulnerability_report.txt`.

## How to Run
```bash
python vuln_scanner.py
```
Enter `127.0.0.1` or `scanme.nmap.org` when prompted.

## Sample Vulnerability Report
```text
====================================================
         MINI VULNERABILITY SCAN REPORT
====================================================
Scan Time   : 2026-12-19 15:55:12
Target Host : scanme.nmap.org (45.33.32.156)

[1] OPEN PORTS & CONFIGURATION FINDINGS
  - Port 22 (SSH): OPEN -> Info - Ensure key-based authentication and disable root login.
  - Port 80 (HTTP): OPEN -> Medium - Unencrypted web traffic; redirect to HTTPS (443).

[2] WEB SERVER & SOFTWARE VERSION CHECK
  - Server Banner: Apache/2.4.7 (Ubuntu)
  - Note: Exposed version numbers can reveal outdated software to attackers.

[3] MISSING HTTP SECURITY HEADERS
  - Missing: Strict-Transport-Security
  - Missing: Content-Security-Policy
  - Missing: X-Frame-Options
  - Missing: X-Content-Type-Options
====================================================
```
