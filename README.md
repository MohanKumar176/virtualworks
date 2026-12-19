# TCP Port Status Checker

A Python command-line utility built with the standard `socket` module to check whether TCP ports are **Open** or **Closed** on authorized hosts.

> **Authorization & Legal Notice:** This tool may **only** be used on systems you own (such as `127.0.0.1`) or targets that explicitly allow authorized testing (such as `scanme.nmap.org`). Unauthorized port scanning of third-party networks is strictly prohibited.

## Common Ports Reference
* **Port 22 (SSH):** Used for secure, encrypted remote shell login and file transfers (SFTP/SCP).
* **Port 80 (HTTP):** Used for standard, unencrypted web traffic between browsers and web servers.
* **Port 443 (HTTPS):** Used for encrypted web traffic secured via TLS/SSL.

## How to Run
1. Ensure Python 3 is installed.
2. Start a temporary local web server in one terminal window to test port `8000`:
   ```bash
   python -m http.server 8000
   ```
3. In another terminal window, run the port scanner:
   ```bash
   python port_scanner.py
   ```
4. Enter `127.0.0.1` as the host and `8000` (or a range like `20-25`) when prompted.

## Sample Output

### 1. While Local HTTP Server Is Running on Port 8000
```text
=== TCP Port Status Checker ===
Note: Only scan systems you own (e.g., 127.0.0.1) or have explicit permission to test (e.g., scanme.nmap.org).

Enter target host (e.g., 127.0.0.1 or scanme.nmap.org): 127.0.0.1
Enter a single port (e.g., 8000) or small range (e.g., 20-25, max 100 ports): 8000

Scanning 127.0.0.1 (127.0.0.1)...

Port 8000: Open
```

### 2. After Stopping the Local HTTP Server
```text
Enter target host (e.g., 127.0.0.1 or scanme.nmap.org): 127.0.0.1
Enter a single port (e.g., 8000) or small range (e.g., 20-25, max 100 ports): 8000

Scanning 127.0.0.1 (127.0.0.1)...

Port 8000: Closed
```

### 3. Invalid / Unresolvable Host Name Handling
```text
Enter target host (e.g., 127.0.0.1 or scanme.nmap.org): invalid.host.example
Enter a single port (e.g., 8000) or small range (e.g., 20-25, max 100 ports): 80
Error: Host name 'invalid.host.example' could not be resolved. Please check the spelling or network connection.
```
