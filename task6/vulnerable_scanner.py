import datetime
import socket
import urllib.request
import urllib.error

COMMON_PORTS = {
    21: ("FTP", "High - Unencrypted file transfer; prefer SFTP."),
    22: ("SSH", "Info - Ensure key-based authentication and disable root login."),
    23: ("Telnet", "Critical - Unencrypted remote access; disable immediately."),
    80: ("HTTP", "Medium - Unencrypted web traffic; redirect to HTTPS (443)."),
    443: ("HTTPS", "Low - Verify TLS 1.2+ and strong cipher suites."),
    3306: ("MySQL", "High - Database port exposed; restrict to localhost/firewall."),
    8000: ("HTTP-Alt", "Low - Development web server detected.")
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options"
]

def scan_ports(host: str, ports: list[int]) -> list[tuple[int, str, str]]:
    findings = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            if s.connect_ex((host, port)) == 0:
                service, note = COMMON_PORTS.get(port, ("Unknown", "Info - Review if this port needs to be exposed."))
                findings.append((port, service, note))
    return findings

def check_web_headers(url: str) -> tuple[str, list[str]]:
    missing_headers = []
    server_banner = "Not disclosed"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MiniVulnScanner/1.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            headers = resp.headers
            server_banner = headers.get("Server", "Not disclosed")
            for h in SECURITY_HEADERS:
                if h not in headers:
                    missing_headers.append(h)
    except urllib.error.URLError as e:
        return f"Unreachable ({e.reason})", []
    return server_banner, missing_headers

def generate_report(host: str, target_ip: str, open_ports: list, server_banner: str, missing_headers: list):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "====================================================",
        "         MINI VULNERABILITY SCAN REPORT",
        "====================================================",
        f"Scan Time   : {timestamp}",
        f"Target Host : {host} ({target_ip})",
        "",
        "[1] OPEN PORTS & CONFIGURATION FINDINGS"
    ]
    if open_ports:
        for port, service, note in open_ports:
            lines.append(f"  - Port {port} ({service}): OPEN -> {note}")
    else:
        lines.append("  - No common open ports detected in scanned range.")

    lines.extend([
        "",
        "[2] WEB SERVER & SOFTWARE VERSION CHECK",
        f"  - Server Banner: {server_banner}",
        "  - Note: Exposed version numbers can reveal outdated software to attackers.",
        "",
        "[3] MISSING HTTP SECURITY HEADERS"
    ])
    if missing_headers:
        for h in missing_headers:
            lines.append(f"  - Missing: {h}")
    else:
        lines.append("  - All checked security headers present (or web service unreachable).")

    lines.append("====================================================")
    report_text = "\n".join(lines)
    print("\n" + report_text)

    with open("vulnerability_report.txt", "w", encoding="utf-8") as f:
        f.write(report_text + "\n")
    print("\nSaved full report to 'vulnerability_report.txt'.")

def main():
    print("=== Mini Network & Web Vulnerability Scanner ===")
    print("Disclaimer: Only scan hosts you own (e.g., 127.0.0.1) or have authorization to test (e.g., scanme.nmap.org).\n")

    host = input("Enter target host (e.g., 127.0.0.1 or scanme.nmap.org): ").strip()
    if not host:
        print("Error: Target host cannot be empty.")
        return

    try:
        target_ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"Error: Could not resolve host '{host}'.")
        return

    ports_to_check = list(COMMON_PORTS.keys())
    open_ports = scan_ports(target_ip, ports_to_check)
    server_banner, missing_headers = check_web_headers(f"http://{host}")
    generate_report(host, target_ip, open_ports, server_banner, missing_headers)

if __name__ == "__main__":
    main()
