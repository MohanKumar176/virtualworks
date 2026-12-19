import socket

COMMON_PORTS = {
    22: "SSH (Secure Shell - remote encrypted login)",
    80: "HTTP (Unencrypted web traffic)",
    443: "HTTPS (Encrypted web traffic over TLS/SSL)"
}

def parse_ports(port_input: str):
    port_input = port_input.strip()
    if "-" in port_input:
        parts = port_input.split("-")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ValueError("Invalid port range format. Use start-end (e.g., 20-25).")
        start, end = int(parts[0]), int(parts[1])
        if start < 1 or end > 65535 or start > end:
            raise ValueError("Port numbers must be between 1 and 65535, with start <= end.")
        if (end - start + 1) > 100:
            raise ValueError("Please scan at most 100 ports at a time.")
        return list(range(start, end + 1))
    else:
        if not port_input.isdigit():
            raise ValueError("Invalid port number.")
        port = int(port_input)
        if port < 1 or port > 65535:
            raise ValueError("Port number must be between 1 and 65535.")
        return [port]

def scan_port(host: str, port: int) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        result = sock.connect_ex((host, port))
        return "Open" if result == 0 else "Closed"

def main():
    print("=== TCP Port Status Checker ===")
    print("Note: Only scan systems you own (e.g., 127.0.0.1) or have explicit permission to test (e.g., scanme.nmap.org).\n")

    host = input("Enter target host (e.g., 127.0.0.1 or scanme.nmap.org): ").strip()
    if not host:
        print("Error: Host cannot be empty.")
        return

    port_str = input("Enter a single port (e.g., 8000) or small range (e.g., 20-25, max 100 ports): ")
    try:
        ports = parse_ports(port_str)
    except ValueError as err:
        print(f"Input Error: {err}")
        return

    try:
        target_ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"Error: Host name '{host}' could not be resolved. Please check the spelling or network connection.")
        return

    print(f"\nScanning {host} ({target_ip})...\n")
    for port in ports:
        status = scan_port(target_ip, port)
        note = f" -> Common Service: {COMMON_PORTS[port]}" if port in COMMON_PORTS else ""
        print(f"Port {port}: {status}{note}")

    print("\n--- Quick Reference: Common Ports ---")
    for p, desc in COMMON_PORTS.items():
        print(f"Port {p}: {desc}")

if __name__ == "__main__":
    main()
