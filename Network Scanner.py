import socket
import ipaddress
import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor

results = {}

VULNERABILITY_DB = {
    "vsftpd 2.3.4": {
        "cve": "CVE-2011-2523",
        "description": "Backdoor command execution vulnerability"
    },
    "openssh 7.2": {
        "cve": "CVE-2016-0777",
        "description": "OpenSSH information leak vulnerability"
    },
    "apache/2.4.49": {
        "cve": "CVE-2021-41773",
        "description": "Apache path traversal vulnerability"
    }
}

def check_vulnerabilities(banner):

    if not banner:
        return None

    banner = banner.lower()

    for service in VULNERABILITY_DB:
        if service in banner:
            return VULNERABILITY_DB[service]

    return None

# -----------------------------
# Check if host is alive
# -----------------------------
def is_host_alive(ip):
    try:
        output = subprocess.run(
            ["ping", "-c", "1", "-W", "1", str(ip)],
            stdout=subprocess.DEVNULL
        )
        return output.returncode == 0
    except:
        return False


# -----------------------------
# Banner grabbing
# -----------------------------
def grab_banner(ip, port):
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((str(ip), port))
        banner = s.recv(1024).decode().strip()
        s.close()
        return banner
    except:
        return None
    
# -----------------------------
# Port scanner
# -----------------------------
def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        if sock.connect_ex((str(ip), port)) == 0:

            banner = grab_banner(ip, port)

            if ip not in results:
                results[ip] = []

            results[ip].append({
                "port": port,
                "banner": banner
            })

        sock.close()

    except:
        pass


# -----------------------------
# Host scanner
# -----------------------------
def scan_host(ip, ports, threads):

    if not is_host_alive(ip):
        return

    print(f"[+] Host Alive: {ip}")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        for port in ports:
            executor.submit(scan_port, ip, port)


# -----------------------------
# Main scanner
# -----------------------------
def scan_network(network, ports, threads):

    ips = list(ipaddress.IPv4Network(network, strict=False))

    for ip in ips:
        scan_host(ip, ports, threads)


# -----------------------------
# Save results
# -----------------------------
def save_results(file):

    with open(file, "w") as f:
        json.dump(results, f, indent=4)

    print(f"\n[+] Results saved to {file}")


# -----------------------------
# CLI Arguments
# -----------------------------
def main():

    parser = argparse.ArgumentParser(description="Professional Python Network Scanner")

    parser.add_argument("-n", "--network", required=True, help="Network range (ex: 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="21,22,80,443,445,3389", help="Ports to scan")
    parser.add_argument("-t", "--threads", default=100, type=int, help="Number of threads")
    parser.add_argument("-o", "--output", default="scan_results.json", help="Output file")

    args = parser.parse_args()

    if "-" in args.ports:
        start, end = map(int, args.ports.split("-"))
        ports = list(range(start, end + 1))
    else:
        ports = [int(p) for p in args.ports.split(",")]
    print("\nStarting Network Scan...\n")

    scan_network(args.network, ports, args.threads)

    save_results(args.output)

    print("\nScan Completed.")


if __name__ == "__main__":
    main();