#!/usr/bin/env python3
import argparse
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path


def check_tool(name: str) -> bool:
    if shutil.which(name) is None:
        print(f"[!] Warning: '{name}' is not installed or not in PATH. Skipping.")
        return False
    return True


def run_cmd(cmd: list[str], output_file: Path | None = None) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
        output = result.stdout.strip()
        if output_file and output:
            output_file.write_text(output + "\n", encoding="utf-8")
        if result.returncode != 0 and result.stderr.strip():
            print(f"[!] {cmd[0]} stderr: {result.stderr.strip().splitlines()[0]}")
        return True, output
    except Exception as e:
        print(f"[!] Failed to run {cmd[0]}: {e}")
        return False, ""


def resolve_ip(domain: str, out_dir: Path) -> str | None:
    print(f"[*] Resolving IP for {domain}...")
    try:
        ip = socket.gethostbyname(domain)
        print(f"[+] IP Address: {ip}")
        (out_dir / "ip.txt").write_text(f"{domain} -> {ip}\n", encoding="utf-8")
        return ip
    except socket.gaierror:
        print(f"[!] Could not resolve IP for {domain}.")
        return None


def run_nmap(ip: str, ports: str, out_dir: Path) -> None:
    if not check_tool("nmap"):
        return
    print(f"[*] Running Nmap on {ip} (ports: {ports})...")
    out_file = out_dir / "nmap.txt"
    cmd = ["nmap", "-Pn", "-sV", "-p", ports, ip]
    ok, _ = run_cmd(cmd, out_file)
    if ok and out_file.exists():
        print(f"[+] Nmap results saved to {out_file}")


def run_subfinder(domain: str, out_dir: Path) -> Path | None:
    if not check_tool("subfinder"):
        return None
    print(f"[*] Enumerating subdomains for {domain}...")
    out_file = out_dir / "subdomains.txt"
    cmd = ["subfinder", "-d", domain, "-silent"]
    ok, output = run_cmd(cmd, out_file)
    if ok and output:
        count = len(output.splitlines())
        print(f"[+] Found {count} subdomains -> {out_file}")
        return out_file
    print("[!] No subdomains found.")
    return None


def run_httpx(domain: str, subdomains_file: Path | None, out_dir: Path) -> Path | None:
    if not check_tool("httpx"):
        return None
    print("[*] Probing live HTTP/HTTPS hosts with httpx...")
    out_file = out_dir / "live_hosts.txt"

    if subdomains_file and subdomains_file.exists():
        cmd = ["httpx", "-l", str(subdomains_file), "-silent"]
    else:
        cmd = ["httpx", "-u", domain, "-silent"]

    ok, output = run_cmd(cmd, out_file)
    if ok and output:
        count = len(output.splitlines())
        print(f"[+] Found {count} live hosts -> {out_file}")
        return out_file
    print("[!] No live HTTP hosts found.")
    return None


def run_ffuf(target_url: str, wordlist: str, out_dir: Path) -> None:
    if not check_tool("ffuf"):
        return
    if not os.path.isfile(wordlist):
        print(f"[!] Wordlist not found: {wordlist}. Skipping ffuf.")
        return

    print(f"[*] Running directory brute-force on {target_url}...")
    out_file = out_dir / "ffuf.json"
    fuzz_url = f"{target_url.rstrip('/')}/FUZZ"
    cmd = [
        "ffuf",
        "-u", fuzz_url,
        "-w", wordlist,
        "-mc", "200,204,301,302,307,401,403",
        "-o", str(out_file),
        "-of", "json",
        "-s",
    ]
    ok, _ = run_cmd(cmd)
    if ok and out_file.exists():
        print(f"[+] FFUF results saved to {out_file}")


def run_nuclei(target_url: str, live_hosts_file: Path | None, out_dir: Path) -> None:
    if not check_tool("nuclei"):
        return
    print("[*] Running Nuclei vulnerability scan...")
    out_file = out_dir / "nuclei.txt"

    if live_hosts_file and live_hosts_file.exists():
        cmd = ["nuclei", "-l", str(live_hosts_file), "-silent", "-o", str(out_file)]
    else:
        cmd = ["nuclei", "-u", target_url, "-silent", "-o", str(out_file)]

    ok, _ = run_cmd(cmd)
    if ok and out_file.exists() and out_file.stat().st_size > 0:
        print(f"[+] Nuclei findings saved to {out_file}")
    else:
        print("[*] Nuclei finished with no findings.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Automated Web Reconnaissance CLI")
    parser.add_argument("domain", help="Target domain (e.g., example.com)")
    parser.add_argument(
        "-p", "--ports",
        default="80,443",
        help="Nmap port range (e.g., 80,443 or 1-1000). Default: 80,443",
    )
    parser.add_argument(
        "-w", "--wordlist",
        default="/usr/share/wordlists/dirb/common.txt",
        help="Wordlist path for ffuf",
    )
    args = parser.parse_args()

    out_dir = Path(f"recon_{args.domain}")
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"[*] Output directory: {out_dir}\n")

    ip = resolve_ip(args.domain, out_dir)
    if ip:
        run_nmap(ip, args.ports, out_dir)

    subdomains_file = run_subfinder(args.domain, out_dir)
    live_hosts_file = run_httpx(args.domain, subdomains_file, out_dir)

    # Pick first live URL if available, otherwise fall back to https://<domain>
    target_url = f"https://{args.domain}"
    if live_hosts_file and live_hosts_file.exists():
        first_line = live_hosts_file.read_text(encoding="utf-8").splitlines()[0].strip()
        if first_line:
            target_url = first_line

    run_ffuf(target_url, args.wordlist, out_dir)
    run_nuclei(target_url, live_hosts_file, out_dir)

    print("\n[*] Reconnaissance complete. Generated files:")
    for f in sorted(out_dir.iterdir()):
        print(f"    - {f} ({f.stat().st_size} bytes)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(130)