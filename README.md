# Automated Web Reconnaissance CLI (`recon.py`)

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

A lightweight Python 3 CLI wrapper that automates initial web reconnaissance by chaining standard open-source security tools into a single workflow. All outputs are saved into a target-specific directory.

## Features

- **IP Resolution:** Resolves the target domain to its IPv4 address.
- **Port & Service Scanning:** Runs `nmap` (`-Pn -sV`) against user-specified ports.
- **Subdomain Enumeration:** Discovers subdomains using `subfinder`.
- **Live Host Probing:** Identifies active HTTP/HTTPS services with `httpx`.
- **Directory Discovery:** Performs content discovery using `ffuf` and a configurable wordlist.
- **Vulnerability Scanning:** Runs automated template-based checks via `nuclei`.
- **Graceful Handling:** Checks installed tools via `shutil.which()` and skips missing ones without crashing.
- **Safe Execution:** Uses `subprocess.run()` with argument lists (`shell=False`) to prevent command injection.

## Prerequisites

- **Python 3.10+** (standard library only — no `pip` dependencies required)
- Linux (Parrot OS, Kali Linux, Ubuntu)
- External CLI tools in `PATH`: `nmap`, `subfinder`, `httpx`, `ffuf`, `nuclei`

## Installation

```bash
git clone [https://github.com/](https://github.com/)<your-username>/<your-repo-name>.git
cd <your-repo-name>
chmod +x recon.py check_tools.sh
./check_tools.sh
