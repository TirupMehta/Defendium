# Defendium - Professional Subdomain Reconnaissance Tool

Defendium is a high-performance, enterprise-grade subdomain scanner and reconnaissance dashboard designed for security researchers, penetration testers, and bug bounty hunters.

If a requirements file is not available, install the core dependencies manually:

```bash
pip install dnspython requests python-whois
```

## Usage

Clone the Repository:

```bash
git clone https://github.com/TirupMehta/defendium.git
```

```bash
cd defendium
```

Execute the Application:

```bash
python app.py
```

## Operation

- Target: Enter the domain name to scan (e.g., example.com).  
- Mode Selection: Choose between Passive, Active, or Hybrid modes.  
- Wordlist: If using Active or Hybrid mode, load a plaintext wordlist (one subdomain token per line).
