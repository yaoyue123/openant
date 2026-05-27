---
name: recon
description: Reconnaissance methodology for web targets. Covers port scanning, service fingerprinting, directory enumeration, subdomain discovery, technology identification, and vulnerability scanning.
---

# Web Reconnaissance

## Recon Workflow

Follow this order. Each step builds on previous findings:

1. **Ports and services**: what is listening?
2. **Web technology**: what stack is running?
3. **Directory structure**: what pages and endpoints exist?
4. **Subdomains**: what other hosts are in scope?
5. **Vulnerabilities**: what known issues exist?

## Port Scanning

### Quick Scan (Top Ports)

```bash
nmap -sC -sV -top-ports=1000 -oN scan.txt TARGET
```

### Full Port Scan

```bash
nmap -p- -sV -sC -oN fullscan.txt TARGET
```

### UDP Quick Scan

```bash
nmap -sU --top-ports=50 TARGET
```

### Common Web Ports

| Port | Service |
|---|---|
| 80 | HTTP |
| 443 | HTTPS |
| 8080, 8443 | HTTP/HTTPS (alt) |
| 3000 | Node.js, React dev |
| 5000 | Flask, Python |
| 8000 | Django, gunicorn |
| 9000 | PHP-FPM |
| 3306 | MySQL |
| 5432 | PostgreSQL |
| 27017 | MongoDB |
| 6379 | Redis |
| 21 | FTP |
| 22 | SSH |
| 25, 587 | SMTP |
| 110, 995 | POP3 |
| 143, 993 | IMAP |
| 53 | DNS |
| 139, 445 | SMB |

## Technology Identification

```bash
# Identify web framework, CMS, server, languages
whatweb http://TARGET
whatweb -v http://TARGET

# HTTP headers and server info
curl -sI http://TARGET

# Wappalyzer equivalent
# Check headers: Server, X-Powered-By, X-AspNet-Version
# Check cookies: PHPSESSID, JSESSIONID, csrf_token
# Check HTML source: meta generators, comment markers
```

## Directory and File Enumeration

```bash
# Directory enumeration
gobuster dir -u http://TARGET -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,txt,html,bak,old,zip,tar.gz -o dirs.txt

# Faster alternative
feroxbuster -u http://TARGET -w /usr/share/seclists/Discovery/Web-Content/common.txt -x php,txt,html

# Common file extensions to try
# .php, .asp, .aspx, .jsp, .txt, .bak, .old, .conf, .cfg, .json, .xml, .yaml, .yml, .env, .git, .sql
```

### Wordlist Recommendations

```
/usr/share/wordlists/dirb/common.txt           # Quick
/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt  # Medium
/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt  # Thorough
/usr/share/seclists/Discovery/Web-Content/common.txt  # API/common paths
```

### Key Paths to Check

```
/robots.txt
/sitemap.xml
/.git/HEAD
/.env
/.htaccess
/.htpasswd
/wp-admin/          # WordPress
/admin/
/admin/login/
/api/
/api/v1/
/swagger.json
/swagger-ui/
/graphql
/phpinfo.php
/server-status
/config
/debug
/console
```

## Subdomain Enumeration

```bash
# Passive subdomain discovery
subfinder -d DOMAIN -o subdomains.txt

# Active brute force
gobuster dns -d DOMAIN -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Resolve and check live hosts
for sub in $(cat subdomains.txt); do
  ip=$(dig +short $sub | tail -1)
  if [ -n "$ip" ]; then echo "$sub -> $ip"; fi
done
```

## Vulnerability Scanning

```bash
# Automated vulnerability scanner
nikto -h http://TARGET

# Nuclei with templates
nuclei -u http://TARGET -t /usr/share/nuclei-templates/

# Specific vulnerability checks
nuclei -u http://TARGET -t /usr/share/nuclei-templates/vulnerabilities/
nuclei -u http://TARGET -t /usr/share/nuclei-templates/exposures/
nuclei -u http://TARGET -t /usr/share/nuclei-templates/misconfiguration/
```

## SMB Enumeration

```bash
# List shares
smbclient -L //TARGET -N

# Connect to share
smbclient //TARGET/share_name -N

# Enumerate with crackmapexec
crackmapexec smb TARGET -u '' -p '' --shares
```

## DNS Enumeration

```bash
# Zone transfer attempt
dig axfr DOMAIN @TARGET

# DNS records
dig ANY DOMAIN @TARGET
dig TXT DOMAIN @TARGET
```

## CTF Recon Tips

1. Start with a full port scan. CTF challenges often run services on non-standard ports.
2. Check all discovered ports, not just 80/443. Admin panels, databases, and flag services run on random ports.
3. Enumerate thoroughly. Hidden directories often contain flag files or clues.
4. Check `/robots.txt` and `/.git/` first. Quick wins.
5. If you find a CMS, look up version-specific exploits immediately.
6. Multiple web services on different ports is common. Scan each one.
7. Read HTTP response headers carefully. Custom headers may hint at technology or contain flags.
8. Check source code comments. Developers leave TODO notes and credentials in HTML comments.
9. If nmap shows versions, searchsploit those versions for known exploits.
10. UDP scanning is slow but sometimes reveals critical services (DNS, SNMP).
