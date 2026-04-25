"""
generate_data.py — Enhanced Synthetic SIEM Alert Dataset Generator

Creates:
  server/data/alerts.json          — 100 synthetic SIEM alerts with ground truth
  server/data/mitre_techniques.json — 15 curated MITRE ATT&CK techniques

Alert Categories (14 generators):
  TRUE POSITIVES:
    1.  Port Scan (external)
    2.  SSH Brute Force (external)
    3.  DDoS Attack
    4.  Botnet C2 Communication
    5.  SQL Injection / Web Attack
    6.  Network Reconnaissance
    7.  Ransomware Activity          ← NEW
    8.  Data Exfiltration             ← NEW
    9.  Privilege Escalation          ← NEW
    10. Phishing / Credential Theft   ← NEW

  FALSE POSITIVES (tricky):
    11. Internal Nessus Scanner
    12. Legitimate User Forgot Password
    13. Scheduled Batch Job Traffic
    14. Penetration Test (authorized) ← NEW
    15. VPN Reconnection Storm        ← NEW
    16. Software Update Traffic        ← NEW

Log Formats: Syslog, Windows Event Log, Firewall, WAF, EDR, PROXY, DNS

Usage:
    python generate_data.py
"""

from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

OUTPUT_DIR = Path("server/data")
ALERTS_FILE = OUTPUT_DIR / "alerts.json"
MITRE_FILE = OUTPUT_DIR / "mitre_techniques.json"

# ---------------------------------------------------------------------------
# MITRE ATT&CK techniques (expanded)
# ---------------------------------------------------------------------------

MITRE_TECHNIQUES = [
    {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
    {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    {"id": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance"},
    {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    {"id": "T1068", "name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation"},
    {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
    {"id": "T1133", "name": "External Remote Services", "tactic": "Persistence"},
    {"id": "T1040", "name": "Network Sniffing", "tactic": "Credential Access"},
    {"id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement"},
]

# ---------------------------------------------------------------------------
# IP pools
# ---------------------------------------------------------------------------

EXTERNAL_IPS = [f"203.0.113.{i}" for i in range(10, 80)]
INTERNAL_IPS = [f"10.0.1.{i}" for i in range(10, 60)] + [f"192.168.1.{i}" for i in range(10, 60)]
SCANNER_IPS = ["10.0.1.200", "10.0.1.201"]
VPN_IPS = ["10.8.0.{}".format(i) for i in range(10, 30)]
DMZ_IPS = [f"172.16.0.{i}" for i in range(10, 30)]

MALWARE_FAMILIES = ["Emotet", "Cobalt Strike", "QakBot", "LockBit", "BlackCat", "Conti", "REvil"]
COUNTRIES_MALICIOUS = ["RU", "CN", "IR", "KP", "VN", "NG"]
COUNTRIES_CLEAN = ["IN", "US", "UK", "DE", "JP"]


def _ts() -> str:
    base = datetime(2024, 7, 3, 9, 0, 0)
    offset = timedelta(days=random.randint(0, 4), hours=random.randint(0, 14),
                        minutes=random.randint(0, 59), seconds=random.randint(0, 59))
    return (base + offset).isoformat()


def _eid() -> str:
    return str(uuid.uuid4())[:8]


# =====================================================================
# TRUE POSITIVE GENERATORS
# =====================================================================

def _port_scan_tp() -> dict:
    src, dst, ts = random.choice(EXTERNAL_IPS), random.choice(INTERNAL_IPS), _ts()
    ports = random.sample([22, 23, 80, 443, 3306, 5432, 8080, 8443, 3389, 6379, 27017, 9200], k=random.randint(5, 9))
    return {
        "alert_id": _eid(), "alert_type": "Port Scan",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "medium",
        "raw_log": f"[{ts}] FIREWALL: SRC={src} DST={dst} PROTO=TCP FLAGS=SYN PORTS={','.join(map(str, sorted(ports)))} COUNT={random.randint(300, 900)} DURATION={random.randint(8, 45)}s",
        "related_logs": [
            f"[{ts}] FIREWALL: SRC={src} DST={dst} PORT={p} SYN {'ACK' if p in (80, 443) else 'TIMEOUT'}" for p in ports[:4]
        ] + [f"[{ts}] IDS: Nmap OS fingerprint detected from {src}"],
        "asset_info": {"hostname": f"web-srv-{random.randint(1, 10):02d}", "os": random.choice(["Ubuntu 22.04", "CentOS 7", "Debian 12"]), "role": "Web Server", "criticality": "high"},
        "threat_intel": {"ip_reputation": "malicious", "abuse_confidence": random.randint(70, 100), "known_scanner": True, "country": random.choice(COUNTRIES_MALICIOUS), "isp": "Unknown VPS Provider"},
        "correlated_events": [f"[{ts}] IDS: Port scan from {src} — {random.randint(100, 500)} hosts probed in last hour"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "medium",
        "ground_truth_technique": "T1046",
        "ground_truth_report_keywords": ["port", "scan", "discovery", "reconnaissance", "T1046", "nmap"],
    }


def _brute_force_tp() -> dict:
    src, dst, ts = random.choice(EXTERNAL_IPS), random.choice(INTERNAL_IPS), _ts()
    attempts = random.randint(200, 800)
    service = random.choice(["SSH", "FTP", "RDP"])
    port = {"SSH": 22, "FTP": 21, "RDP": 3389}[service]
    return {
        "alert_id": _eid(), "alert_type": "Brute Force",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] SYSLOG: SRC={src} DST={dst} PROTO=TCP DST_PORT={port} FAILED_LOGINS={attempts} DURATION={random.randint(60, 300)}s USER_LIST=root,admin,ubuntu,test SERVICE={service}",
        "related_logs": [
            f"[{ts}] {service.lower()}d: Failed password for root from {src} port {random.randint(40000, 60000)}",
            f"[{ts}] {service.lower()}d: Failed password for admin from {src} port {random.randint(40000, 60000)}",
            f"[{ts}] PAM: {attempts} authentication failures; logname= uid=0 euid=0 tty={service.lower()}",
            f"[{ts}] FAIL2BAN: Ban {src} after {attempts} failures on {service.lower()}",
        ],
        "asset_info": {"hostname": random.choice(["bastion-01", "jump-srv-01", "gateway-01"]), "os": "CentOS 7", "role": "Bastion Host", "criticality": "critical"},
        "threat_intel": {"ip_reputation": "malicious", "abuse_confidence": random.randint(85, 100), "known_brute_forcer": True, "country": random.choice(COUNTRIES_MALICIOUS), "total_reports": random.randint(50, 500)},
        "correlated_events": [
            f"[{ts}] FIREWALL: Rate limit triggered for {src} on port {port}",
            f"[{ts}] IDS: {service} brute force signature matched from {src}",
        ],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "high",
        "ground_truth_technique": "T1110",
        "ground_truth_report_keywords": ["brute", "force", service.lower(), "credential", "T1110", "failed", "login"],
    }


def _ddos_tp() -> dict:
    src, dst, ts = random.choice(EXTERNAL_IPS), random.choice(DMZ_IPS), _ts()
    attack_type = random.choice(["DNS Amplification", "SYN Flood", "UDP Flood", "HTTP Flood"])
    pps = random.randint(80000, 200000)
    return {
        "alert_id": _eid(), "alert_type": "DDoS",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] FIREWALL: DDOS SRC={src} DST={dst} TYPE={attack_type} PPS={pps} BPS={random.uniform(0.5, 3.0):.1f}Gbps DURATION={random.randint(120, 600)}s",
        "related_logs": [
            f"[{ts}] FIREWALL: Rate limit exceeded SRC={src} PPS={pps}",
            f"[{ts}] NETFLOW: Anomalous {attack_type.split()[0]} flood on interface eth0",
            f"[{ts}] IDS: ALERT {attack_type} detected — threshold exceeded",
            f"[{ts}] LOAD_BALANCER: Health check FAILED for backend pool web-cluster — 0/{random.randint(3, 8)} healthy",
        ],
        "asset_info": {"hostname": "lb-01", "os": "F5 BIG-IP", "role": "Load Balancer", "criticality": "critical"},
        "threat_intel": {"ip_reputation": "malicious", "abuse_confidence": 100, "botnet": random.choice(["Mirai", "Meris", "Mantis"]), "country": random.choice(["US", "BR", "DE"]), "attack_type": attack_type},
        "correlated_events": [
            f"[{ts}] NOC: Service degradation — {random.randint(30, 80)}% packet loss reported",
            f"[{ts}] CDN: Origin response time exceeded 30s",
        ],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "critical",
        "ground_truth_technique": "T1498",
        "ground_truth_report_keywords": ["ddos", "flood", "denial", "service", attack_type.lower().split()[0], "T1498"],
    }


def _botnet_tp() -> dict:
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(EXTERNAL_IPS), _ts()
    malware = random.choice(MALWARE_FAMILIES)
    beacon_interval = random.choice([30, 60, 120, 300])
    domain = f"cdn-{random.choice(['updates', 'static', 'api', 'sync'])}.{random.choice(['net', 'xyz', 'top', 'club'])}"
    return {
        "alert_id": _eid(), "alert_type": "Botnet C2",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] PROXY: CONNECT SRC={src} DST={dst}:443 SNI={domain} BEACON_INTERVAL={beacon_interval}s USER_AGENT=Mozilla/5.0",
        "related_logs": [
            f"[{ts}] DNS: Query {domain} -> {dst} (MALICIOUS — blocklist match)",
            f"[{ts}] PROXY: {src} -> {domain}:443 HTTPS — 15 connections in last hour",
            f"[{ts}] EDR: Suspicious process svchost.exe PID={random.randint(1000, 9999)} -> outbound HTTPS beacon every {beacon_interval}s",
            f"[{ts}] FIREWALL: Allow HTTPS {src} -> {dst}:443 (matched by default rule)",
        ],
        "asset_info": {"hostname": f"workstation-{random.randint(1, 200):03d}", "os": random.choice(["Windows 11", "Windows 10"]), "role": "Endpoint", "criticality": "medium", "last_user": f"user{random.randint(100, 999)}"},
        "threat_intel": {"ip_reputation": "malicious", "abuse_confidence": random.randint(90, 100), "c2_server": True, "malware_family": malware, "country": random.choice(["UA", "RO", "BG", "MD"])},
        "correlated_events": [f"[{ts}] EDR: {random.randint(2, 5)} other endpoints contacting same C2 domain {domain}"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "high",
        "ground_truth_technique": "T1071",
        "ground_truth_report_keywords": ["botnet", "c2", "command", "control", "beacon", malware.lower(), "T1071"],
    }


def _web_attack_tp() -> dict:
    src, dst, ts = random.choice(EXTERNAL_IPS), random.choice(DMZ_IPS), _ts()
    attack = random.choice([
        ("SQL Injection", "942100", "username=admin'+OR+'1'='1", "sqli"),
        ("XSS", "941100", "<script>alert(document.cookie)</script>", "xss"),
        ("Path Traversal", "930100", "../../etc/passwd", "path_traversal"),
        ("Command Injection", "932100", ";cat /etc/shadow", "cmdi"),
    ])
    attack_name, rule_id, payload, keyword = attack
    return {
        "alert_id": _eid(), "alert_type": "Web Attack",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] WAF: BLOCK SRC={src} DST={dst} URI=/login.php RULE={rule_id} MSG='{attack_name} Detected' DATA={payload}",
        "related_logs": [
            f"[{ts}] APACHE: POST /login.php 403 from {src} — blocked by mod_security",
            f"[{ts}] WAF: {random.randint(15, 80)} {attack_name.lower()} attempts from {src} in last 10 min",
            f"[{ts}] IDS: OWASP CRS Rule {rule_id} triggered — {attack_name}",
            f"[{ts}] WAF: GeoIP block recommended for {src} (repeated offender)",
        ],
        "asset_info": {"hostname": f"app-srv-{random.randint(1, 5):02d}", "os": "Ubuntu 20.04", "role": "Application Server", "criticality": "high", "framework": random.choice(["PHP/Laravel", "Python/Django", "Node.js/Express"])},
        "threat_intel": {"ip_reputation": "suspicious", "abuse_confidence": random.randint(50, 85), "scanner_tool": random.choice(["sqlmap", "Nikto", "Burp Suite", "manual"]), "country": random.choice(COUNTRIES_MALICIOUS)},
        "correlated_events": [f"[{ts}] WAF: Same source attempted {random.choice(['XSS', 'SQLi', 'LFI'])} on /search endpoint"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "high",
        "ground_truth_technique": "T1190",
        "ground_truth_report_keywords": [keyword, "injection" if "inject" in attack_name.lower() else attack_name.lower().replace(" ", "_"), "web", "exploit", "T1190"],
    }


def _recon_tp() -> dict:
    src, ts = random.choice(EXTERNAL_IPS), _ts()
    return {
        "alert_id": _eid(), "alert_type": "Reconnaissance",
        "source_ip": src, "destination_ip": "192.168.0.0/16", "timestamp": ts,
        "severity_hint": "medium",
        "raw_log": f"[{ts}] IDS: SCAN SRC={src} DST=192.168.0.0/16 TYPE=ICMP_SWEEP+SYN_SCAN HOSTS_PROBED={random.randint(500, 2000)} DURATION={random.randint(30, 120)}s TOOL=masscan",
        "related_logs": [
            f"[{ts}] FIREWALL: ICMP sweep from {src} — {random.randint(500, 2000)} hosts blocked",
            f"[{ts}] IDS: SYN scan on subnet 192.168.1.0/24 from {src}",
            f"[{ts}] NETFLOW: {src} contacted {random.randint(50, 200)} unique IPs in 60s",
        ],
        "asset_info": {"hostname": "dmz-fw-01", "os": "Palo Alto PAN-OS 11.1", "role": "Perimeter Firewall", "criticality": "high"},
        "threat_intel": {"ip_reputation": "suspicious", "abuse_confidence": random.randint(40, 75), "first_seen": f"{random.randint(1, 48)} hours ago", "country": random.choice(["NL", "DE", "US", "SG"])},
        "correlated_events": [f"[{ts}] IDS: Follow-up targeted scan from {src} on port 443 — 20 min later"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "medium",
        "ground_truth_technique": "T1595",
        "ground_truth_report_keywords": ["reconnaissance", "scanning", "active", "masscan", "T1595"],
    }


def _ransomware_tp() -> dict:
    """NEW: Ransomware activity — file encryption + ransom note."""
    src, ts = random.choice(INTERNAL_IPS), _ts()
    malware = random.choice(["LockBit 3.0", "BlackCat/ALPHV", "Conti", "REvil", "Hive"])
    files_encrypted = random.randint(500, 5000)
    return {
        "alert_id": _eid(), "alert_type": "Ransomware",
        "source_ip": src, "destination_ip": "10.0.0.0/8", "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] EDR: ALERT Ransomware detected on {src} — {files_encrypted} files encrypted in {random.randint(2, 15)} min — Extension: .{random.choice(['locked', 'encrypted', 'crypt', 'enc'])} — Ransom note: README_RESTORE.txt",
        "related_logs": [
            f"[{ts}] WINDOWS_EVENT: EventID=4663 ObjectAccess — {files_encrypted} file modifications by process cryptsvc.exe",
            f"[{ts}] EDR: Process tree: explorer.exe → cmd.exe → cryptsvc.exe (unsigned, packed)",
            f"[{ts}] SMB: Lateral movement attempt from {src} to 10.0.1.0/24 via SMBv3",
            f"[{ts}] VSHADOW: Volume shadow copies deleted — vssadmin.exe delete shadows /all /quiet",
            f"[{ts}] WINDOWS_EVENT: EventID=1102 Security log cleared by SYSTEM",
        ],
        "asset_info": {"hostname": f"fileserver-{random.randint(1, 3):02d}", "os": "Windows Server 2019", "role": "File Server", "criticality": "critical", "shares": ["\\\\fileserver\\finance", "\\\\fileserver\\hr"]},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "internal_asset": True, "malware_family": malware, "note": "Internal IP — check for lateral movement"},
        "correlated_events": [
            f"[{ts}] EDR: Ransomware IOC hash match — {malware}",
            f"[{ts}] AD: Suspicious service account login from {src}",
        ],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "critical",
        "ground_truth_technique": "T1486",
        "ground_truth_report_keywords": ["ransomware", malware.split("/")[0].split()[0].lower(), "encrypted", "files", "ransom", "T1486"],
    }


def _data_exfil_tp() -> dict:
    """NEW: Data exfiltration over DNS/HTTPS."""
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(EXTERNAL_IPS), _ts()
    exfil_method = random.choice(["DNS Tunneling", "HTTPS Upload", "FTP Upload"])
    data_volume = random.randint(500, 5000)
    return {
        "alert_id": _eid(), "alert_type": "Data Exfiltration",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] DLP: ALERT SRC={src} DST={dst} METHOD={exfil_method} DATA_VOLUME={data_volume}MB DURATION={random.randint(30, 180)}min CLASSIFICATION=CONFIDENTIAL",
        "related_logs": [
            f"[{ts}] DNS: Anomalous DNS query volume from {src} — {random.randint(5000, 20000)} queries/hr to {dst} (avg: 50/hr)",
            f"[{ts}] PROXY: Large upload {src} -> {dst} — {data_volume}MB via {exfil_method.split()[0]}",
            f"[{ts}] EDR: Process rclone.exe detected on {src} — cloud sync tool (unauthorized)",
            f"[{ts}] DLP: {random.randint(50, 200)} files matching PII pattern uploaded",
        ],
        "asset_info": {"hostname": f"dev-workstation-{random.randint(1, 50):03d}", "os": "Windows 11", "role": "Developer Workstation", "criticality": "high", "department": random.choice(["Engineering", "Finance", "Legal"])},
        "threat_intel": {"ip_reputation": "suspicious", "abuse_confidence": random.randint(30, 60), "hosting_provider": random.choice(["Mega.nz", "Dropbox", "Unknown VPS"]), "country": random.choice(["US", "NL", "CH"])},
        "correlated_events": [f"[{ts}] HR: Employee {src} on performance improvement plan — insider threat flag"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "critical",
        "ground_truth_technique": "T1048",
        "ground_truth_report_keywords": ["exfiltration", "data", "upload", exfil_method.split()[0].lower(), "T1048", "dlp"],
    }


def _privilege_escalation_tp() -> dict:
    """NEW: Privilege escalation via kernel exploit or credential abuse."""
    src, ts = random.choice(INTERNAL_IPS), _ts()
    method = random.choice(["Kernel Exploit (CVE-2024-1086)", "Token Impersonation", "Sudo Misconfiguration", "PrintNightmare"])
    return {
        "alert_id": _eid(), "alert_type": "Privilege Escalation",
        "source_ip": src, "destination_ip": src, "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] EDR: ALERT Privilege Escalation on {src} — {method} — User 'www-data' escalated to 'root' — Process: /tmp/.exploit PID={random.randint(10000, 50000)}",
        "related_logs": [
            f"[{ts}] LINUX_AUDIT: uid=33(www-data) -> uid=0(root) via execve(/tmp/.exploit)",
            f"[{ts}] LINUX_AUDIT: Suspicious setuid call from non-privileged process PID={random.randint(10000, 50000)}",
            f"[{ts}] EDR: New root shell spawned from web server process",
            f"[{ts}] SYSLOG: sudo: www-data : command not allowed ; TTY=pts/0 ; COMMAND=/bin/bash",
        ],
        "asset_info": {"hostname": f"app-srv-{random.randint(1, 5):02d}", "os": random.choice(["Ubuntu 22.04", "RHEL 8"]), "role": "Application Server", "criticality": "high", "running_services": ["apache2", "postgresql"]},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "internal_asset": True, "cve": "CVE-2024-1086" if "CVE" in method else "N/A"},
        "correlated_events": [
            f"[{ts}] IDS: Reverse shell detected from {src} to external IP",
            f"[{ts}] EDR: Suspicious /etc/shadow read by www-data",
        ],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "critical",
        "ground_truth_technique": "T1068",
        "ground_truth_report_keywords": ["privilege", "escalation", "root", "exploit", "T1068"],
    }


def _phishing_tp() -> dict:
    """NEW: Phishing email leading to credential theft."""
    src, dst, ts = random.choice(EXTERNAL_IPS), random.choice(INTERNAL_IPS), _ts()
    user = random.choice(["j.smith", "a.patel", "m.kumar", "c.johnson", "r.williams"])
    phishing_domain = f"login-{random.choice(['microsoft', 'office365', 'sharepoint'])}.{random.choice(['tk', 'ml', 'ga', 'xyz'])}"
    return {
        "alert_id": _eid(), "alert_type": "Phishing",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] EMAIL_GATEWAY: SUSPICIOUS SRC={src} TO={user}@company.com SUBJECT='Urgent: Password Expiry' URL={phishing_domain}/login VERDICT=PHISHING SPF=FAIL DKIM=FAIL",
        "related_logs": [
            f"[{ts}] PROXY: {user} workstation ({dst}) visited https://{phishing_domain}/login",
            f"[{ts}] AAD: Successful login for {user}@company.com from IP {src} (IMPOSSIBLE TRAVEL — last login from IN, now from {random.choice(COUNTRIES_MALICIOUS)})",
            f"[{ts}] EMAIL_GATEWAY: Same phishing URL sent to {random.randint(10, 50)} employees",
            f"[{ts}] WINDOWS_EVENT: EventID=4624 Logon — {user} from {src} (MFA bypassed)",
        ],
        "asset_info": {"hostname": f"laptop-{user.replace('.', '')}", "os": "Windows 11", "role": "Endpoint", "criticality": "medium", "user": f"{user}@company.com", "department": random.choice(["Sales", "Marketing", "HR"])},
        "threat_intel": {"ip_reputation": "malicious", "abuse_confidence": random.randint(80, 100), "phishing_domain": phishing_domain, "first_seen": "2 hours ago", "country": random.choice(COUNTRIES_MALICIOUS)},
        "correlated_events": [f"[{ts}] SIEM: {random.randint(3, 10)} users clicked same phishing link in last 30 min"],
        "ground_truth_classification": "true_positive", "ground_truth_severity": "high",
        "ground_truth_technique": "T1566",
        "ground_truth_report_keywords": ["phishing", "credential", "email", "login", phishing_domain.split('.')[0], "T1566"],
    }


# =====================================================================
# FALSE POSITIVE GENERATORS (tricky — designed to look like real attacks)
# =====================================================================

def _port_scan_fp() -> dict:
    """FP: Internal authorized Nessus vulnerability scanner."""
    src, ts = random.choice(SCANNER_IPS), _ts()
    return {
        "alert_id": _eid(), "alert_type": "Port Scan",
        "source_ip": src, "destination_ip": "10.0.0.0/24", "timestamp": ts,
        "severity_hint": "medium",
        "raw_log": f"[{ts}] FIREWALL: SRC={src} DST=10.0.0.0/24 PROTO=TCP FLAGS=SYN PORTS=22,80,443,3389,8080 COUNT=240 DURATION=30s AGENT=Nessus/10.6",
        "related_logs": [
            f"[{ts}] CMDB: {src} registered as 'security-scanner-01' (asset_tag: SEC-SCAN-001)",
            f"[{ts}] CHANGE_MGMT: CHG{random.randint(10000, 99999)} — Authorized vulnerability scan window 08:00-12:00 UTC",
            f"[{ts}] NESSUS: Scan policy 'Weekly Internal Compliance' started by user sec-admin@company.com",
        ],
        "asset_info": {"hostname": "security-scanner-01", "os": "RHEL 8", "role": "Security Scanner", "criticality": "low", "authorized_scanner": True, "owner": "Security Team"},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "internal_asset": True, "country": "IN"},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["authorized", "scanner", "nessus", "internal", "false_positive", "scheduled"],
    }


def _brute_force_fp() -> dict:
    """FP: Legitimate user forgot password — looks like brute force."""
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(INTERNAL_IPS), _ts()
    user = random.choice(["j.smith", "a.patel", "m.kumar", "s.jones", "d.wilson"])
    return {
        "alert_id": _eid(), "alert_type": "Brute Force",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] SYSLOG: SRC={src} DST={dst} PROTO=TCP DST_PORT=443 FAILED_LOGINS={random.randint(5, 12)} DURATION=120s USER={user}@company.com APP=Office365",
        "related_logs": [
            f"[{ts}] AAD: Failed login {user}@company.com from {src} (wrong password) x{random.randint(5, 10)}",
            f"[{ts}] AAD: Password reset requested by {user}@company.com",
            f"[{ts}] HELPDESK: Ticket #{random.randint(4000, 6000)} — '{user} locked out, password reset requested' — Status: RESOLVED",
            f"[{ts}] AAD: Successful login {user}@company.com from {src} (after password reset)",
        ],
        "asset_info": {"hostname": "ms365-gateway", "os": "Cloud", "role": "SaaS Gateway", "criticality": "low"},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "isp": random.choice(["Airtel India", "Jio", "ACT Fibernet"]), "country": "IN", "known_employee_ip": True},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["false_positive", "legitimate", "user", "password", "forgot", "helpdesk"],
    }


def _benign_traffic_fp() -> dict:
    """FP: Scheduled batch job causing high traffic — looks like DDoS."""
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(INTERNAL_IPS), _ts()
    job = random.choice(["nightly-etl-sync", "db-backup-job", "log-aggregation", "inventory-refresh"])
    return {
        "alert_id": _eid(), "alert_type": "DDoS",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] FIREWALL: SRC={src} DST={dst} PROTO=TCP DST_PORT=8080 PPS=50000 BPS=200Mbps DURATION=60s APP={job}",
        "related_logs": [
            f"[{ts}] CRON: Job '{job}' started on {src} — scheduled daily at 02:00 UTC",
            f"[{ts}] MONITORING: Service {dst}:8080 responding normally (HTTP 200, latency 15ms)",
            f"[{ts}] APP_LOG: {job} processing {random.randint(100000, 500000)} records — expected runtime: 45min",
        ],
        "asset_info": {"hostname": "batch-worker-01", "os": "Ubuntu 22.04", "role": "Batch Processing Server", "criticality": "low", "scheduled_job": True, "job_owner": "data-engineering@company.com"},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "internal_asset": True, "country": "IN"},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["false_positive", "batch", "scheduled", "normal", "traffic", "cron"],
    }


def _pentest_fp() -> dict:
    """NEW FP: Authorized penetration test — looks exactly like a real attack."""
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(DMZ_IPS), _ts()
    pentest_firm = random.choice(["CrowdStrike Red Team", "Mandiant", "Bishop Fox", "Internal Red Team"])
    return {
        "alert_id": _eid(), "alert_type": "Web Attack",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "critical",
        "raw_log": f"[{ts}] WAF: BLOCK SRC={src} DST={dst} URI=/admin RULE=942100 MSG='SQL Injection' DATA=admin' OR 1=1-- TOOL=BurpSuite/2024.1",
        "related_logs": [
            f"[{ts}] WAF: {random.randint(100, 500)} attack attempts from {src} in last hour",
            f"[{ts}] IDS: Multiple OWASP signatures triggered from {src}",
            f"[{ts}] CHANGE_MGMT: CHG{random.randint(10000, 99999)} — Authorized pentest by {pentest_firm} — Window: July 1-7 2024",
            f"[{ts}] EMAIL: Pentest notification sent to SOC team by CISO on June 30",
        ],
        "asset_info": {"hostname": "pentest-laptop-01", "os": "Kali Linux 2024.1", "role": "Pentest Workstation", "criticality": "low", "authorized_pentest": True, "firm": pentest_firm},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "internal_asset": True, "country": "IN", "pentest_authorized": True},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["false_positive", "pentest", "authorized", "red_team", pentest_firm.split()[0].lower()],
    }


def _vpn_reconnect_fp() -> dict:
    """NEW FP: VPN reconnection storm — multiple auth failures that look like brute force."""
    src, ts = random.choice(VPN_IPS), _ts()
    user = random.choice(["j.smith", "a.patel", "m.kumar"])
    return {
        "alert_id": _eid(), "alert_type": "Brute Force",
        "source_ip": src, "destination_ip": "10.0.1.1", "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] VPN_GATEWAY: SRC={src} DST=10.0.1.1 FAILED_AUTH={random.randint(15, 30)} DURATION=300s USER={user}@company.com REASON=certificate_expired CLIENT=GlobalProtect/6.1",
        "related_logs": [
            f"[{ts}] VPN: Certificate for {user}@company.com expired 2 hours ago",
            f"[{ts}] VPN: Auto-reconnect attempts by GlobalProtect client on {src}",
            f"[{ts}] HELPDESK: Ticket #{random.randint(4000, 6000)} — '{user} VPN cert renewal' — Status: IN_PROGRESS",
            f"[{ts}] VPN: {user} successfully connected after certificate renewal",
        ],
        "asset_info": {"hostname": f"laptop-{user.replace('.', '')}", "os": "macOS 14.2", "role": "Remote Endpoint", "criticality": "low", "vpn_client": "GlobalProtect 6.1"},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "isp": "Jio Fiber", "country": "IN", "known_employee_ip": True},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["false_positive", "vpn", "certificate", "expired", "reconnect", "auto"],
    }


def _software_update_fp() -> dict:
    """NEW FP: Software update traffic that looks like C2 beaconing."""
    src, dst, ts = random.choice(INTERNAL_IPS), random.choice(EXTERNAL_IPS), _ts()
    update_service = random.choice([
        ("Windows Update", "windowsupdate.microsoft.com", "WSUS"),
        ("Chrome Update", "update.googleapis.com", "Google"),
        ("apt-get", "archive.ubuntu.com", "Canonical"),
        ("CrowdStrike Sensor", "ts01-b.cloudsink.net", "CrowdStrike"),
    ])
    service_name, domain, vendor = update_service
    return {
        "alert_id": _eid(), "alert_type": "Botnet C2",
        "source_ip": src, "destination_ip": dst, "timestamp": ts,
        "severity_hint": "high",
        "raw_log": f"[{ts}] PROXY: SRC={src} DST={dst}:443 SNI={domain} BEACON_INTERVAL=60s CONNECTIONS=25 USER_AGENT={vendor}-Update-Agent/1.0",
        "related_logs": [
            f"[{ts}] DNS: Query {domain} -> {dst} (CLEAN — whitelisted vendor domain)",
            f"[{ts}] PROXY: {src} -> {domain}:443 HTTPS — regular interval connections (update check)",
            f"[{ts}] SCCM: {service_name} scheduled for {src} — patch Tuesday deployment",
        ],
        "asset_info": {"hostname": f"workstation-{random.randint(1, 200):03d}", "os": random.choice(["Windows 11", "Ubuntu 22.04"]), "role": "Endpoint", "criticality": "low", "managed": True, "update_policy": "Auto"},
        "threat_intel": {"ip_reputation": "clean", "abuse_confidence": 0, "owner": vendor, "domain_category": "Software Updates", "country": "US"},
        "correlated_events": [],
        "ground_truth_classification": "false_positive", "ground_truth_severity": "low",
        "ground_truth_technique": "",
        "ground_truth_report_keywords": ["false_positive", "update", "software", vendor.lower(), "scheduled", "legitimate"],
    }


# ---------------------------------------------------------------------------
# Generator registry — 100 alerts total, ~60% TP / ~40% FP
# ---------------------------------------------------------------------------

GENERATORS = [
    # True Positives (60 alerts)
    (_port_scan_tp, 7),
    (_brute_force_tp, 8),
    (_ddos_tp, 6),
    (_botnet_tp, 6),
    (_web_attack_tp, 7),
    (_recon_tp, 5),
    (_ransomware_tp, 7),        # NEW
    (_data_exfil_tp, 5),        # NEW
    (_privilege_escalation_tp, 5),  # NEW
    (_phishing_tp, 4),          # NEW
    # False Positives (40 alerts — tricky)
    (_port_scan_fp, 7),
    (_brute_force_fp, 7),
    (_benign_traffic_fp, 6),
    (_pentest_fp, 7),           # NEW
    (_vpn_reconnect_fp, 7),     # NEW
    (_software_update_fp, 6),   # NEW
]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def generate() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    alerts: list[dict] = []
    for generator_fn, count in GENERATORS:
        for _ in range(count):
            alerts.append(generator_fn())

    random.shuffle(alerts)

    with open(ALERTS_FILE, "w") as f:
        json.dump(alerts, f, indent=2)

    with open(MITRE_FILE, "w") as f:
        json.dump(MITRE_TECHNIQUES, f, indent=2)

    # Summary
    tp = sum(1 for a in alerts if a["ground_truth_classification"] == "true_positive")
    fp = sum(1 for a in alerts if a["ground_truth_classification"] == "false_positive")
    types: dict[str, int] = {}
    for a in alerts:
        types[a["alert_type"]] = types.get(a["alert_type"], 0) + 1
    techniques: dict[str, int] = {}
    for a in alerts:
        t = a.get("ground_truth_technique", "")
        if t:
            techniques[t] = techniques.get(t, 0) + 1

    print(f"Generated {len(alerts)} alerts -> {ALERTS_FILE}")
    print(f"  True Positives:  {tp} ({tp*100//len(alerts)}%)")
    print(f"  False Positives: {fp} ({fp*100//len(alerts)}%)")
    print(f"\n  Alert types:")
    for atype, count in sorted(types.items(), key=lambda x: -x[1]):
        print(f"    {atype}: {count}")
    print(f"\n  MITRE techniques:")
    for tech, count in sorted(techniques.items(), key=lambda x: -x[1]):
        name = next((t["name"] for t in MITRE_TECHNIQUES if t["id"] == tech), tech)
        print(f"    {tech} ({name}): {count}")
    print(f"\nGenerated {len(MITRE_TECHNIQUES)} MITRE techniques -> {MITRE_FILE}")
    print("\nDone!")


if __name__ == "__main__":
    random.seed(42)
    generate()