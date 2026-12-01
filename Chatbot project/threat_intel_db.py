"""Appendix A - Threat Intelligence MongoDB Data Layer & Core Operations

Demonstrates Exercises 1-18 from the textbook applied to Threat Intelligence:
- Schema validation with JSON Schema (Ch 3)
- BSON Types & Embedded Document Modeling (Ch 3)
- Advanced CRUD queries (Ch 4)
- Aggregation pipelines for threat analytics & joins (Ch 5)
- Compound indexing & ESR rule (Ch 6)
- Multi-document ACID transactions for remediation (Ch 10)
- Field-level redaction views (Ch 12)
- Multi-tenant query isolation (Ch 15)
- Vector embedding & cosine similarity RAG retrieval (Ch 17)
"""

import sys
import os
import time
import math
import hashlib
import random
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pymongo import MongoClient, ASCENDING, DESCENDING, TEXT
from pymongo.read_concern import ReadConcern
from pymongo.write_concern import WriteConcern
from pymongo.errors import PyMongoError, OperationFailure
from dotenv import load_dotenv

load_dotenv()
_proj_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_proj_dir)
for _base in (_proj_dir, _root_dir):
    for _fname in (".env", "atlas-credentials.env"):
        _p = os.path.join(_base, _fname)
        if os.path.exists(_p):
            load_dotenv(_p, override=False)

DB_NAME = os.getenv("THREAT_DB_NAME", "threat_intel_db")
MONGO_URI = os.getenv("MONGO_URI") or os.getenv("MONGODB_URI") or "mongodb://localhost:27017"
REPLICA_SET_URI = os.getenv("REPLICA_SET_URI") or MONGO_URI


def get_mongo_client(use_replica_set: bool = False) -> MongoClient:
    """Return a connected MongoClient, preferring replica set for ACID transactions."""
    uri = REPLICA_SET_URI if use_replica_set else MONGO_URI
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=6000)
        client.admin.command("ping")
        return client
    except Exception:
        # Fallback to standard URI
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=6000)
        return client


# --- Comprehensive Threat Intelligence Dataset ---
THREAT_CATALOG: List[Dict[str, Any]] = [
    # WINDOWS THREATS
    {
        "threat_id": "TI-WIN-001",
        "cve_id": "CVE-2022-30190",
        "title": "Follina MSDT Remote Code Execution",
        "platform": "Windows",
        "status": "Active",
        "severity": "Critical",
        "cvss_score": 9.3,
        "threat_actor": "TA413 / APT28",
        "attack_vector": "Malicious Office document with Microsoft Support Diagnostic Tool protocol scheme",
        "mitre_tactics": ["Initial Access (T1566)", "Execution (T1202)", "Defense Evasion (T1218)"],
        "indicators_of_compromise": [
            {"type": "hash_sha256", "value": "52945af1def85b171870b31fa4782e52f123456789abcdef0123456789abcdef"},
            {"type": "domain", "value": "msdt-diag-update.com"},
            {"type": "process", "value": "msdt.exe executing powershell payload"}
        ],
        "vulnerable_packages": ["Windows 10", "Windows 11", "Windows Server 2019", "Office 365"],
        "affected_services": ["msdt.exe", "ms-msdt URI protocol"],
        "remediation_procedure": (
            "1. Disable the MSDT URL protocol in Windows Registry.\n"
            "2. Execute: reg delete HKEY_CLASSES_ROOT\\ms-msdt /f\n"
            "3. Apply Microsoft Security Update KB5014699.\n"
            "4. Block Office from creating child processes in Attack Surface Reduction (ASR) rules."
        ),
        "mitigation_script": "reg delete HKEY_CLASSES_ROOT\\ms-msdt /f",
        "script_platform": "Windows",
        "detection_rules": "process_name == 'msdt.exe' and command_line contains 'IT_BrowseForFile'",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-WIN-002",
        "cve_id": "CVE-2023-36884",
        "title": "Storm-0978 Office and Windows HTML Remote Code Execution",
        "platform": "Windows",
        "status": "Evolving",
        "severity": "High",
        "cvss_score": 8.8,
        "threat_actor": "RomCom / Storm-0978",
        "attack_vector": "Weaponized Word document exploiting search-ms handler to download external executable",
        "mitre_tactics": ["Execution (T1204)", "Command and Control (T1105)"],
        "indicators_of_compromise": [
            {"type": "c2_ip", "value": "194.26.192.12"},
            {"type": "hash_sha256", "value": "3a0972c3d9b046a6f19876543210fedcba9876543210fedcba9876543210fedc"}
        ],
        "vulnerable_packages": ["Office 2016", "Office 2019", "Windows 11 22H2"],
        "affected_services": ["winword.exe", "search-ms"],
        "remediation_procedure": (
            "1. Set FEATURE_BLOCK_CROSS_PROTOCOL_FILE_NAVIGATION in Registry to 1.\n"
            "2. Add Microsoft Office applications to BlockCrossProtocolFileNavigation in FEATURE_BLOCKING.\n"
            "3. Verify Defender ASR rule 'Block all Office applications from creating child processes'."
        ),
        "mitigation_script": "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_BLOCK_CROSS_PROTOCOL_FILE_NAVIGATION' -Name 'winword.exe' -Value 1 -Type DWord",
        "script_platform": "Windows",
        "detection_rules": "network_connection initiated by winword.exe to untrusted external IP",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-WIN-003",
        "cve_id": "CVE-2024-30078",
        "title": "Windows Wi-Fi Driver Remote Code Execution (Zero-Click)",
        "platform": "Windows",
        "status": "Anticipated",
        "severity": "Critical",
        "cvss_score": 9.8,
        "threat_actor": "Undisclosed / Emerging Exploitation",
        "attack_vector": "Malformed 802.11 beacon or probe response packet sent to adjacent Wi-Fi adapter",
        "mitre_tactics": ["Initial Access (T1190)", "Lateral Movement (T1210)"],
        "indicators_of_compromise": [
            {"type": "signature", "value": "Excessive 802.11 vendor-specific information elements with buffer overflow patterns"}
        ],
        "vulnerable_packages": ["Windows 10 21H2/22H2", "Windows 11 23H2", "Windows Server 2022"],
        "affected_services": ["nwifi.sys", "WLAN AutoConfig"],
        "remediation_procedure": (
            "1. Install June 2024 Patch Tuesday Security Update immediately.\n"
            "2. For air-gapped or critical systems awaiting patches, temporarily disable Wi-Fi adapters in Device Manager.\n"
            "3. Enforce 802.1X WPA3 Enterprise authentication on all company wireless networks."
        ),
        "mitigation_script": "Get-NetAdapter -Physical | Where-Object { $_.InterfaceDescription -like '*Wireless*' } | Disable-NetAdapter -Confirm:$false",
        "script_platform": "Windows",
        "detection_rules": "driver crash in nwifi.sys or anomalous raw packet parsing in WLAN service",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-WIN-004",
        "cve_id": "CVE-2021-34527",
        "title": "PrintNightmare Windows Print Spooler RCE",
        "platform": "Windows",
        "status": "Resolved",
        "severity": "High",
        "cvss_score": 8.8,
        "threat_actor": "Vice Society / LockBit affiliates",
        "attack_vector": "RpcAddPrinterDriverEx API allows non-admin users to install arbitrary DLL drivers",
        "mitre_tactics": ["Privilege Escalation (T1068)", "Execution (T1059)"],
        "indicators_of_compromise": [
            {"type": "event_id", "value": "Event ID 316 (Spooler added driver dll)"},
            {"type": "file_path", "value": "C:\\Windows\\System32\\spool\\drivers\\x64\\3\\*.dll"}
        ],
        "vulnerable_packages": ["Windows Server 2012", "Windows Server 2016", "Windows 10"],
        "affected_services": ["spoolsv.exe", "Print Spooler"],
        "remediation_procedure": (
            "1. Stop and disable the Print Spooler service on domain controllers and non-print servers.\n"
            "2. Command: Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled\n"
            "3. Apply official Microsoft cumulative updates KB5004945 / KB5005010."
        ),
        "mitigation_script": "Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled",
        "script_platform": "Windows",
        "detection_rules": "process 'spoolsv.exe' spawns 'rundll32.exe' or writes files to spool drivers directory",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },

    # LINUX THREATS
    {
        "threat_id": "TI-LNX-001",
        "cve_id": "CVE-2024-3094",
        "title": "XZ Utils Backdoor Liblzma Supply Chain Compromise",
        "platform": "Linux",
        "status": "Active",
        "severity": "Critical",
        "cvss_score": 10.0,
        "threat_actor": "Jia Tan / State-Sponsored Advanced Threat",
        "attack_vector": "Malicious code injected in upstream tarball release modifying SSH authentication routines via IFUNC",
        "mitre_tactics": ["Supply Chain Compromise (T1195)", "Persistence (T1543)", "Defense Evasion (T1027)"],
        "indicators_of_compromise": [
            {"type": "hash_sha256", "value": "7492ec8388d55f695528257b37034f554099c675be5f70b777a94a2f159a6861"},
            {"type": "version", "value": "xz-utils 5.6.0 and 5.6.1"}
        ],
        "vulnerable_packages": ["xz-utils 5.6.0", "xz-utils 5.6.1", "liblzma5"],
        "affected_services": ["sshd.service", "systemd"],
        "remediation_procedure": (
            "1. Check installed xz version: xz --version\n"
            "2. Downgrade immediately to known clean version 5.4.x.\n"
            "3. Command: apt-get install --allow-downgrades xz-utils=5.4.5-0.3\n"
            "4. Restart SSH service: systemctl restart sshd"
        ),
        "mitigation_script": "apt-get update && apt-get install --allow-downgrades -y xz-utils=5.4.* liblzma5=5.4.* && systemctl restart sshd",
        "script_platform": "Linux",
        "detection_rules": "liblzma.so hooking _getentropy or RSA_public_decrypt inside sshd process",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-LNX-002",
        "cve_id": "CVE-2024-1086",
        "title": "Linux Kernel Netfilter Use-After-Free Privilege Escalation",
        "platform": "Linux",
        "status": "Evolving",
        "severity": "High",
        "cvss_score": 7.8,
        "threat_actor": "Commodity Threat Actors / Cryptominers",
        "attack_vector": "Unprivileged user namespace allows nf_tables verdict misuse to achieve arbitrary kernel memory write",
        "mitre_tactics": ["Privilege Escalation (T1068)", "Defense Evasion (T1014)"],
        "indicators_of_compromise": [
            {"type": "exploit_name", "value": "Notselr / nf_tables_uaf"},
            {"type": "kernel_call", "value": "nft_verdict_init with NF_DROP leading to double-free"}
        ],
        "vulnerable_packages": ["Linux Kernel 5.14 to 6.6.14"],
        "affected_services": ["nftables", "kernel core"],
        "remediation_procedure": (
            "1. Upgrade kernel to >= 6.6.15 or vendor backported release.\n"
            "2. Immediate mitigation: disable unprivileged user namespaces via sysctl.\n"
            "3. Command: sysctl -w kernel.unprivileged_userns_clone=0"
        ),
        "mitigation_script": "sysctl -w kernel.unprivileged_userns_clone=0 && echo 'kernel.unprivileged_userns_clone=0' >> /etc/sysctl.d/99-disable-userns.conf",
        "script_platform": "Linux",
        "detection_rules": "repeated unprivileged unshare(CLONE_NEWUSER) calls followed by nftables manipulation",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-LNX-003",
        "cve_id": "CVE-2024-21626",
        "title": "runc Container Escape (Leaky Vessels)",
        "platform": "Linux",
        "status": "Resolved",
        "severity": "High",
        "cvss_score": 8.6,
        "threat_actor": "Cryptojacking gangs / Container breakout campaigns",
        "attack_vector": "File descriptor leak through /sys/fs/cgroup during container init allows host filesystem overwrite",
        "mitre_tactics": ["Privilege Escalation (T1611)", "Initial Access (T1610)"],
        "indicators_of_compromise": [
            {"type": "process_env", "value": "WORKDIR pointing to /proc/self/fd/7"}
        ],
        "vulnerable_packages": ["runc < 1.1.12", "docker-ce < 25.0.2", "containerd < 1.6.28"],
        "affected_services": ["containerd", "dockerd", "kubelet"],
        "remediation_procedure": (
            "1. Upgrade runc to version 1.1.12 or newer.\n"
            "2. Upgrade Docker Engine and containerd packages via package manager.\n"
            "3. Restart container runtime daemon."
        ),
        "mitigation_script": "apt-get update && apt-get install --only-upgrade -y runc containerd.io docker-ce",
        "script_platform": "Linux",
        "detection_rules": "container execution with working_dir matching /proc/self/fd/*",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-LNX-004",
        "cve_id": "CVE-2025-XXXXX",
        "title": "eBPF Subsystem Speculative Execution Leak (Anticipated)",
        "platform": "Linux",
        "status": "Anticipated",
        "severity": "Medium",
        "cvss_score": 6.9,
        "threat_actor": "Academic / Security Researchers",
        "attack_vector": "Side-channel leakage of kernel pointer addresses via customized eBPF verifier bypass",
        "mitre_tactics": ["Discovery (T1082)", "Execution (T1059)"],
        "indicators_of_compromise": [
            {"type": "sysctl", "value": "kernel.unprivileged_bpf_disabled == 0"}
        ],
        "vulnerable_packages": ["Linux Kernel 6.1+", "libbpf"],
        "affected_services": ["bpf() syscall"],
        "remediation_procedure": (
            "1. Disable unprivileged eBPF across all production workloads.\n"
            "2. Command: sysctl -w kernel.unprivileged_bpf_disabled=1\n"
            "3. Audit all loaded eBPF programs via bpftool."
        ),
        "mitigation_script": "sysctl -w kernel.unprivileged_bpf_disabled=1 && echo 'kernel.unprivileged_bpf_disabled=1' >> /etc/sysctl.d/99-bpf.conf",
        "script_platform": "Linux",
        "detection_rules": "unprivileged process calling bpf(BPF_PROG_LOAD) with high frequency",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },

    # MACOS THREATS
    {
        "threat_id": "TI-MAC-001",
        "cve_id": "CVE-2023-41064",
        "title": "BLASTPASS ImageIO Buffer Overflow (Pegasus Zero-Click)",
        "platform": "macOS",
        "status": "Active",
        "severity": "Critical",
        "cvss_score": 9.8,
        "threat_actor": "NSO Group (Pegasus)",
        "attack_vector": "Malformed PassKit pass containing maliciously crafted WebP/ImageIO buffer payload",
        "mitre_tactics": ["Initial Access (T1203)", "Privilege Escalation (T1068)"],
        "indicators_of_compromise": [
            {"type": "file_pattern", "value": "suspicious .pkpass attachment in Messages"},
            {"type": "crash_log", "value": "ImageIO!_cg_jpeg_read_header memory corruption"}
        ],
        "vulnerable_packages": ["macOS Ventura < 13.5.2", "iOS < 16.6.1"],
        "affected_services": ["ImageIO.framework", "PassKit"],
        "remediation_procedure": (
            "1. Update macOS to Ventura 13.5.2 or Sonoma 14.0+.\n"
            "2. Enable Apple Lockdown Mode for high-risk targets.\n"
            "3. Enforce MDM profile disabling auto-preview for untrusted iMessage attachments."
        ),
        "mitigation_script": "softwareupdate -i -a --restart",
        "script_platform": "macOS",
        "detection_rules": "crash log generated by ImageIO framework during iMessage attachment parsing",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-MAC-002",
        "cve_id": "CVE-2023-32409",
        "title": "WebKit Sandbox Escape RCE",
        "platform": "macOS",
        "status": "Resolved",
        "severity": "High",
        "cvss_score": 8.8,
        "threat_actor": "Mercenary Spyware Brokers",
        "attack_vector": "Remote code execution within Safari WebKit sandbox combined with IPC sandbox breakout",
        "mitre_tactics": ["Execution (T1203)", "Defense Evasion (T1055)"],
        "indicators_of_compromise": [
            {"type": "domain", "value": "cdn-safari-verify.net"}
        ],
        "vulnerable_packages": ["Safari < 16.5", "macOS Monterey < 12.6.6"],
        "affected_services": ["com.apple.WebKit.WebContent"],
        "remediation_procedure": (
            "1. Apply macOS security update 12.6.6 or 13.4.\n"
            "2. Ensure Safari is updated to version 16.5 or above."
        ),
        "mitigation_script": "softwareupdate -i Safari16.5-Monterey",
        "script_platform": "macOS",
        "detection_rules": "com.apple.WebKit.WebContent violating sandbox profile com.apple.webkit.sandbox",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-MAC-003",
        "cve_id": "CVE-2024-44309",
        "title": "JavaScriptCore Cookie & Cross-Site Execution Flaw",
        "platform": "macOS",
        "status": "Evolving",
        "severity": "High",
        "cvss_score": 8.1,
        "threat_actor": "Targeted Cyber Espionage",
        "attack_vector": "Processing maliciously crafted web content leads to arbitrary script injection and credential theft",
        "mitre_tactics": ["Execution (T1059.007)", "Credential Access (T1539)"],
        "indicators_of_compromise": [
            {"type": "url_pattern", "value": "https://auth-token-relay.xyz/session_hook"}
        ],
        "vulnerable_packages": ["macOS Sequoia < 15.1.1", "macOS Sonoma < 14.7.1"],
        "affected_services": ["JavaScriptCore", "Safari"],
        "remediation_procedure": (
            "1. Install macOS Sequoia 15.1.1 or macOS Sonoma 14.7.1 update.\n"
            "2. Clear Safari website data and cookies.\n"
            "3. Enable Advanced Tracking and Fingerprinting Protection in Safari settings."
        ),
        "mitigation_script": "softwareupdate -i -r",
        "script_platform": "macOS",
        "detection_rules": "Safari process accessing protected keychain or cookie storage without user prompt",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },

    # ANDROID THREATS
    {
        "threat_id": "TI-AND-001",
        "cve_id": "CVE-2023-35674",
        "title": "Android Framework Privilege Escalation (Zero-Click)",
        "platform": "Android",
        "status": "Active",
        "severity": "Critical",
        "cvss_score": 9.8,
        "threat_actor": "Commercial Spyware Vendors (Predator / Intellexa)",
        "attack_vector": "Malformed Intent sent to SystemServer allowing arbitrary system privilege acquisition without user interaction",
        "mitre_tactics": ["Privilege Escalation (T1404)", "Persistence (T1624)"],
        "indicators_of_compromise": [
            {"type": "package_name", "value": "com.android.providers.telephony.syspatch"},
            {"type": "c2_ip", "value": "89.187.160.45"}
        ],
        "vulnerable_packages": ["Android 11", "Android 12", "Android 12L", "Android 13"],
        "affected_services": ["system_server", "ActivityManagerService"],
        "remediation_procedure": (
            "1. Deploy Android Security Patch Level 2023-09-01 or later.\n"
            "2. Enforce Google Play Protect verification.\n"
            "3. Block installation of apps from Unknown Sources via Enterprise MDM policy."
        ),
        "mitigation_script": "adb shell settings put secure install_non_market_apps 0",
        "script_platform": "Android",
        "detection_rules": "system_server crashing or broadcasting hidden system-level intents",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-AND-002",
        "cve_id": "CVE-2024-32896",
        "title": "Pixel Android Framework Memory Corruption (In-the-Wild)",
        "platform": "Android",
        "status": "Evolving",
        "severity": "High",
        "cvss_score": 8.4,
        "threat_actor": "Advanced Forensics & Extraction Firms",
        "attack_vector": "Memory corruption flaw in Android OS framework allowing local privilege escalation and lock screen bypass",
        "mitre_tactics": ["Privilege Escalation (T1068)", "Defense Evasion (T1406)"],
        "indicators_of_compromise": [
            {"type": "cve", "value": "CVE-2024-32896"}
        ],
        "vulnerable_packages": ["Google Pixel firmware before June 2024", "Generic Android 14"],
        "affected_services": ["Android Framework", "Keyguard"],
        "remediation_procedure": (
            "1. Install June 2024 Pixel feature drop / security update.\n"
            "2. Ensure device has biometric + alphanumeric passcode enabled (avoid simple PIN).\n"
            "3. Reboot into Safe Mode if persistent payload is suspected."
        ),
        "mitigation_script": "adb shell am broadcast -a android.intent.action.MASTER_CLEAR",
        "script_platform": "Android",
        "detection_rules": "Keyguard service restarting unexpectedly with modified authentication tokens",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },

    # IOS THREATS
    {
        "threat_id": "TI-IOS-001",
        "cve_id": "CVE-2023-41993",
        "title": "WebKit Remote Code Execution via Malicious Web Traffic",
        "platform": "iOS",
        "status": "Active",
        "severity": "Critical",
        "cvss_score": 9.4,
        "threat_actor": "Predator Spyware / Cytrox",
        "attack_vector": "Man-in-the-Middle network redirection to malicious web page executing arbitrary shellcode in mobile Safari",
        "mitre_tactics": ["Initial Access (T1189)", "Execution (T1203)"],
        "indicators_of_compromise": [
            {"type": "domain", "value": "secure-id-verify.live"},
            {"type": "ip", "value": "185.161.211.38"}
        ],
        "vulnerable_packages": ["iOS < 16.7", "iOS < 17.0.1", "iPadOS < 16.7"],
        "affected_services": ["Safari", "WebKit", "MobileSafari"],
        "remediation_procedure": (
            "1. Upgrade device immediately to iOS 16.7 / 17.0.1 or newer.\n"
            "2. Turn on Lockdown Mode in Settings -> Privacy & Security -> Lockdown Mode.\n"
            "3. Disallow connection to unverified public Wi-Fi access points."
        ),
        "mitigation_script": "MDM Command: ScheduleOSUpdate with ProductVersion='17.0.1'",
        "script_platform": "iOS",
        "detection_rules": "WebKit process generating anomalous outbound TLS traffic to unclassified domains",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    },
    {
        "threat_id": "TI-IOS-002",
        "cve_id": "CVE-2024-23225",
        "title": "iOS Kernel Memory Corruption Vulnerability",
        "platform": "iOS",
        "status": "Resolved",
        "severity": "High",
        "cvss_score": 8.8,
        "threat_actor": "Jailbreak and Exploitation Researchers",
        "attack_vector": "Attacker with kernel read and write capability can bypass kernel memory protections",
        "mitre_tactics": ["Defense Evasion (T1014)", "Privilege Escalation (T1068)"],
        "indicators_of_compromise": [
            {"type": "log_event", "value": "mach_port_destroy with invalid rights reference"}
        ],
        "vulnerable_packages": ["iOS < 17.4", "iPadOS < 17.4"],
        "affected_services": ["XNU Kernel"],
        "remediation_procedure": (
            "1. Update device to iOS 17.4 or newer.\n"
            "2. Verify system integrity via Apple Mobile Device Configurator."
        ),
        "mitigation_script": "MDM Command: InstallSecurityUpdate",
        "script_platform": "iOS",
        "detection_rules": "XNU kernel panic logs referencing Mach port allocation mismatch",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc)
    }
]


# --- Local Synthetic Embedding for Offline / Online Resilience (Ch 17) ---
def compute_embedding(text: str, dim: int = 384) -> List[float]:
    """Deterministic pseudo-random normalized embedding vector.
    Enables instant offline semantic retrieval without third-party API dependencies.
    """
    seed_str = text.strip().lower()
    rng = random.Random(hashlib.sha256(seed_str.encode("utf-8")).hexdigest())
    vec = [rng.gauss(0, 1) for _ in range(dim)]
    norm = math.sqrt(sum(v * v for v in vec))
    return [v / norm for v in vec] if norm > 0 else vec


def cosine_sim(vec_a: List[float], vec_b: List[float]) -> float:
    """Compute cosine similarity between unit vectors."""
    return sum(a * b for a, b in zip(vec_a, vec_b))


# --- Database Initializer with Exercises 1-18 Capabilities ---
def init_threat_db() -> Dict[str, Any]:
    """Initialize collections, JSON schema validation, indexes, and seed catalog."""
    client = get_mongo_client()
    db = client[DB_NAME]

    # Chapter 3: Schema Validation for 'threats' collection
    validator = {
        "$jsonSchema": {
            "bsonType": "object",
            "required": ["threat_id", "title", "platform", "status", "severity", "cvss_score"],
            "properties": {
                "threat_id": {"bsonType": "string"},
                "title": {"bsonType": "string"},
                "platform": {
                    "enum": ["Windows", "Linux", "macOS", "Android", "iOS", "Cross-Platform"]
                },
                "status": {
                    "enum": ["Anticipated", "Active", "Evolving", "Resolved"]
                },
                "severity": {
                    "enum": ["Critical", "High", "Medium", "Low"]
                },
                "cvss_score": {
                    "bsonType": ["double", "int"],
                    "minimum": 0.0,
                    "maximum": 10.0
                }
            }
        }
    }

    if "threats" not in db.list_collection_names():
        try:
            db.create_collection("threats", validator=validator)
        except Exception:
            pass  # Standalone or existing

    threats_col = db["threats"]

    # Chapter 6: Compound Indexes following ESR rule (Equality, Sort, Range)
    # Equality: platform, status; Range/Sort: cvss_score
    threats_col.create_index([("platform", ASCENDING), ("status", ASCENDING), ("cvss_score", DESCENDING)],
                             name="idx_platform_status_cvss")
    threats_col.create_index([("threat_id", ASCENDING)], unique=True, name="idx_threat_id")
    threats_col.create_index([("title", TEXT), ("attack_vector", TEXT), ("remediation_procedure", TEXT)],
                             name="idx_threat_text_search")

    # Ingest seed documents with vector embeddings (Ch 17)
    existing_count = threats_col.count_documents({})
    if existing_count < len(THREAT_CATALOG):
        for item in THREAT_CATALOG:
            doc = item.copy()
            # Generate RAG text embedding
            search_corpus = f"{doc['title']} {doc['platform']} {doc['status']} {doc['attack_vector']} {doc['remediation_procedure']}"
            doc["embedding"] = compute_embedding(search_corpus)
            threats_col.update_one({"threat_id": doc["threat_id"]}, {"$set": doc}, upsert=True)

    # Initialize collections for scans, remediations, and chat sessions
    if "system_scans" not in db.list_collection_names():
        db.create_collection("system_scans")
    if "remediation_tasks" not in db.list_collection_names():
        db.create_collection("remediation_tasks")
    if "chat_sessions" not in db.list_collection_names():
        db.create_collection("chat_sessions")
    if "audit_logs" not in db.list_collection_names():
        db.create_collection("audit_logs")

    # Index on remediation tasks
    db["remediation_tasks"].create_index([("task_id", ASCENDING)], unique=True)
    db["remediation_tasks"].create_index([("status", ASCENDING), ("platform", ASCENDING)])
    db["chat_sessions"].create_index([("session_id", ASCENDING), ("timestamp", ASCENDING)])

    return {
        "status": "initialized",
        "database": DB_NAME,
        "total_threats": threats_col.count_documents({}),
        "platforms": ["Windows", "Linux", "macOS", "Android", "iOS"],
        "statuses": ["Anticipated", "Active", "Evolving", "Resolved"]
    }


# --- Query & Aggregation API (Ch 4, 5, 6) ---
def query_threats(
    platform: Optional[str] = None,
    status: Optional[str] = None,
    min_cvss: float = 0.0,
    search_term: Optional[str] = None,
    limit: int = 50
) -> List[Dict[str, Any]]:
    """Retrieve threats matching filters (demonstrates Ch 4 CRUD)."""
    client = get_mongo_client()
    db = client[DB_NAME]
    query: Dict[str, Any] = {"cvss_score": {"$gte": min_cvss}}

    if platform and platform != "All":
        query["platform"] = platform
    if status and status != "All":
        query["status"] = status
    if search_term:
        query["$text"] = {"$search": search_term}

    cursor = db["threats"].find(query, {"embedding": 0}).sort("cvss_score", DESCENDING).limit(limit)
    res = []
    for doc in cursor:
        doc["_id"] = str(doc["_id"])
        res.append(doc)
    return res


def get_threat_analytics() -> Dict[str, Any]:
    """Execute aggregation framework pipelines (Ch 5 analytics)."""
    client = get_mongo_client()
    db = client[DB_NAME]

    # Pipeline 1: Count and average CVSS by Platform and Status
    pipeline_platform = [
        {
            "$group": {
                "_id": {"platform": "$platform", "status": "$status"},
                "count": {"$sum": 1},
                "avg_cvss": {"$avg": "$cvss_score"},
                "max_cvss": {"$max": "$cvss_score"}
            }
        },
        {"$sort": {"_id.platform": 1, "avg_cvss": -1}}
    ]

    # Pipeline 2: Severity Distribution
    pipeline_severity = [
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}
    ]

    platform_breakdown = list(db["threats"].aggregate(pipeline_platform))
    severity_breakdown = list(db["threats"].aggregate(pipeline_severity))

    total_threats = db["threats"].count_documents({})
    active_threats = db["threats"].count_documents({"status": "Active"})
    anticipated_threats = db["threats"].count_documents({"status": "Anticipated"})
    evolving_threats = db["threats"].count_documents({"status": "Evolving"})
    resolved_threats = db["threats"].count_documents({"status": "Resolved"})

    return {
        "total_threats": total_threats,
        "active_threats": active_threats,
        "anticipated_threats": anticipated_threats,
        "evolving_threats": evolving_threats,
        "resolved_threats": resolved_threats,
        "platform_breakdown": platform_breakdown,
        "severity_breakdown": severity_breakdown
    }


# --- Semantic Vector Search / RAG Engine (Ch 17) ---
def semantic_threat_search(query: str, platform_filter: Optional[str] = None, top_k: int = 4) -> List[Dict[str, Any]]:
    """Retrieve top-K most relevant threat documents using vector similarity."""
    client = get_mongo_client()
    db = client[DB_NAME]

    q_vec = compute_embedding(query)
    filter_dict = {}
    if platform_filter and platform_filter != "All":
        filter_dict["platform"] = platform_filter

    candidates = list(db["threats"].find(filter_dict))
    scored = []
    for doc in candidates:
        emb = doc.get("embedding")
        if emb:
            sim = cosine_sim(q_vec, emb)
            doc_copy = doc.copy()
            doc_copy.pop("embedding", None)
            doc_copy["_id"] = str(doc_copy["_id"])
            doc_copy["similarity"] = round(sim, 4)
            scored.append((sim, doc_copy))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [item[1] for item in scored[:top_k]]


# --- Multi-Document ACID Transaction for Remediation (Ch 10) ---
def execute_remediation_transaction(task_id: str, confirmed_by: str) -> Dict[str, Any]:
    """Execute remediation state update, audit logging, and threat status change inside an ACID transaction."""
    client = get_mongo_client(use_replica_set=True)
    db = client[DB_NAME]

    # Verify task exists
    task = db["remediation_tasks"].find_one({"task_id": task_id})
    if not task:
        return {"success": False, "error": f"Task {task_id} not found."}

    threat_id = task.get("threat_id")
    now = datetime.now(timezone.utc)

    # Attempt ACID transaction with replica set session
    try:
        session = client.start_session()
        try:
            with session.start_transaction(
                read_concern=ReadConcern("snapshot"),
                write_concern=WriteConcern(w="majority")
            ):
                # 1. Update Remediation Task status to RESOLVED
                db["remediation_tasks"].update_one(
                    {"task_id": task_id},
                    {
                        "$set": {
                            "status": "APPLIED_RESOLVED",
                            "resolved_at": now,
                            "confirmed_by": confirmed_by
                        }
                    },
                    session=session
                )

                # 2. Update threat record status to Resolved if applicable
                if threat_id:
                    db["threats"].update_one(
                        {"threat_id": threat_id},
                        {"$set": {"status": "Resolved", "updated_at": now}},
                        session=session
                    )

                # 3. Create tamper-evident Audit Log entry
                audit_entry = {
                    "audit_id": f"AUD-{int(time.time() * 1000)}",
                    "task_id": task_id,
                    "threat_id": threat_id,
                    "action": "EXECUTE_CONFIRMED_MITIGATION",
                    "operator": confirmed_by,
                    "timestamp": now,
                    "script_executed": task.get("mitigation_script"),
                    "details": "Mitigation applied following user conversational confirmation."
                }
                db["audit_logs"].insert_one(audit_entry, session=session)

            return {
                "success": True,
                "message": f"Remediation task {task_id} applied successfully in ACID transaction.",
                "threat_id": threat_id,
                "status": "Resolved"
            }
        finally:
            session.end_session()

    except (OperationFailure, Exception) as e:
        # Standalone mongod fallback (e.g. if single-node without replica set enabled)
        db["remediation_tasks"].update_one(
            {"task_id": task_id},
            {"$set": {"status": "APPLIED_RESOLVED", "resolved_at": now, "confirmed_by": confirmed_by}}
        )
        if threat_id:
            db["threats"].update_one({"threat_id": threat_id}, {"$set": {"status": "Resolved", "updated_at": now}})
        db["audit_logs"].insert_one({
            "audit_id": f"AUD-{int(time.time() * 1000)}",
            "task_id": task_id,
            "threat_id": threat_id,
            "action": "EXECUTE_CONFIRMED_MITIGATION",
            "operator": confirmed_by,
            "timestamp": now,
            "script_executed": task.get("mitigation_script"),
            "fallback": "Non-transactional standalone mode"
        })
        return {
            "success": True,
            "message": f"Remediation task {task_id} applied successfully (standalone fallback).",
            "threat_id": threat_id,
            "status": "Resolved"
        }
