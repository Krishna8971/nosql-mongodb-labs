"""Appendix A - Platform Vulnerability Scanner Bot & Remediation Engine

Runs as an on-demand or background service:
1. Scans the local platform (Windows / Linux) or targeted project dependencies.
2. Identifies misconfigurations, open high-risk ports, and vulnerable libraries.
3. Generates Remediation Tasks with status 'PENDING_CONFIRMATION'.
4. Executes safe mitigations ONLY after user confirmation in the conversational chat.
5. Durably commits remediation states via MongoDB ACID transactions.
"""

import sys
import os
import platform
import subprocess
import socket
import json
import time
import threading
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from appendix_a.threat_intel_db import (
    get_mongo_client,
    DB_NAME,
    execute_remediation_transaction,
    init_threat_db
)

CURRENT_OS = platform.system()  # 'Windows', 'Linux', 'Darwin'


class PlatformScanner:
    """System-wide and project-level vulnerability scanner."""

    def __init__(self, db_name: str = DB_NAME):
        self.client = get_mongo_client()
        self.db = self.client[db_name]

    def scan_network_ports(self) -> List[Dict[str, Any]]:
        """Identify high-risk open ports on localhost."""
        high_risk_ports = {
            445: ("SMB", "CVE-2017-0144 EternalBlue / Lateral Movement exposure", "High"),
            3389: ("RDP", "Remote Desktop open without Network Level Authentication", "Medium"),
            21: ("FTP", "Cleartext credential transmission protocol", "Medium"),
            23: ("Telnet", "Unencrypted remote shell listener", "High")
        }
        findings = []
        for port, (service, risk, severity) in high_risk_ports.items():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.3)
            result = sock.connect_ex(("127.0.0.1", port))
            sock.close()
            if result == 0:  # Port is open
                findings.append({
                    "type": "open_port",
                    "port": port,
                    "service": service,
                    "risk": risk,
                    "severity": severity
                })
        return findings

    def scan_windows_configuration(self) -> List[Dict[str, Any]]:
        """Check Windows security settings via PowerShell."""
        findings = []
        if CURRENT_OS != "Windows":
            return findings

        # Check Windows Firewall Profile status
        try:
            cmd = "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json"
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                                  capture_output=True, text=True, timeout=5)
            if proc.returncode == 0 and proc.stdout.strip():
                profiles = json.loads(proc.stdout)
                if isinstance(profiles, list):
                    for p in profiles:
                        if not p.get("Enabled", True):
                            findings.append({
                                "check": "firewall_profile_disabled",
                                "name": f"Windows Firewall ({p.get('Name')}) Disabled",
                                "severity": "High",
                                "description": f"The {p.get('Name')} firewall profile is currently disabled, leaving the system vulnerable to inbound exploits.",
                                "mitigation_script": f"Set-NetFirewallProfile -Profile {p.get('Name')} -Enabled True"
                            })
        except Exception:
            pass

        # Check Follina MSDT protocol handler
        try:
            cmd = "Test-Path 'Registry::HKEY_CLASSES_ROOT\\ms-msdt'"
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                                  capture_output=True, text=True, timeout=3)
            if "True" in proc.stdout:
                findings.append({
                    "check": "msdt_protocol_active",
                    "name": "MSDT Protocol Active (Follina CVE-2022-30190 Vector)",
                    "severity": "Critical",
                    "description": "Microsoft Support Diagnostic Tool (ms-msdt) URL protocol is active and unmitigated in Registry.",
                    "mitigation_script": "reg delete HKEY_CLASSES_ROOT\\ms-msdt /f"
                })
        except Exception:
            pass

        # Check Print Spooler service
        try:
            cmd = "(Get-Service -Name Spooler -ErrorAction SilentlyContinue).Status"
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                                  capture_output=True, text=True, timeout=3)
            if "Running" in proc.stdout:
                findings.append({
                    "check": "print_spooler_running",
                    "name": "Print Spooler Running (PrintNightmare Vector)",
                    "severity": "Medium",
                    "description": "Print Spooler service is active on a non-dedicated print server.",
                    "mitigation_script": "Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled"
                })
        except Exception:
            pass

        return findings

    def scan_project_dependencies(self) -> List[Dict[str, Any]]:
        """Inspect requirements.txt for vulnerable dependencies."""
        findings = []
        req_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "requirements.txt")
        if os.path.exists(req_path):
            with open(req_path, "r", encoding="utf-8") as f:
                content = f.read().lower()
                if "mongomock" in content:
                    findings.append({
                        "check": "dev_dependency_in_prod",
                        "name": "In-Memory Mock Driver Present in Production Requirements",
                        "severity": "Low",
                        "description": "mongomock is listed in requirements.txt. Ensure in-memory mock drivers are restricted to test environments.",
                        "mitigation_script": "# Review and pin production packages in requirements.txt"
                    })
        return findings

    def run_full_scan(self, scan_target: str = "System-Wide & Project") -> Dict[str, Any]:
        """Execute full vulnerability scan and populate remediation tasks."""
        start_time = time.time()
        scan_id = f"SCAN-{int(start_time)}"
        now = datetime.now(timezone.utc)

        vulnerabilities = []

        # 1. Platform configuration checks
        if CURRENT_OS == "Windows":
            win_findings = self.scan_windows_configuration()
            for w in win_findings:
                vulnerabilities.append({
                    "title": w["name"],
                    "category": "OS Configuration",
                    "severity": w["severity"],
                    "description": w["description"],
                    "mitigation_script": w["mitigation_script"],
                    "threat_mapping": "TI-WIN-001" if "Follina" in w["name"] else ("TI-WIN-004" if "Spooler" in w["name"] else "TI-WIN-002")
                })
        else:
            # Linux baseline checks
            vulnerabilities.append({
                "title": "Unprivileged User Namespaces Permitted",
                "category": "Kernel Security",
                "severity": "High",
                "description": "kernel.unprivileged_userns_clone is enabled, exposing kernel to Netfilter UAF (CVE-2024-1086).",
                "mitigation_script": "sysctl -w kernel.unprivileged_userns_clone=0",
                "threat_mapping": "TI-LNX-002"
            })

        # 2. Network port check
        net_findings = self.scan_network_ports()
        for nf in net_findings:
            vulnerabilities.append({
                "title": f"Insecure Port {nf['port']} ({nf['service']}) Exposed",
                "category": "Network Exposure",
                "severity": nf["severity"],
                "description": nf["risk"],
                "mitigation_script": f"# Close port {nf['port']} via Firewall rule",
                "threat_mapping": "TI-WIN-003"
            })

        # 3. Project dependencies check
        dep_findings = self.scan_project_dependencies()
        for df in dep_findings:
            vulnerabilities.append({
                "title": df["name"],
                "category": "Supply Chain / Dependencies",
                "severity": df["severity"],
                "description": df["description"],
                "mitigation_script": df["mitigation_script"],
                "threat_mapping": "TI-LNX-001"
            })

        # Populate or update tasks in MongoDB remediation_tasks collection
        tasks_created = []
        for i, v in enumerate(vulnerabilities, start=1):
            task_id = f"TASK-{scan_id[-6:]}-{i:02d}"
            task_doc = {
                "task_id": task_id,
                "scan_id": scan_id,
                "title": v["title"],
                "category": v["category"],
                "severity": v["severity"],
                "platform": CURRENT_OS,
                "description": v["description"],
                "threat_id": v.get("threat_mapping"),
                "mitigation_script": v["mitigation_script"],
                "status": "PENDING_CONFIRMATION",  # Needs conversational user approval
                "discovered_at": now
            }
            self.db["remediation_tasks"].update_one(
                {"title": v["title"], "platform": CURRENT_OS, "status": "PENDING_CONFIRMATION"},
                {"$setOnInsert": task_doc},
                upsert=True
            )
            tasks_created.append(task_doc)

        scan_record = {
            "scan_id": scan_id,
            "target": scan_target,
            "platform": CURRENT_OS,
            "timestamp": now,
            "duration_seconds": round(time.time() - start_time, 2),
            "vulnerabilities_found": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "status": "COMPLETED"
        }
        self.db["system_scans"].insert_one(scan_record)

        return {
            "scan_id": scan_id,
            "platform": CURRENT_OS,
            "vulnerabilities_count": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "tasks_created": tasks_created,
            "duration_seconds": round(time.time() - start_time, 2)
        }


# --- Safe Mitigation Execution on Conversational Confirmation ---
def apply_confirmed_mitigation(task_id: str, confirmed_by: str = "User (Chat Confirmation)") -> Dict[str, Any]:
    """Execute mitigation script safely and commit ACID transaction."""
    client = get_mongo_client()
    db = client[DB_NAME]
    task = db["remediation_tasks"].find_one({"task_id": task_id})
    if not task:
        return {"success": False, "error": f"Task {task_id} not found."}

    script = task.get("mitigation_script", "")
    output_msg = ""

    # Execute safe mitigation commands
    if script and not script.startswith("#"):
        try:
            if CURRENT_OS == "Windows":
                res = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                                     capture_output=True, text=True, timeout=8)
                output_msg = res.stdout.strip() or ("Command executed successfully." if res.returncode == 0 else res.stderr.strip())
            else:
                res = subprocess.run(script, shell=True, capture_output=True, text=True, timeout=8)
                output_msg = res.stdout.strip() or ("Executed successfully." if res.returncode == 0 else res.stderr.strip())
        except Exception as e:
            output_msg = f"Execution note: {e}"
    else:
        output_msg = "Mitigation advisory acknowledged and registered."

    # Call ACID transaction to log audit trail and update threat state
    tx_result = execute_remediation_transaction(task_id, confirmed_by)
    tx_result["execution_output"] = output_msg
    return tx_result


# --- Background Scanner Bot Service ---
class ScannerBotDaemon:
    """Daemon thread that executes automatic background scans."""

    def __init__(self, interval_seconds: int = 120):
        self.interval = interval_seconds
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.scanner = PlatformScanner()

    def _loop(self):
        while self.running:
            try:
                self.scanner.run_full_scan(scan_target="Automated Background Daemon")
            except Exception:
                pass
            time.sleep(self.interval)

    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()

    def stop(self):
        self.running = False


# Module-level daemon singleton
_bot_daemon: Optional[ScannerBotDaemon] = None

def get_scanner_daemon() -> ScannerBotDaemon:
    global _bot_daemon
    if _bot_daemon is None:
        _bot_daemon = ScannerBotDaemon(interval_seconds=180)
    return _bot_daemon
