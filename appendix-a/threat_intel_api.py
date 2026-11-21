"""Appendix A - FastAPI Threat Intelligence & Remediation Bot Backend

Endpoints:
  - GET  /health               : System health & MongoDB connection status
  - GET  /threats              : Filter threats by platform, status, CVSS score
  - GET  /threats/analytics    : Aggregation framework analytics (Ch 5)
  - POST /scan                 : Trigger platform vulnerability audit
  - GET  /scans                : Retrieve recent scan records
  - GET  /remediations         : View pending and resolved remediation tasks
  - POST /remediations/{id}/apply : Apply confirmed remediation
  - POST /chat                 : Conversational RAG Q&A with conversational confirmation for fixes
  - GET  /sessions             : List previous chat sessions
  - GET  /sessions/{id}        : Retrieve session chat history
"""

import os
import sys
import time
import uuid
import re
import platform
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from contextlib import asynccontextmanager

CURRENT_OS = platform.system()

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from appendix_a.threat_intel_db import (
    get_mongo_client,
    DB_NAME,
    init_threat_db,
    query_threats,
    get_threat_analytics,
    semantic_threat_search
)
from appendix_a.scanner_bot import PlatformScanner, apply_confirmed_mitigation, get_scanner_daemon
from appendix_a.llm_engine import call_nvidia_llm, DEFAULT_MODEL

load_dotenv()

# Initialize Database on Startup
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB collections, schemas, seed data
    init_threat_db()
    # Start background vulnerability scanning daemon
    daemon = get_scanner_daemon()
    daemon.start()
    yield
    daemon.stop()

app = FastAPI(
    title="Threat Intelligence & Automated Mitigation Bot API",
    description="NoSQL MongoDB Capstone - Anticipated, Active, Evolving & Resolved Threat Platform",
    version="2.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Request & Response Models ---
class ChatMessageRequest(BaseModel):
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    message: str
    platform: Optional[str] = "All"
    operator_name: Optional[str] = "Security Analyst"


class RemediationConfirmRequest(BaseModel):
    operator_name: Optional[str] = "Security Analyst"


# --- Heuristic / SLM Reasoning Engine (Guaranteed Offline / Online Operation) ---
def generate_threat_intelligence_response(
    user_msg: str,
    platform: str,
    session_id: str,
    retrieved_threats: List[Dict[str, Any]],
    pending_tasks: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Conversational intelligence engine with state tracking and conversational confirmation."""
    msg_lower = user_msg.lower().strip()
    client = get_mongo_client()
    db = client[DB_NAME]

    # 1. Check if user is confirming a pending remediation
    is_confirmation = msg_lower in ["yes", "confirm", "proceed", "apply fix", "mitigate", "do it"]
    if is_confirmation:
        # Check if there is a pending confirmation registered for this session
        last_bot_msg = db["chat_sessions"].find_one(
            {"session_id": session_id, "sender": "assistant", "awaiting_confirmation": True},
            sort=[("timestamp", -1)]
        )
        if last_bot_msg and "target_task_id" in last_bot_msg:
            task_id = last_bot_msg["target_task_id"]
            result = apply_confirmed_mitigation(task_id, confirmed_by=f"Session {session_id[:8]}")
            if result.get("success"):
                response_text = (
                    f"### 🛡️ Mitigation Applied Successfully!\n\n"
                    f"- **Task ID:** `{task_id}`\n"
                    f"- **Threat Status:** Updated to **Resolved**\n"
                    f"- **ACID Transaction:** Committed durably across MongoDB nodes\n"
                    f"- **Audit Record:** Generated in `audit_logs`\n"
                    f"- **Execution Details:** {result.get('execution_output', 'Applied')}\n\n"
                    f"The vulnerability has been neutralized and the system state verified."
                )
            else:
                response_text = f"❌ **Mitigation Error:** {result.get('error', 'Execution failed')}"

            # Clear awaiting confirmation
            db["chat_sessions"].update_one(
                {"_id": last_bot_msg["_id"]},
                {"$set": {"awaiting_confirmation": False}}
            )
            return {"response": response_text, "citations": [], "awaiting_confirmation": False}

    # 2. Check if user wants to scan the system
    if any(k in msg_lower for k in ["scan", "audit", "find vulnerabilities", "check system"]):
        scanner = PlatformScanner()
        scan_res = scanner.run_full_scan(scan_target="Conversational Request")
        tasks = scan_res["tasks_created"]

        if not tasks:
            response_text = (
                f"### 🛡️ System Scan Complete (Platform: {scan_res['platform']})\n\n"
                f"No immediate high-risk misconfigurations were identified. All baseline security controls are active."
            )
        else:
            first_task = tasks[0]
            response_text = (
                f"### 🔍 Scan Completed: {scan_res['vulnerabilities_count']} Issues Identified\n\n"
                f"**Host Platform:** `{scan_res['platform']}`\n\n"
            )
            for t in tasks:
                response_text += (
                    f"- **[{t['severity'].upper()}] {t['title']}**\n"
                    f"  - **Task ID:** `{t['task_id']}`\n"
                    f"  - **Details:** {t['description']}\n"
                    f"  - **Remediation Script:** `{t['mitigation_script']}`\n\n"
                )
            response_text += (
                f"---\n"
                f"⚠️ **Action Required:** Would you like me to mitigate **`{first_task['task_id']}`** ({first_task['title']})?\n\n"
                f"Please reply with **'yes'** or **'confirm'** to execute the safe mitigation."
            )
            return {
                "response": response_text,
                "citations": [],
                "awaiting_confirmation": True,
                "target_task_id": first_task["task_id"]
            }

    # 3. Check if user wants to fix a specific task
    fix_match = re.search(r"(?:fix|mitigate|remediate|apply)\s+(task-[a-z0-9\-]+)", msg_lower)
    if fix_match:
        requested_task_id = fix_match.group(1).upper()
        target_task = db["remediation_tasks"].find_one({"task_id": requested_task_id})
        if target_task:
            response_text = (
                f"### ⚠️ Remediation Confirmation Required\n\n"
                f"You have requested to mitigate:\n"
                f"- **Task:** `{target_task['task_id']}` - {target_task['title']}\n"
                f"- **Severity:** {target_task['severity']}\n"
                f"- **Proposed Script:** `{target_task['mitigation_script']}`\n\n"
                f"**Conversational Confirmation:** Type **'confirm'** or **'yes'** to commit this mitigation."
            )
            return {
                "response": response_text,
                "citations": [],
                "awaiting_confirmation": True,
                "target_task_id": target_task["task_id"]
            }

    # 4. General Threat Intelligence Q&A across Anticipated / Active / Evolving / Resolved
    categories = []
    if "anticipated" in msg_lower:
        categories.append("Anticipated")
    if "active" in msg_lower:
        categories.append("Active")
    if "evolving" in msg_lower:
        categories.append("Evolving")
    if "resolved" in msg_lower or "mitigated" in msg_lower:
        categories.append("Resolved")

    # Match platform
    detected_platform = platform
    for p in ["windows", "linux", "macos", "android", "ios"]:
        if p in msg_lower:
            detected_platform = p.capitalize() if p != "macos" else "macOS" if p == "macos" else "iOS" if p == "ios" else p.capitalize()

    # Query matching threats
    filter_q: Dict[str, Any] = {}
    if detected_platform and detected_platform != "All":
        filter_q["platform"] = detected_platform
    if categories:
        filter_q["status"] = {"$in": categories}

    matched_threats = list(db["threats"].find(filter_q).sort("cvss_score", -1).limit(5))
    if not matched_threats:
        matched_threats = retrieved_threats[:3]

    # 4. Invoke Smart NVIDIA NIM LLM / SLM with MongoDB RAG context
    llm_res = call_nvidia_llm(
        user_query=user_msg,
        retrieved_threats=matched_threats,
        platform_scope=detected_platform
    )

    if llm_res.get("success") and llm_res.get("content"):
        response_text = llm_res["content"]
        # If there's an active threat with a mitigation script, register a pending confirmation
        for t in matched_threats:
            if t.get("status") in ["Active", "Evolving"] and t.get("mitigation_script"):
                task_id = f"TASK-{t['threat_id']}"
                db["remediation_tasks"].update_one(
                    {"task_id": task_id},
                    {"$set": {
                        "task_id": task_id,
                        "threat_id": t["threat_id"],
                        "title": f"Mitigation for {t['title']}",
                        "platform": t["platform"],
                        "severity": t["severity"],
                        "status": "PENDING_CONFIRMATION",
                        "mitigation_script": t["mitigation_script"],
                        "created_at": datetime.now(timezone.utc)
                    }},
                    upsert=True
                )
                response_text += (
                    f"\n\n---\n⚠️ **Conversational Confirmation Prompt:**\n"
                    f"A mitigation script is staged for `{t['title']}` (Task: `{task_id}`). "
                    f"Reply **'yes'** or **'confirm'** to execute this mitigation in MongoDB."
                )
                return {
                    "response": response_text,
                    "citations": [{"threat_id": t.get("threat_id"), "title": t.get("title")}],
                    "awaiting_confirmation": True,
                    "target_task_id": task_id,
                    "llm_model": llm_res.get("model")
                }
        return {
            "response": response_text,
            "citations": [{"threat_id": t.get("threat_id"), "title": t.get("title")} for t in matched_threats],
            "awaiting_confirmation": False,
            "llm_model": llm_res.get("model")
        }

    # Deterministic fallback format if LLM was unreachable
    response_text = f"### 🛡️ Threat Intelligence Report\n\n"
    if detected_platform != "All":
        response_text += f"**Platform Scope:** `{detected_platform}` | "
    if categories:
        response_text += f"**Threat Statuses:** `{', '.join(categories)}`\n\n"
    else:
        response_text += f"**Status Overview:** Anticipated, Active, Evolving & Resolved\n\n"

    citations = []
    for t in matched_threats:
        response_text += (
            f"#### 🔴 [{t.get('status')}] {t.get('title')} ({t.get('cve_id')})\n"
            f"- **Platform:** {t.get('platform')} | **Severity:** {t.get('severity')} (CVSS {t.get('cvss_score')})\n"
            f"- **Threat Actor / Vectors:** {t.get('threat_actor')} | {t.get('attack_vector')}\n"
            f"- **MITRE ATT&CK:** {', '.join(t.get('mitre_tactics', []))}\n"
            f"- **Remediation Procedure:**\n```text\n{t.get('remediation_procedure')}\n```\n"
            f"- **Immediate Mitigation Script:**\n`{t.get('mitigation_script')}`\n\n"
        )
        citations.append({
            "threat_id": t.get("threat_id"),
            "cve_id": t.get("cve_id"),
            "title": t.get("title"),
            "similarity": t.get("similarity", 0.95)
        })

    response_text += (
        f"---\n"
        f"💡 *Tip: You can ask me to **'scan system'** to audit your local host, or say **'fix <task-id>'** to remediate any active risk.*"
    )

    return {"response": response_text, "citations": citations, "awaiting_confirmation": False}


# --- API Routes ---
@app.get("/health")
def health_check():
    """Verify backend and database operational status."""
    client = get_mongo_client()
    db = client[DB_NAME]
    try:
        client.admin.command("ping")
        mongo_ok = True
    except Exception:
        mongo_ok = False

    return {
        "status": "healthy" if mongo_ok else "degraded",
        "database": DB_NAME,
        "mongodb_connected": mongo_ok,
        "threats_count": db["threats"].count_documents({}),
        "pending_remediations": db["remediation_tasks"].count_documents({"status": "PENDING_CONFIRMATION"}),
        "host_os": CURRENT_OS,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/threats")
def list_threats(
    platform: Optional[str] = None,
    status: Optional[str] = None,
    min_cvss: float = 0.0,
    search: Optional[str] = None,
    limit: int = 50
):
    """Retrieve threats filtered by platform, status, or search term (Ch 4)."""
    return query_threats(platform=platform, status=status, min_cvss=min_cvss, search_term=search, limit=limit)


@app.get("/threats/analytics")
def get_analytics():
    """Retrieve aggregated threat intelligence metrics (Ch 5)."""
    return get_threat_analytics()


@app.post("/scan")
def trigger_scan():
    """Execute on-demand platform vulnerability scan."""
    scanner = PlatformScanner()
    return scanner.run_full_scan(scan_target="Manual User Trigger")


@app.get("/scans")
def list_scans(limit: int = 10):
    """List recent vulnerability scan history."""
    client = get_mongo_client()
    db = client[DB_NAME]
    scans = list(db["system_scans"].find({}, {"_id": 0}).sort("timestamp", -1).limit(limit))
    return scans


@app.get("/remediations")
def list_remediations(status_filter: Optional[str] = None):
    """List pending and resolved remediation tasks."""
    client = get_mongo_client()
    db = client[DB_NAME]
    q = {}
    if status_filter:
        q["status"] = status_filter
    tasks = list(db["remediation_tasks"].find(q, {"_id": 0}).sort("discovered_at", -1))
    return tasks


@app.post("/remediations/{task_id}/apply")
def confirm_remediation_endpoint(task_id: str, payload: RemediationConfirmRequest):
    """Apply confirmed remediation with ACID transaction (Ch 10)."""
    res = apply_confirmed_mitigation(task_id, confirmed_by=payload.operator_name or "API User")
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "Remediation failed"))
    return res


@app.post("/chat")
def chat_endpoint(req: ChatMessageRequest):
    """RAG-grounded conversational endpoint with conversational confirmation for vulnerability fixes."""
    client = get_mongo_client()
    db = client[DB_NAME]
    now = datetime.now(timezone.utc)

    # Save User Message to MongoDB durable session store
    db["chat_sessions"].insert_one({
        "session_id": req.session_id,
        "sender": "user",
        "message": req.message,
        "platform": req.platform,
        "timestamp": now
    })

    # Semantic RAG retrieval
    retrieved = semantic_threat_search(req.message, platform_filter=req.platform, top_k=4)
    pending_tasks = list(db["remediation_tasks"].find({"status": "PENDING_CONFIRMATION"}, {"_id": 0}))

    # Generate response
    ai_result = generate_threat_intelligence_response(
        user_msg=req.message,
        platform=req.platform or "All",
        session_id=req.session_id,
        retrieved_threats=retrieved,
        pending_tasks=pending_tasks
    )

    # Save Assistant Message to MongoDB durable session store
    db["chat_sessions"].insert_one({
        "session_id": req.session_id,
        "sender": "assistant",
        "message": ai_result["response"],
        "citations": ai_result.get("citations", []),
        "awaiting_confirmation": ai_result.get("awaiting_confirmation", False),
        "target_task_id": ai_result.get("target_task_id"),
        "timestamp": datetime.now(timezone.utc)
    })

    return {
        "session_id": req.session_id,
        "response": ai_result["response"],
        "citations": ai_result.get("citations", []),
        "awaiting_confirmation": ai_result.get("awaiting_confirmation", False),
        "target_task_id": ai_result.get("target_task_id")
    }


@app.get("/sessions")
def list_sessions():
    """List conversation session summaries."""
    client = get_mongo_client()
    db = client[DB_NAME]
    pipeline = [
        {"$group": {"_id": "$session_id", "message_count": {"$sum": 1}, "last_active": {"$max": "$timestamp"}}},
        {"$sort": {"last_active": -1}},
        {"$limit": 20}
    ]
    return list(db["chat_sessions"].aggregate(pipeline))


@app.get("/sessions/{session_id}")
def get_session_history(session_id: str):
    """Retrieve full message history for a conversation session."""
    client = get_mongo_client()
    db = client[DB_NAME]
    msgs = list(db["chat_sessions"].find({"session_id": session_id}, {"_id": 0}).sort("timestamp", 1))
    return msgs
