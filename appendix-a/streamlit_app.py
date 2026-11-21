"""Appendix A - Streamlit Web Application for Threat Intelligence & Automated Remediation Bot

Features:
  1. Conversational Chat Assistant (RAG over Anticipated, Active, Evolving, Resolved threats)
  2. Conversational confirmation workflow to safely review and apply mitigation scripts
  3. Interactive Threat Intelligence Catalog & Aggregation Analytics (Ch 4 & 5)
  4. Background & On-Demand Platform Vulnerability Scanner with remediation queue
  5. Interactive Exercises 1-18 Demonstration Hub with live MongoDB query outputs
"""

import sys
import os
import time
import json
from datetime import datetime, timezone

# Ensure project root is in sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import streamlit as st
import pandas as pd

from appendix_a.threat_intel_db import (
    get_mongo_client,
    DB_NAME,
    init_threat_db,
    query_threats,
    get_threat_analytics,
    semantic_threat_search,
    execute_remediation_transaction
)
from appendix_a.scanner_bot import PlatformScanner, apply_confirmed_mitigation

# --- Page Configuration ---
st.set_page_config(
    page_title="Threat Intelligence & Remediation Bot",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for dark cybersecurity theme
st.markdown("""
<style>
    .reportview-container {
        background: #0e1117;
    }
    .metric-card {
        background-color: #1e2530;
        border-radius: 8px;
        padding: 15px;
        border-left: 5px solid #00d26a;
        margin-bottom: 10px;
    }
    .threat-card {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px;
        margin-bottom: 12px;
    }
    .badge-critical {
        background-color: #f85149;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .badge-high {
        background-color: #d29922;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .badge-resolved {
        background-color: #238636;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
</style>
""", unsafe_allow_html=True)


# --- Initialize Database on First Load ---
@st.cache_resource
def setup_database():
    try:
        init_threat_db()
        return True
    except Exception as e:
        st.error(f"MongoDB connection failed: {e}")
        return False

db_ready = setup_database()

# Session State for Chat
if "messages" not in st.session_state:
    st.session_state.messages = [
        {
            "role": "assistant",
            "content": (
                "👋 **Welcome to the Threat Intelligence & Automated Mitigation Assistant!**\n\n"
                "I track **Anticipated**, **Active**, **Evolving**, and **Resolved** cyber threats across **Windows**, **Linux**, **macOS**, **Android**, and **iOS**.\n\n"
                "You can ask me questions like:\n"
                "- *'What are the active critical threats on Windows?'*\n"
                "- *'Explain the XZ Utils backdoor on Linux and how to mitigate it.'*\n"
                "- *'Show me anticipated zero-day vulnerabilities across all platforms.'*\n"
                "- *'Run a system vulnerability scan on this machine.'*\n"
                "- *'Confirm and apply the pending mitigation script.'*"
            )
        }
    ]

if "session_id" not in st.session_state:
    st.session_state.session_id = f"session_{int(time.time())}"

if "awaiting_confirmation_task" not in st.session_state:
    st.session_state.awaiting_confirmation_task = None


# --- Sidebar ---
st.sidebar.image("https://img.icons8.com/color/96/shield.png", width=70)
st.sidebar.title("Threat Intelligence")
st.sidebar.caption("Jain University - NoSQL MongoDB Capstone")

st.sidebar.markdown("---")
sidebar_platform = st.sidebar.selectbox(
    "Target Platform Scope",
    ["All", "Windows", "Linux", "macOS", "Android", "iOS"],
    index=0
)

sidebar_status = st.sidebar.selectbox(
    "Threat Lifecycle Status",
    ["All", "Active", "Anticipated", "Evolving", "Resolved"],
    index=0
)

min_cvss_filter = st.sidebar.slider("Minimum CVSS Score", 0.0, 10.0, 0.0, 0.5)

st.sidebar.markdown("---")
st.sidebar.subheader("Local Scanner Daemon")
try:
    scanner = PlatformScanner()
    pending_count = scanner.db["remediation_tasks"].count_documents({"status": "PENDING_CONFIRMATION"})
    resolved_count = scanner.db["remediation_tasks"].count_documents({"status": "APPLIED_RESOLVED"})
    st.sidebar.metric("Pending Remediations", pending_count)
    st.sidebar.metric("Resolved Vulnerabilities", resolved_count)
except Exception:
    pass

st.sidebar.markdown("---")
st.sidebar.info("💡 **Conversational Confirmation**: Safety principle ensuring no intrusive system modification occurs without explicit user consent.")


# --- Main Application Tabs ---
tab_chat, tab_catalog, tab_scanner, tab_exercises = st.tabs([
    "💬 Chat Assistant",
    "🌐 Threat Explorer & Analytics",
    "🔍 Vulnerability Scanner Bot",
    "🧪 Exercises 1-18 Hub"
])


# ==============================================================================
# TAB 1: Conversational Chat Assistant with Grounded RAG & Confirmation
# ==============================================================================
with tab_chat:
    st.subheader("🛡️ Threat Intelligence & Mitigation Assistant")
    st.caption("Retrieval-Augmented Generation (RAG) powered by MongoDB Vector Embeddings with Conversational Remediation Confirmation")

    # Render Chat History
    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    # If there is a task awaiting confirmation, show an inline action button
    if st.session_state.awaiting_confirmation_task:
        task_id = st.session_state.awaiting_confirmation_task
        st.warning(f"⚠️ Action Required: Remediation task `{task_id}` is pending your confirmation.")
        col_c1, col_c2 = st.columns([1, 4])
        with col_c1:
            if st.button("✅ Confirm & Apply", key="btn_confirm_inline"):
                result = apply_confirmed_mitigation(task_id, confirmed_by="User (Chat UI)")
                if result.get("success"):
                    st.success(f"Applied mitigation for `{task_id}` via MongoDB ACID transaction!")
                    st.session_state.messages.append({
                        "role": "assistant",
                        "content": (
                            f"### 🛡️ Mitigation Applied Successfully!\n\n"
                            f"- **Task ID:** `{task_id}`\n"
                            f"- **Threat Status:** Updated to **Resolved**\n"
                            f"- **ACID Transaction:** Committed across MongoDB replica set\n"
                            f"- **Output:** `{result.get('execution_output', 'Completed')}`"
                        )
                    })
                else:
                    st.error(f"Error: {result.get('error')}")
                st.session_state.awaiting_confirmation_task = None
                st.rerun()
        with col_c2:
            if st.button("❌ Cancel / Dismiss", key="btn_dismiss_inline"):
                st.session_state.awaiting_confirmation_task = None
                st.info("Mitigation cancelled by user.")
                st.rerun()

    # Chat Input
    user_input = st.chat_input("Ask about threats, request a platform scan, or confirm a fix (e.g. 'yes' / 'confirm')...")
    if user_input:
        # Display user message
        st.session_state.messages.append({"role": "user", "content": user_input})
        with st.chat_message("user"):
            st.markdown(user_input)

        msg_lower = user_input.lower().strip()
        client = get_mongo_client()
        db = client[DB_NAME]

        # 1. Check if user confirmed pending mitigation via text
        if msg_lower in ["yes", "confirm", "proceed", "apply fix", "mitigate", "do it"] and st.session_state.awaiting_confirmation_task:
            task_id = st.session_state.awaiting_confirmation_task
            result = apply_confirmed_mitigation(task_id, confirmed_by="User (Conversational Confirmation)")
            st.session_state.awaiting_confirmation_task = None
            if result.get("success"):
                reply = (
                    f"### 🛡️ Mitigation Applied Successfully!\n\n"
                    f"- **Task ID:** `{task_id}`\n"
                    f"- **Threat Status:** Updated to **Resolved**\n"
                    f"- **ACID Transaction:** Committed durably in MongoDB with audit log\n"
                    f"- **Execution Details:** `{result.get('execution_output', 'Completed')}`\n\n"
                    f"The vulnerability is now mitigated and verified."
                )
            else:
                reply = f"❌ **Mitigation Error:** {result.get('error', 'Execution failed')}"

        # 2. Check if user requested a scan
        elif any(w in msg_lower for w in ["scan", "audit", "check system", "find vulnerabilities"]):
            with st.spinner("Executing system vulnerability audit..."):
                scanner = PlatformScanner()
                scan_res = scanner.run_full_scan(scan_target=f"{scanner.db.name} Host & Dependencies")
                tasks_created = scan_res.get("remediation_tasks_created", 0)
                vulns = scan_res.get("vulnerabilities_detected", [])

                reply = (
                    f"### 🔍 System Vulnerability Scan Complete\n\n"
                    f"- **Scan ID:** `{scan_res.get('scan_id')}`\n"
                    f"- **Platform:** `{scan_res.get('platform')}`\n"
                    f"- **Vulnerabilities Found:** `{len(vulns)}`\n"
                    f"- **Remediation Tasks Created:** `{tasks_created}` (Status: `PENDING_CONFIRMATION`)\n\n"
                )
                if vulns:
                    reply += "**Detected Risks:**\n"
                    for v in vulns:
                        reply += f"- **[{v.get('severity', 'Medium')}]** {v.get('name')}: {v.get('description', '')}\n"
                    
                    # Pick the first pending task for confirmation
                    pending = db["remediation_tasks"].find_one({"status": "PENDING_CONFIRMATION"}, sort=[("created_at", -1)])
                    if pending:
                        st.session_state.awaiting_confirmation_task = pending["task_id"]
                        reply += (
                            f"\n⚠️ **Mitigation Proposed for Task `{pending['task_id']}`:**\n"
                            f"```bash\n{pending.get('mitigation_script', '')}\n```\n"
                            f"👉 **Shall I apply this mitigation now?** Reply **'yes'** or click the confirmation button above."
                        )
                else:
                    reply += "✅ No active unmitigated risks identified on this platform."

        # 3. Otherwise: Perform RAG Search over Threat Intelligence Catalog
        else:
            with st.spinner("Querying Threat Intelligence Knowledge Base..."):
                retrieved = semantic_threat_search(
                    user_input,
                    platform_filter=sidebar_platform if sidebar_platform != "All" else None,
                    top_k=3
                )

                if retrieved:
                    top_threat = retrieved[0]
                    reply = (
                        f"### 🎯 Relevant Threat Intelligence: **{top_threat['title']}**\n\n"
                        f"- **Threat ID:** `{top_threat['threat_id']}` | **CVE:** `{top_threat.get('cve_id', 'N/A')}`\n"
                        f"- **Platform:** `{top_threat['platform']}` | **Status:** **{top_threat['status']}**\n"
                        f"- **Severity:** `{top_threat['severity']}` | **CVSS Score:** `{top_threat['cvss_score']}`\n"
                        f"- **Threat Actor:** `{top_threat.get('threat_actor', 'Unknown')}`\n\n"
                        f"**Attack Vector:**\n{top_threat.get('attack_vector', 'N/A')}\n\n"
                        f"**MITRE ATT&CK Tactics:** `{', '.join(top_threat.get('mitre_tactics', []))}`\n\n"
                        f"**Recommended Remediation Procedure:**\n{top_threat.get('remediation_procedure', 'N/A')}\n\n"
                        f"**Mitigation Script ({top_threat.get('script_platform', top_threat['platform'])}):**\n"
                        f"```bash\n{top_threat.get('mitigation_script', '# No automatic script specified')}\n```\n\n"
                    )

                    # If threat is Active and has script, offer to execute
                    if top_threat.get("status") in ["Active", "Evolving"] and top_threat.get("mitigation_script"):
                        # Ensure a task exists
                        task_id = f"TASK-{top_threat['threat_id']}"
                        db["remediation_tasks"].update_one(
                            {"task_id": task_id},
                            {"$set": {
                                "task_id": task_id,
                                "threat_id": top_threat["threat_id"],
                                "title": f"Mitigation for {top_threat['title']}",
                                "platform": top_threat["platform"],
                                "severity": top_threat["severity"],
                                "status": "PENDING_CONFIRMATION",
                                "mitigation_script": top_threat["mitigation_script"],
                                "created_at": datetime.now(timezone.utc)
                            }},
                            upsert=True
                        )
                        st.session_state.awaiting_confirmation_task = task_id
                        reply += (
                            f"⚠️ **Conversational Confirmation Prompt:**\n"
                            f"Would you like me to execute this mitigation for **{top_threat['title']}**? "
                            f"Reply **'yes'** or **'confirm'** to execute."
                        )

                    # Include other matched threats as citations
                    if len(retrieved) > 1:
                        reply += "\n\n---\n**Other Closely Related Threats Identified:**\n"
                        for other in retrieved[1:]:
                            reply += f"- **[{other['platform']}] {other['threat_id']}** ({other['status']}, CVSS {other['cvss_score']}): {other['title']}\n"
                else:
                    reply = "I couldn't find an exact matching threat profile. Try asking about a platform like Windows, Linux, or macOS, or specific threats like Follina, XZ Utils, or BLASTPASS."

        # Display and record bot reply
        with st.chat_message("assistant"):
            st.markdown(reply)
        st.session_state.messages.append({"role": "assistant", "content": reply})
        st.rerun()


# ==============================================================================
# TAB 2: Threat Intelligence Catalog & Analytics (Ch 4 & 5)
# ==============================================================================
with tab_catalog:
    st.subheader("🌐 Comprehensive Threat Intelligence Knowledge Base")
    
    analytics = get_threat_analytics()
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Threats", analytics["total_threats"])
    c2.metric("Active Exploited", analytics["active_threats"])
    c3.metric("Anticipated", analytics["anticipated_threats"])
    c4.metric("Evolving Variants", analytics["evolving_threats"])
    c5.metric("Resolved / Neutralized", analytics["resolved_threats"])

    st.markdown("---")
    
    # Filter Controls
    search_q = st.text_input("🔍 Search threats by keyword, CVE, or technique:", "")
    threats = query_threats(
        platform=sidebar_platform if sidebar_platform != "All" else None,
        status=sidebar_status if sidebar_status != "All" else None,
        min_cvss=min_cvss_filter,
        search_term=search_q if search_q else None
    )

    st.write(f"Displaying **{len(threats)}** matching threat intelligence documents:")

    for t in threats:
        status_color = "badge-critical" if t["status"] == "Active" else ("badge-high" if t["status"] == "Evolving" else "badge-resolved")
        with st.expander(f"[{t['platform']}] {t['threat_id']} - {t['title']} (CVSS: {t['cvss_score']} | {t['status']})"):
            col_a, col_b = st.columns([2, 1])
            with col_a:
                st.markdown(f"**CVE ID:** `{t.get('cve_id', 'N/A')}`")
                st.markdown(f"**Threat Actor:** `{t.get('threat_actor', 'Unknown')}`")
                st.markdown(f"**Attack Vector:** {t.get('attack_vector', 'N/A')}")
                st.markdown(f"**MITRE ATT&CK Tactics:** `{', '.join(t.get('mitre_tactics', []))}`")
                st.markdown(f"**Vulnerable Packages:** `{', '.join(t.get('vulnerable_packages', []))}`")
            with col_b:
                st.markdown(f"**Platform:** `{t['platform']}`")
                st.markdown(f"**Lifecycle Status:** `{t['status']}`")
                st.markdown(f"**Severity:** `{t['severity']}`")
                st.markdown(f"**CVSS Score:** `{t['cvss_score']}`")
                st.markdown(f"**Detection Rules:** `{t.get('detection_rules', 'N/A')}`")

            st.markdown("#### 🛠️ Mitigation & Remediation Procedure:")
            st.info(t.get("remediation_procedure", "No remediation instructions logged."))
            if t.get("mitigation_script"):
                st.code(t["mitigation_script"], language="bash")


# ==============================================================================
# TAB 3: Platform Vulnerability Scanner & Remediation Bot
# ==============================================================================
with tab_scanner:
    st.subheader("🔍 Automated Platform Vulnerability Scanner & Remediation Daemon")
    st.markdown(
        "The scanner bot inspects open ports, registry vectors (MSDT/Follina), services (Print Spooler), "
        "and project dependencies. Findings are staged as `PENDING_CONFIRMATION` tasks to protect critical infrastructure."
    )

    col_btn, col_stat = st.columns([1, 3])
    with col_btn:
        if st.button("🚀 Run Vulnerability Scan Now", type="primary"):
            with st.spinner("Scanning platform configuration and open network listeners..."):
                scanner = PlatformScanner()
                scan_res = scanner.run_full_scan()
                st.success(f"Scan complete! Scan ID: {scan_res.get('scan_id')}")
                st.rerun()

    client = get_mongo_client()
    db = client[DB_NAME]

    # Remediation Task Queue
    st.markdown("### 📋 Remediation Tasks Queue")
    tasks = list(db["remediation_tasks"].find().sort("created_at", -1))
    
    if not tasks:
        st.info("No remediation tasks logged yet. Click 'Run Vulnerability Scan Now' above.")
    else:
        for task in tasks:
            is_pending = task.get("status") == "PENDING_CONFIRMATION"
            card_title = f"{'⚠️ PENDING' if is_pending else '✅ RESOLVED'} - {task['task_id']}: {task.get('title', 'Remediation')}"
            
            with st.expander(card_title, expanded=is_pending):
                col_t1, col_t2 = st.columns([3, 1])
                with col_t1:
                    st.write(f"**Platform:** `{task.get('platform')}` | **Severity:** `{task.get('severity')}`")
                    st.write(f"**Status:** `{task.get('status')}`")
                    st.code(task.get("mitigation_script", "# No script"), language="bash")
                with col_t2:
                    if is_pending:
                        if st.button(f"Apply Fix", key=f"btn_apply_{task['task_id']}"):
                            res = apply_confirmed_mitigation(task["task_id"], confirmed_by="SOC Operator (Web UI)")
                            if res.get("success"):
                                st.success("Remediation applied and committed via ACID transaction!")
                                st.rerun()
                            else:
                                st.error(f"Failed: {res.get('error')}")
                    else:
                        st.write(f"Resolved At: `{task.get('resolved_at', 'Recorded')}`")
                        st.write(f"Confirmed By: `{task.get('confirmed_by', 'Operator')}`")

    # Audit Logs
    st.markdown("### 📜 Tamper-Evident Remediation Audit Log (MongoDB ACID Commits)")
    logs = list(db["audit_logs"].find().sort("timestamp", -1).limit(10))
    if logs:
        audit_records = []
        for l in logs:
            audit_records.append({
                "Audit ID": l.get("audit_id"),
                "Task ID": l.get("task_id"),
                "Threat ID": l.get("threat_id"),
                "Action": l.get("action"),
                "Operator": l.get("operator"),
                "Timestamp": str(l.get("timestamp"))[:19]
            })
        st.dataframe(pd.DataFrame(audit_records), use_container_width=True)
    else:
        st.caption("No audit entries yet. Applying a remediation will create a durable audit trail.")


# ==============================================================================
# TAB 4: Exercises 1-18 Demonstration Hub
# ==============================================================================
with tab_exercises:
    st.subheader("🧪 Exercises 1 through 18 Demonstration Hub")
    st.markdown(
        "Demonstrating all 18 curriculum exercises mapped to the **Threat Intelligence** application. "
        "Select an exercise below to view its NoSQL implementation, MongoDB queries, and live outputs."
    )

    ex_options = {
        "Ex 01: Database Classification": "Classifying NoSQL Document Store vs Relational for polymorphic threat feeds with variable IoCs.",
        "Ex 02: Connection & Basic CRUD": "Basic PyMongo connection, insertion, read, update, and deletion of threat records.",
        "Ex 03: Schema Validation & Embedded BSON": "MongoDB JSON Schema validator enforcing enums (status, platform) & embedded IoCs.",
        "Ex 04: Advanced Query Operators & Bulk Upsert": "Using $in, $gt, $regex, and bulk_write() for threat feed batch ingestion.",
        "Ex 05: Aggregation Pipeline Analytics": "Complex multi-stage aggregation grouping by platform and $lookup joins with remediation logs.",
        "Ex 06: ESR Index Design & Explain Plan": "Equality, Sort, Range compound indexing and checking execution stages (IXSCAN).",
        "Ex 07: BSON Sizing & Working Set Estimation": "Calculating BSON byte footprint and RAM working set for 100k threat profiles.",
        "Ex 08: Replica Set Deployment": "High availability verification across 3-node replica set rs0.",
        "Ex 09: Write Concern Latency Benchmarks": "Benchmarking ingestion throughput across w:1, w:majority, and w:majority+j.",
        "Ex 10: Multi-Document ACID Transactions": "Atomically committing remediation state, threat status, and audit log in a session.",
        "Ex 11: Shard Key Strategy Evaluation": "Evaluating hashed vs compound shard keys for global threat distribution without hotspots.",
        "Ex 12: RBAC & Dynamic Field Redaction": "Role-based redaction hiding sensitive remediation scripts from Tier-1 analysts.",
        "Ex 13: Production Kubernetes StatefulSet": "StatefulSet manifest and volume configuration for production MongoDB clusters.",
        "Ex 14: Health Monitoring & Backup Checksum": "Checking WiredTiger cache metrics and validating mongodump / mongorestore with SHA256.",
        "Ex 15: Multi-Tenant Enterprise Isolation": "Guarding enterprise feeds using tenant_id scoping to prevent data leakage.",
        "Ex 16: Polyglot Persistence Architecture": "Layering document store (MongoDB) + cache (Redis) + time-series metrics.",
        "Ex 17: Vector Search & RAG Retrieval": "Generating vector embeddings and cosine similarity search for natural language threat queries.",
        "Ex 18: Comparative Capstone Audit": "Executing complete posture evaluation benchmark and compliance summary report."
    }

    selected_ex = st.selectbox("Select Exercise to Inspect:", list(ex_options.keys()))
    st.info(ex_options[selected_ex])

    client = get_mongo_client()
    db = client[DB_NAME]

    if "Ex 01" in selected_ex:
        st.markdown("#### Document Data Model vs Relational Model for Threat Intel")
        st.table(pd.DataFrame([
            {"Criterion": "Data Shape", "Relational (RDBMS)": "Rigid tabular rows", "MongoDB Document": "Polymorphic BSON documents"},
            {"Criterion": "IoC Storage", "Relational (RDBMS)": "Requires 4 join tables (IP, Hash, Domain, Port)", "MongoDB Document": "Embedded array of IoC objects"},
            {"Criterion": "Zero-Day Agility", "Relational (RDBMS)": "Requires ALTER TABLE schema migrations", "MongoDB Document": "Dynamic fields ingested on arrival"},
            {"Criterion": "Vector RAG", "Relational (RDBMS)": "External plugin required", "MongoDB Document": "Native vector embeddings in document"}
        ]))

    elif "Ex 02" in selected_ex:
        st.markdown("#### Live PyMongo CRUD Test")
        test_id = f"TI-DEMO-{int(time.time())}"
        ins = db["threats"].insert_one({
            "threat_id": test_id,
            "title": "Interactive Demo Threat",
            "platform": "Windows",
            "status": "Anticipated",
            "severity": "Low",
            "cvss_score": 1.5
        })
        st.success(f"Inserted document ID: {ins.inserted_id}")
        doc = db["threats"].find_one({"threat_id": test_id})
        st.json(doc, default=str)
        db["threats"].delete_one({"threat_id": test_id})
        st.caption("Document cleaned up successfully.")

    elif "Ex 03" in selected_ex:
        st.markdown("#### JSON Schema Validator Definition")
        col_info = db.command("listCollections", filter={"name": "threats"})
        validator_json = col_info["cursor"]["firstBatch"][0].get("options", {}).get("validator", {})
        st.json(validator_json)

    elif "Ex 05" in selected_ex:
        st.markdown("#### Real-Time Aggregation Analytics")
        pipeline = [
            {
                "$group": {
                    "_id": "$platform",
                    "total_threats": {"$sum": 1},
                    "avg_cvss": {"$avg": "$cvss_score"},
                    "active_threats": {"$sum": {"$cond": [{"$eq": ["$status", "Active"]}, 1, 0]}},
                    "resolved_threats": {"$sum": {"$cond": [{"$eq": ["$status", "Resolved"]}, 1, 0]}}
                }
            },
            {"$sort": {"avg_cvss": -1}}
        ]
        agg_res = list(db["threats"].aggregate(pipeline))
        st.dataframe(pd.DataFrame(agg_res), use_container_width=True)

    elif "Ex 06" in selected_ex:
        st.markdown("#### Active Indexes & ESR Rule Verification")
        indexes = db["threats"].index_information()
        st.json(indexes)

    elif "Ex 10" in selected_ex:
        st.markdown("#### Multi-Document ACID Transaction Workflow")
        st.code("""
with session.start_transaction(read_concern=ReadConcern("snapshot"), write_concern=WriteConcern(w="majority")):
    # 1. Update task to APPLIED_RESOLVED
    db["remediation_tasks"].update_one({"task_id": task_id}, {"$set": {"status": "APPLIED_RESOLVED"}}, session=session)
    # 2. Update threat status to Resolved
    db["threats"].update_one({"threat_id": threat_id}, {"$set": {"status": "Resolved"}}, session=session)
    # 3. Create tamper-evident audit log
    db["audit_logs"].insert_one(audit_entry, session=session)
        """, language="python")

    elif "Ex 17" in selected_ex:
        st.markdown("#### Live Vector Embedding & Semantic Search Test")
        test_q = st.text_input("Enter natural language query to test vector similarity:", "zero-click remote code execution")
        sim_res = semantic_threat_search(test_q, top_k=3)
        for r in sim_res:
            st.write(f"**[{r['platform']}] {r['threat_id']}: {r['title']}** (Cosine Similarity: `{r['similarity']:.4f}`)")

    else:
        st.write("Run the full comprehensive test suite in your console:")
        st.code("python appendix-a/demo_threat_intel.py", language="bash")
