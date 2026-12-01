# Appendix A: Threat Intelligence & Automated Remediation Platform

A production-grade NoSQL MongoDB Capstone project implementing a **Threat Intelligence Knowledge Base and Conversational SLM/LLM Chatbot** with an **Automated Vulnerability Scanner Bot**.

---

## 🌟 Executive Summary

This project implements all **Exercises 1 through 18** from the NoSQL curriculum mapped directly onto a mission-critical **Threat Intelligence (SOC)** application:
- **Taxonomy Covered**: Anticipated, Active, Evolving, and Resolved cyber threats.
- **Platforms Covered**: Windows, Linux, macOS, Android, and iOS.
- **Safety Workflow**: Conversational confirmation mechanism where the system identifies platform misconfigurations and vulnerabilities, stages remediation scripts, and executes safe mitigations **only after explicit user confirmation in chat**.
- **Data Durability**: Multi-document ACID transactions ensuring atomic updates across threat catalogs, remediation queues, and tamper-evident audit logs.

---

## 🏗️ Architecture & Component Mapping (Exercises 1–18)

| Exercise | Module / Concept | Threat Intelligence Implementation |
|---|---|---|
| **Ex 01** | Database Classification | Evaluates polymorphic IoC structures vs rigid relational tables. |
| **Ex 02** | PyMongo Connection & CRUD | Basic connection, insert, read, update, and delete on threat records. |
| **Ex 03** | Schema Validation & Embedded BSON | `$jsonSchema` validation for platform/status enums and embedded IoCs. |
| **Ex 04** | Advanced Query Operators | `$in`, `$gt`, `$regex` filtering and `bulk_write` upserts for feeds. |
| **Ex 05** | Aggregation Pipeline | `$group` by platform/severity, average CVSS, and `$lookup` remediation joins. |
| **Ex 06** | ESR Index Design & Explain Plans | Compound index `(platform, status, cvss_score)` verifying `IXSCAN` efficiency. |
| **Ex 07** | BSON Sizing & Working Set | Measuring BSON byte footprint and RAM working set for 100k records. |
| **Ex 08** | Replica Set High-Availability | 3-node replica set `rs0` cluster inspection and quorum writes. |
| **Ex 09** | Write Concern Latency Benchmarks | Ingestion throughput comparison (`w:1` vs `w:majority` vs `w:majority + j`). |
| **Ex 10** | Multi-Document ACID Transactions | Atomic remediation state change, threat status update, and audit log insert. |
| **Ex 11** | Sharding Strategy Evaluation | Hashed vs compound shard key evaluation for global threat distribution. |
| **Ex 12** | RBAC & Dynamic Field Redaction | `$project` aggregation hiding mitigation scripts from Tier-1 analysts. |
| **Ex 13** | Production Kubernetes Deployment | StatefulSet manifests and persistent volume claims for MongoDB clusters. |
| **Ex 14** | Health Monitoring & Backups | WiredTiger cache metrics and SHA256 integrity validation on restore. |
| **Ex 15** | Multi-Tenant Enterprise Isolation | Scoped `tenant_id` guarding to eliminate cross-tenant data leakage. |
| **Ex 16** | Polyglot Persistence Architecture | MongoDB document store + Redis session cache + time-series metrics. |
| **Ex 17** | Vector Search & Semantic RAG | Dense vector embeddings and cosine similarity retrieval for natural queries. |
| **Ex 18** | Comparative Capstone Audit | End-to-end security posture evaluation report and compliance metrics. |

---

## 🚀 Quickstart Guide

### 1. Prerequisites
- Python 3.10+ (Tested on Python 3.13)
- MongoDB instance running on `mongodb://localhost:27017` (or replica set `rs0`)

### 2. Install Dependencies
```bash
pip install -r "Chatbot project/requirements.txt"
```

### 3. Run the Full Exercises 1–18 Demonstration Suite
```bash
python "Chatbot project/demo_threat_intel.py"
```
This executes all 18 exercises sequentially and outputs detailed execution summaries.

### 4. Launch the Interactive Streamlit Web UI
```bash
python -m streamlit run "Chatbot project/streamlit_app.py"
```
Open `http://localhost:8501` in your browser.

### 5. Launch the FastAPI Backend (Optional / REST API)
```bash
python -m uvicorn threat_intel_api:app --app-dir "Chatbot project" --host 0.0.0.0 --port 8000 --reload
```
Interactive Swagger docs available at `http://localhost:8000/docs`.

---

## 💬 Conversational Chatbot & Mitigation Bot Workflow

1. **Querying Threats**:
   Ask natural questions such as:
   - *"What are the critical active threats on Windows?"*
   - *"Tell me about the XZ Utils backdoor on Linux."*
   - *"Show me anticipated zero-day vulnerabilities."*
2. **Platform Vulnerability Scanning**:
   Say *"Run a vulnerability scan"* or click **"Run Vulnerability Scan Now"** in the UI.
   - The bot inspects open ports, firewall settings, MSDT protocol handlers, Print Spooler service, and dependencies.
   - Any identified misconfiguration creates a task in `remediation_tasks` with status `PENDING_CONFIRMATION`.
3. **Conversational Confirmation**:
   - The bot presents the proposed mitigation script and asks:
     > *"Would you like me to apply this mitigation now? Reply 'yes' or click Confirm."*
   - Upon replying **"yes"**, **"confirm"**, or **"proceed"**, the bot invokes `execute_remediation_transaction()`:
     - Atomically commits the remediation.
     - Transitions threat status to **Resolved**.
     - Generates an immutable entry in `audit_logs`.

---

## 🐳 Docker & DockerHub Submission Guide

For the Jain University Continuous Assessment form submission:
1. **GitHub URL**: `https://github.com/Krishna8971/nosql-mongodb-labs`
2. **DockerHub / Hugging Face URL**:
   You can submit either:
   - **DockerHub Image**: `krishna8971/threat-intel-mongodb:latest`
     ```bash
     docker build -t krishna8971/threat-intel-mongodb:latest -f appendix-a/Dockerfile .
     docker push krishna8971/threat-intel-mongodb:latest
     ```
   - **Hugging Face Model / Space**: 
     Alternatively, if submitting a trained model or Space, link to your Hugging Face repository hosting the semantic threat embeddings or SLM weights (e.g. `https://huggingface.co/spaces/krishna8971/threat-intel-bot` or `sentence-transformers/all-MiniLM-L6-v2`).
