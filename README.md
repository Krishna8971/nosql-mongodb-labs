# NoSQL Databases using MongoDB - Lab Implementations (Chapters 1-18)

Complete implementation, testing, and verification of hands-on laboratory exercises for Chapters 1 through 18 covering NoSQL concepts, data modeling, administration, transactions, and AI-native applications using MongoDB.

## Table of Contents
- [Project Overview](#project-overview)
- [Directory Structure](#directory-structure)
- [Prerequisites & Setup](#prerequisites--setup)
- [Chapter Summary & Lab Descriptions](#chapter-summary--lab-descriptions)
- [How to Run Any Lab](#how-to-run-any-lab)

---

## Project Overview

This repository contains full implementations of all 18 chapters from the *NoSQL Databases Using MongoDB* curriculum, structured systematically chapter by chapter:
- **Foundations & Modeling:** Chapters 1–3
- **Querying & Performance:** Chapters 4–7
- **Replication, Availability & Transactions:** Chapters 8–10
- **Scale, Security & Deployment:** Chapters 11–13
- **Production Operations & Architecture:** Chapters 14–16
- **AI-Native Vector Search & Capstone:** Chapters 17–18

---

## Directory Structure

```text
Chapters/
├── lab/                               # Chapters 1-18 Lab Implementations
│   ├── config/
│   │   ├── __init__.py
│   │   └── connection.py              # Shared MongoDB client & database helper
│   ├── chapter-01/                    # Why NoSQL? & Database Landscape
│   ├── chapter-02/                    # Cloud Computing Primer & Setup
│   ├── chapter-03/                    # Data Model Fundamentals
│   ├── chapter-04/                    # CRUD & Advanced Queries
│   ├── chapter-05/                    # Aggregation Framework
│   ├── chapter-06/                    # Indexing & Performance Tuning
│   ├── chapter-07/                    # Architecture Deep Dive
│   ├── chapter-08/                    # Replication & High Availability
│   ├── chapter-09/                    # CAP Theorem in Practice
│   ├── chapter-10/                    # Multi-Document ACID Transactions
│   ├── chapter-11/                    # Sharding & Horizontal Scalability
│   ├── chapter-12/                    # Security & CIA Triad
│   ├── chapter-13/                    # Containers, Kubernetes & Cloud
│   ├── chapter-14/                    # Production Operations & Management
│   ├── chapter-15/                    # Multi-Tenant SaaS Architecture
│   ├── chapter-16/                    # Polyglot Persistence
│   ├── chapter-17/                    # AI-Native Vector Search & RAG
│   └── chapter-18/                    # Comparative Capstone
├── Chatbot project/                   # Capstone: Threat Intelligence & Automated Remediation
│   ├── threat_intel_db.py             # Schema validation, indexing & ACID transactions
│   ├── llm_engine.py                  # NVIDIA NIM LLM/SLM reasoning & RAG prompt client
│   ├── scanner_bot.py                 # Platform vulnerability scanner & background daemon
│   ├── threat_intel_api.py            # FastAPI REST backend with conversational confirmation
│   ├── streamlit_app.py               # Interactive Streamlit UI (Chat, Catalog, Scanner, Labs)
│   ├── demo_threat_intel.py           # Demonstration of Exercises 1-18 over Threat Intelligence
│   ├── requirements.txt               # App-specific dependencies
│   ├── Dockerfile                     # Container deployment image
│   ├── docker-compose.yml             # Turnkey MongoDB + App orchestration
│   └── README.md                      # Detailed Chatbot Project documentation
├── .env.example
├── .gitignore
├── .dockerignore
├── Dockerfile                         # Chapters 1-18 Lab Container
└── requirements.txt
```

---

## Chatbot Project: Threat Intelligence Capstone & Remediation Bot

A production-grade Capstone application demonstrating **Exercises 1 through 18** applied to **Threat Intelligence**:
- Interactive conversational chat querying **Anticipated, Active, Evolving, and Resolved** threats across **Windows, Linux, macOS, Android, and iOS**.
- **Automated Platform Vulnerability Scanner** running as a background service to detect high-risk configurations, open ports, and vulnerable libraries.
- **Conversational Confirmation**: Safe mitigation execution where scripts are applied **only after user confirmation in chat**, committed via **MongoDB multi-document ACID transactions**.

### How to Run the Chatbot Project:
```bash
# 1. Run the comprehensive Exercises 1-18 demonstration suite:
python "Chatbot project/demo_threat_intel.py"

# 2. Launch the Streamlit interactive web interface:
python -m streamlit run "Chatbot project/streamlit_app.py"

# 3. Launch the FastAPI backend:
python -m uvicorn threat_intel_api:app --app-dir "Chatbot project" --host 0.0.0.0 --port 8000 --reload
```

---

## Prerequisites & Setup

1. **Python 3.10+**
2. **MongoDB Community Server 7.0+**
3. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy the environment configuration:
   ```bash
   cp .env.example .env
   ```

---

## How to Run Any Lab

Each chapter's scripts can be executed independently from the repository root:

```bash
# Example: Chapter 1
python chapter-01/lab_01_classify_databases.py
python chapter-01/lab_02_map_application.py

# Example: Chapter 10 Transactions
python chapter-10/lab_01_bank_transfer.py
python chapter-10/lab_02_inventory_reservation.py

# Example: Chapter 18 Capstone
python chapter-18/lab_01_comparative_capstone.py
python chapter-18/lab_02_comparative_report.py
```
