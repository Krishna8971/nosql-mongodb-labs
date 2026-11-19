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
├── config/
│   ├── __init__.py
│   └── connection.py                 # Shared MongoDB client & database helper
├── chapter-01/                        # Why NoSQL? & Database Landscape
│   ├── lab_01_classify_databases.py  # NoSQL family classification
│   └── lab_02_map_application.py     # Application domain mapping
├── chapter-02/                        # Cloud Computing Primer & Setup
│   ├── first_connection.py           # Connectivity verification
│   ├── lab_01_setup_environment.py   # Diagnostic environment checker
│   └── lab_02_bookstore_crud.py      # Basic CRUD on nested documents
├── chapter-03/                        # Data Model Fundamentals
│   ├── bson_exploration.py           # BSON data types analysis
│   ├── schema_validation.py          # JSON Schema validation
│   ├── lab_01_embedded_schema.py     # Embedded document modeling
│   └── lab_02_embed_vs_reference.py  # Embedded vs referenced schema migration
├── chapter-04/                        # CRUD & Advanced Queries
│   ├── lab_01_product_query_api.py   # Comparison, logical, array queries & pagination
│   └── lab_02_upsert_bulk.py         # Upserts, bulk operations & idempotency
├── chapter-05/                        # Aggregation Framework
│   ├── lab_01_sales_analytics.py     # Multi-stage analytics pipeline
│   └── lab_02_lookup_joins.py        # Relational joins using $lookup & $unwind
├── chapter-06/                        # Indexing & Performance Tuning
│   ├── lab_01_index_design.py        # Query analysis (COLLSCAN vs IXSCAN)
│   └── lab_02_index_strategies.py    # Covered queries, write overhead & ESR rule
├── chapter-07/                        # Architecture Deep Dive
│   ├── lab_01_production_schema.py   # Document size analysis via $bsonSize
│   └── lab_02_working_set_analysis.py# WiredTiger cache & working set metrics
├── chapter-08/                        # Replication & High Availability
│   ├── lab_01_deploy_replicaset.py   # Local 3-node replica set deployment
│   ├── lab_01_deploy_replicaset.sh   # Bash deployment runner
│   ├── lab_02_failover_observer.py   # Live primary failover & read preferences
│   └── docker-compose-replicaset.yml # Docker Compose cluster definition
├── chapter-09/                        # CAP Theorem in Practice
│   ├── lab_01_write_concern_latency.py # Latency benchmark across write concerns
│   ├── lab_02_simulate_partition.py # Partition simulation & consistency verification
│   └── lab_02_simulate_partition.sh # Network partition simulation script
├── chapter-10/                        # Multi-Document ACID Transactions
│   ├── lab_01_bank_transfer.py       # Two-phase bank transfer with rollback
│   └── lab_02_inventory_reservation.py# Concurrent inventory reservations
├── chapter-11/                        # Sharding & Horizontal Scalability
│   ├── lab_01_shard_key_eval.py      # Shard key evaluation matrix
│   └── lab_02_shard_key_hotspot.py   # Monotonic vs hashed shard key hotspot analysis
├── chapter-12/                        # Security & CIA Triad
│   ├── lab_01_rbac_setup.py          # RBAC roles & user privileges
│   ├── lab_01_rbac_setup.sh          # Shell RBAC setup
│   ├── lab_02_tls_setup.py           # TLS encryption-in-transit runner
│   ├── lab_02_tls_setup.sh           # Shell TLS certificate generator
│   └── rbac_field_redaction.py       # Field-level redaction via MongoDB views
├── chapter-13/                        # Containers, Kubernetes & Cloud
│   ├── lab_01_deploy_prod.py         # Production keyFile replica set runner
│   ├── lab_01_deploy_prod.sh         # Shell script for prod deployment
│   ├── lab_02_k8s_statefulset.py     # Kubernetes StatefulSet & headless service
│   ├── docker-compose-production.yml # Production Docker compose configuration
│   └── main.tf                       # Terraform configuration for MongoDB Atlas
├── chapter-14/                        # Production Operations & Management
│   ├── lab_01_monitoring_dashboard.py# Live serverStatus dashboard & metrics logger
│   └── lab_02_backup_restore.py      # mongodump/mongorestore with checksum verification
├── chapter-15/                        # Multi-Tenant SaaS Architecture
│   ├── lab_01_multitenant_api.py     # Shared-collection multi-tenancy & rate limiting
│   └── lab_02_tenant_migration.py    # Database-per-tenant migration & rollback
├── chapter-16/                        # Polyglot Persistence
│   ├── lab_01_polyglot_modeling.py   # Modeling fraud detection in Mongo, Cassandra & Neo4j
│   └── lab_02_hybrid_query_service.py# Query routing layer (Document vs Graph)
├── chapter-17/                        # AI-Native Vector Search & RAG
│   ├── lab_01_rag_pipeline.py        # Chunking, embeddings & vector retrieval pipeline
│   └── lab_02_hnsw_vs_ivf.py         # HNSW vs IVF vector index recall benchmark
├── chapter-18/                        # Comparative Capstone
│   ├── lab_01_comparative_capstone.py# Multi-pattern fraud detection benchmark
│   └── lab_02_comparative_report.py  # Markdown comparative analysis generator
├── .env.example
├── .gitignore
└── requirements.txt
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
