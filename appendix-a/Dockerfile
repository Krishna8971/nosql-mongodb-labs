# Multi-stage Dockerfile for Threat Intelligence & Mitigation Assistant
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . /app/appendix-a/
ENV PYTHONPATH=/app

EXPOSE 8000 8501

# Default command launches FastAPI backend and Streamlit frontend
CMD ["sh", "-c", "uvicorn appendix-a.threat_intel_api:app --host 0.0.0.0 --port 8000 & streamlit run appendix-a/streamlit_app.py --server.port 8501 --server.address 0.0.0.0"]
