# Dockerfile for Threat Intelligence & Mitigation Assistant
# Build from inside "Chatbot project/": docker build -t <your-dockerhub-username>/threat-intel-mongodb:latest .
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
COPY . /app/
ENV PYTHONPATH=/app

EXPOSE 8000 8501

# Default command launches FastAPI backend and Streamlit frontend
CMD ["sh", "-c", "python -m uvicorn threat_intel_api:app --host 0.0.0.0 --port 8000 & python -m streamlit run streamlit_app.py --server.port 8501 --server.address 0.0.0.0"]
