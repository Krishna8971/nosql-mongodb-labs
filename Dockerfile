# Dockerfile for NoSQL Databases using MongoDB (Chapters 1-18 Labs)
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy configuration and Chapters 1-18
COPY config/ ./config/
COPY chapter-01/ ./chapter-01/
COPY chapter-02/ ./chapter-02/
COPY chapter-03/ ./chapter-03/
COPY chapter-04/ ./chapter-04/
COPY chapter-05/ ./chapter-05/
COPY chapter-06/ ./chapter-06/
COPY chapter-07/ ./chapter-07/
COPY chapter-08/ ./chapter-08/
COPY chapter-09/ ./chapter-09/
COPY chapter-10/ ./chapter-10/
COPY chapter-11/ ./chapter-11/
COPY chapter-12/ ./chapter-12/
COPY chapter-13/ ./chapter-13/
COPY chapter-14/ ./chapter-14/
COPY chapter-15/ ./chapter-15/
COPY chapter-16/ ./chapter-16/
COPY chapter-17/ ./chapter-17/
COPY chapter-18/ ./chapter-18/

ENV PYTHONPATH=/app
ENV MONGO_URI=mongodb://host.docker.internal:27017

# Default command verifies Chapter 1; override to run any chapter lab
CMD ["python", "chapter-01/lab_01_classify_databases.py"]
