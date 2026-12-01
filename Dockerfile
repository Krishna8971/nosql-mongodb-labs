# Dockerfile for NoSQL Databases using MongoDB (Chapters 1-18 Labs)
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy configuration and Chapters 1-18 from lab/
COPY lab/config/ ./config/
COPY lab/chapter-01/ ./chapter-01/
COPY lab/chapter-02/ ./chapter-02/
COPY lab/chapter-03/ ./chapter-03/
COPY lab/chapter-04/ ./chapter-04/
COPY lab/chapter-05/ ./chapter-05/
COPY lab/chapter-06/ ./chapter-06/
COPY lab/chapter-07/ ./chapter-07/
COPY lab/chapter-08/ ./chapter-08/
COPY lab/chapter-09/ ./chapter-09/
COPY lab/chapter-10/ ./chapter-10/
COPY lab/chapter-11/ ./chapter-11/
COPY lab/chapter-12/ ./chapter-12/
COPY lab/chapter-13/ ./chapter-13/
COPY lab/chapter-14/ ./chapter-14/
COPY lab/chapter-15/ ./chapter-15/
COPY lab/chapter-16/ ./chapter-16/
COPY lab/chapter-17/ ./chapter-17/
COPY lab/chapter-18/ ./chapter-18/

ENV PYTHONPATH=/app
ENV MONGO_URI=mongodb://host.docker.internal:27017

# Default command verifies Chapter 1; override to run any chapter lab
CMD ["python", "chapter-01/lab_01_classify_databases.py"]
