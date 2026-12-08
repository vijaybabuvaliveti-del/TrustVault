FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    TRUSTVAULT_DB_PATH=/data/trustvault.db \
    TRUSTVAULT_STORAGE_DIR=/data/storage

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/storage

EXPOSE 8000

CMD ["python", "app.py"]
