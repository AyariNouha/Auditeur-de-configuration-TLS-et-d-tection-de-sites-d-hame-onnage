FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLS_AUDIT_MODE=production

WORKDIR /app

RUN addgroup --system tlsaudit && adduser --system --ingroup tlsaudit tlsaudit

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY tlsaudit/ ./tlsaudit/
COPY api/ ./api/
COPY models/ ./models/
COPY audit.py .

RUN chown -R tlsaudit:tlsaudit /app
USER tlsaudit

EXPOSE 8000

CMD ["sh", "-c", "uvicorn api.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
