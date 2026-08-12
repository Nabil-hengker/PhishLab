FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

RUN addgroup --system appgroup \
    && adduser --system --ingroup appgroup appuser

COPY --chown=appuser:appgroup app.py homograph_engine.py idna_engine.py evaluate_results.py ./
COPY --chown=appuser:appgroup templates ./templates
COPY --chown=appuser:appgroup data ./data
COPY --chown=appuser:appgroup scripts ./scripts
COPY --chown=appuser:appgroup experiments ./experiments

USER appuser
EXPOSE 8000

HEALTHCHECK --interval=30s \
    --timeout=5s \
    --start-period=10s \
    --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

# Research default: one worker because memory:// rate-limit state is process-local.
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-8000} --workers 1 --threads 4 --timeout 30 --access-logfile - --error-logfile - app:app"]
