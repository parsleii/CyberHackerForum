FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home --uid 10001 appuser && chown appuser:appuser /app
COPY --chown=appuser:appuser . .
USER appuser

ENV PORT=8080

# GUNICORN_BIND: w Cloud Run aplikacja słucha na porcie 8000 wewnątrz instancji, a z internetu
# dostępny jest wyłącznie kontener WAF (8080). Bez tej zmiennej (CI, lokalnie) słucha na :$PORT
CMD exec gunicorn --bind "${GUNICORN_BIND:-:$PORT}" --workers 1 --threads 8 --timeout 0 app:app
