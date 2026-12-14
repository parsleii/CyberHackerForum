# obraz bazowy przypięty do hasha (digest): build zawsze bierze ten sam, sprawdzony obraz,
# nawet jeśli ktoś podmieni tag 3.11-slim (CIS Docker 4.x, NIST SP 800-190)
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# bez plików .pyc i z logami wypisywanymi od razu (zalecenia dla Pythona w kontenerach)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home --uid 10001 appuser && chown appuser:appuser /app
COPY --chown=appuser:appuser . .
USER appuser

# HEALTHCHECK (CIS Docker 4.6): Docker sprawdza, czy aplikacja przyjmuje połączenia.
# Cloud Run używa własnej sondy startowej, ten wpis działa przy uruchomieniu w Dockerze.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import os,socket; b=os.environ.get('GUNICORN_BIND') or ':'+os.environ.get('PORT','8080'); h,p=b.rsplit(':',1); socket.create_connection((h if h not in ('','0.0.0.0') else '127.0.0.1', int(p)), 2)"

ENV PORT=8080

# GUNICORN_BIND: w Cloud Run aplikacja słucha na porcie 8000 wewnątrz instancji, a z internetu
# dostępny jest wyłącznie kontener WAF (8080). Bez tej zmiennej (CI, lokalnie) słucha na :$PORT
CMD exec gunicorn --bind "${GUNICORN_BIND:-:$PORT}" --workers 1 --threads 8 --timeout 0 app:app
