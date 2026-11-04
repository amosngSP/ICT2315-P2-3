FROM python:3.14.4-slim@sha256:2ca02f32b4d9d893863367ce07ec1972819f476dd38d8612f2a9cb6a41cbb727
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MPLCONFIGDIR=/tmp/matplotlib \
    EVIDENCESHIELD_ROOT=/srv EVIDENCESHIELD_STATE=/var/lib/evidenceshield
WORKDIR /srv
COPY requirements-dashboard.txt ./
RUN pip install --no-cache-dir -r requirements-dashboard.txt
COPY pyproject.toml README.md ./
COPY src ./src
COPY configs ./configs
COPY models/tfidf ./models/tfidf
RUN pip install --no-cache-dir --no-deps ".[dashboard]" \
    && pip check \
    && groupadd --gid 10001 evidence \
    && useradd --uid 10001 --gid evidence --no-create-home evidence \
    && mkdir -p /var/lib/evidenceshield \
    && chown evidence:evidence /var/lib/evidenceshield
USER evidence
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn", "evidenceshield.dashboard.asgi:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
