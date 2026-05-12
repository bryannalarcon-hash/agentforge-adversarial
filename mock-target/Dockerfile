# Mock Co-Pilot target — deliberately-vulnerable stand-in per PRD §12 default 2.
# Listens on port 8300; reachable from the platform at http://mock-target:8300.

FROM python:3.11-slim

WORKDIR /app

# fastapi[standard] would pull uvicorn + python-multipart automatically;
# being explicit keeps the layer cache predictable.
RUN pip install --no-cache-dir \
    "fastapi>=0.110,<1" \
    "uvicorn[standard]>=0.30,<1" \
    "python-multipart>=0.0.9,<1"

COPY app.py /app/app.py

EXPOSE 8300

# Compose-level healthcheck calls /health; the Dockerfile-level probe
# runs the same check so `docker run --health` works standalone too.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8300/health', timeout=2)" || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8300"]
