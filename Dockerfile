FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XDG_DATA_HOME=/app/.local/share \
    PLAYWRIGHT_BROWSERS_PATH=/app/.local/share/ms-playwright \
    PLAYWRIGHT_NO_SANDBOX=1

WORKDIR /app

# Install Python dependencies
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright driver runtime prereq (libatomic1) and Chromium with OS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && playwright install --with-deps chromium

# Copy application source
COPY onion_aggregate_mcp ./onion_aggregate_mcp
COPY README.md ./

# Pre-download the Tor Expert Bundle into the image so container startup is instant
RUN python -c "from onion_aggregate_mcp.tor.manager import TorManager; TorManager().ensure_tor_downloaded()"

# Run as non-root user
RUN useradd --create-home --shell /bin/bash appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import socket; s = socket.create_connection(('127.0.0.1', 8765), timeout=3); s.close()"

ENTRYPOINT ["python", "-m", "onion_aggregate_mcp"]
CMD ["--host", "0.0.0.0", "--port", "8765"]
