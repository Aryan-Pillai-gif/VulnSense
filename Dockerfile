FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip nmap git && rm -rf /var/lib/apt/lists/*
# Pinned scanner binaries. Nuclei templates are downloaded at build time from the official ProjectDiscovery repository.
RUN curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz | tar -xz -C /usr/local/bin gitleaks \
 && curl -sSL -o /usr/local/bin/osv-scanner https://github.com/google/osv-scanner/releases/download/v1.9.0/osv-scanner_linux_amd64 && chmod +x /usr/local/bin/osv-scanner \
 && curl -sSL -o /tmp/nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.3.7/nuclei_3.3.7_linux_amd64.zip && unzip -q /tmp/nuclei.zip nuclei -d /usr/local/bin && chmod +x /usr/local/bin/nuclei && rm /tmp/nuclei.zip \
 && curl -sSL -o /tmp/t.zip https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main && unzip -q /tmp/t.zip -d /tmp/t && mv /tmp/t/nuclei-templates-main /opt/nuclei-templates && rm -rf /tmp/t /tmp/t.zip
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend backend
COPY static static
RUN useradd -m app && mkdir -p /data /workspace && chown app /data
USER app
ENV VULNSENSE_DB=/data/vulnsense.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["uvicorn","backend.main:app","--host","0.0.0.0","--port","8000"]
