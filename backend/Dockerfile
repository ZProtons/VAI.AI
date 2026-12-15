# --- VAI.AI backend ---
# Python + security toolchain in one image.

FROM python:3.11-slim AS base

# System deps (nmap + Go for the projectdiscovery tools).
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# Go toolchain to build/install the PD tools.
ARG GO_VERSION=1.22.5
RUN apt-get update && apt-get install -y --no-install-recommends golang-go || true

# Install projectdiscovery tools as standalone binaries.
ENV GOBIN=/opt/vai/bin
ENV PATH=/opt/vai/bin:${PATH}
RUN mkdir -p /opt/vai/bin \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/amass/cmd/amass@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    || echo "Some PD tools may have failed to build; binaries on host will be used."

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY nuclei_templates ./nuclei_templates
COPY reports ./reports

# Pull nuclei templates at build time.
RUN nuclei -update-templates || true

EXPOSE 8000
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
