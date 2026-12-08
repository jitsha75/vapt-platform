# One image for the web app and both workers. Scanner binaries are copied
# from their official images at pinned versions.
ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=v8.30.1
ARG HADOLINT_VERSION=v2.16.1
ARG DOCKLE_VERSION=v0.4.15

FROM aquasec/trivy:${TRIVY_VERSION} AS trivy
FROM zricethezav/gitleaks:${GITLEAKS_VERSION} AS gitleaks
FROM hadolint/hadolint:${HADOLINT_VERSION} AS hadolint
FROM goodwithtech/dockle:${DOCKLE_VERSION} AS dockle

FROM python:3.12-slim-bookworm

ARG SEMGREP_VERSION=1.187.0
ARG BANDIT_VERSION=1.9.4
ARG CHECKOV_VERSION=3.4.14

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0

# WeasyPrint needs Pango; git is used by some scanners to read metadata.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=hadolint /bin/hadolint /usr/local/bin/hadolint
COPY --from=dockle /usr/bin/dockle /usr/local/bin/dockle

# Each Python scanner gets its own virtualenv so their pinned dependencies
# never clash with the app's.
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install "semgrep==${SEMGREP_VERSION}" \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && python -m venv /opt/bandit && /opt/bandit/bin/pip install "bandit==${BANDIT_VERSION}" \
    && ln -s /opt/bandit/bin/bandit /usr/local/bin/bandit \
    && python -m venv /opt/checkov && /opt/checkov/bin/pip install "checkov==${CHECKOV_VERSION}" \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov

WORKDIR /app
COPY pyproject.toml README.md ./
COPY vapt ./vapt
RUN pip install .

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin vapt \
    && mkdir -p /data && chown vapt:vapt /data
USER vapt
ENV VAPT_DATA_DIR=/data HOME=/home/vapt
EXPOSE 8080
CMD ["uvicorn", "vapt.web.app:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*"]
