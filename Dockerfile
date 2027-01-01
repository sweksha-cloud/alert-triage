# Two images from one file. `cli` is the command for any CI system, `service` is the web service and workers.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS base
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 triage
WORKDIR /opt/triage
ENV TRIAGE_CACHE=/tmp/alert-triage PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM base AS service
COPY requirements-service.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements-service.txt
COPY pyproject.toml README.md ./
COPY triage triage
RUN pip install --no-cache-dir --no-deps .
USER 10001
WORKDIR /tmp
CMD ["python", "-m", "triage.web"]

FROM base AS cli
COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY pyproject.toml README.md ./
COPY triage triage
RUN pip install --no-cache-dir --no-deps .
USER 10001
WORKDIR /project
ENTRYPOINT ["triage"]
