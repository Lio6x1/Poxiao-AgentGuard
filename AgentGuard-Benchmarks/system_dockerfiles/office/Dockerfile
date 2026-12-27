FROM python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf
COPY requirements-agent-office.txt /tmp/requirements-agent-office.txt
RUN python3 -m pip --isolated install --only-binary=:all: --no-cache-dir --no-deps \
      --disable-pip-version-check --index-url https://pypi.org/simple -r /tmp/requirements-agent-office.txt
COPY agentguard /app/agentguard
COPY fonts/report.ttf /app/fonts/report.ttf
COPY fonts/OFL.txt /app/fonts/OFL.txt
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT []
CMD []
