FROM mcr.microsoft.com/playwright/python:v1.63.0-noble
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp/agentguard-browser
COPY requirements-agent-browser.txt /tmp/requirements-agent-browser.txt
RUN python3 -m pip install --only-binary=:all: --no-cache-dir --no-deps \
      --disable-pip-version-check --index-url https://pypi.org/simple \
      -r /tmp/requirements-agent-browser.txt \
    && groupadd --gid 10001 agbrowser \
    && useradd --uid 10001 --gid 10001 --no-create-home agbrowser
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT []
CMD []
