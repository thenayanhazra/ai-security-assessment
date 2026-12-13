FROM python:3.12-slim

ARG AGENTLINT_VERSION=v0.1.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tar \
    && rm -rf /var/lib/apt/lists/*

# Install prebuilt agentlint Linux binary
RUN curl -fsSL "https://github.com/thenayanhazra/agentlint/releases/download/${AGENTLINT_VERSION}/agentlint-${AGENTLINT_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
    | tar -xz --strip-components=1 -C /usr/local/bin --wildcards '*/agentlint' \
    && chmod +x /usr/local/bin/agentlint

WORKDIR /workspace
COPY pyproject.toml README.md LICENSE ./
COPY ai_security_assessment ./ai_security_assessment

RUN pip install --no-cache-dir ".[tools]"

ENTRYPOINT ["ai-assess"]
CMD ["--help"]
