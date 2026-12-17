FROM python:3.12-slim

ARG AGENTLINT_VERSION=0.2.0
ARG TARGETARCH=amd64

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tar \
    && rm -rf /var/lib/apt/lists/*

# Install prebuilt agentlint Linux binary
RUN TAG="v${AGENTLINT_VERSION#v}" \
    && case "${TARGETARCH}" in \
        amd64) TRIPLE="x86_64-unknown-linux-gnu" ;; \
        arm64) TRIPLE="aarch64-unknown-linux-gnu" ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/thenayanhazra/agentlint/releases/download/${TAG}/agentlint-${TAG}-${TRIPLE}.tar.gz" \
       | tar -xz --strip-components=1 -C /usr/local/bin --wildcards '*/agentlint' \
    && chmod +x /usr/local/bin/agentlint

WORKDIR /workspace
COPY pyproject.toml README.md LICENSE ./
COPY ai_security_assessment ./ai_security_assessment

RUN pip install --no-cache-dir ".[tools]"

ENTRYPOINT ["ai-assess"]
CMD ["--help"]
