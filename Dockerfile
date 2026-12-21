# syntax=docker/dockerfile:1
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
LABEL org.opencontainers.image.title="draftbox-mcp" \
      org.opencontainers.image.description="Draft-only IMAP gateway for AI agents (MCP)" \
      org.opencontainers.image.source="https://github.com/opsession-dev/draftbox-mcp" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DRAFTBOX_LISTEN_HOST=0.0.0.0 \
    DRAFTBOX_LISTEN_PORT=8765
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin draftbox
USER 10001:10001
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["draftbox-mcp"]
