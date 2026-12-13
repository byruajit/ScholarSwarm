# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
WORKDIR /app
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY pyproject.toml README.md ./
COPY src ./src
# Behind a TLS-inspecting corporate proxy, pass its CA bundle as a build secret:
#   docker build --secret id=pip_ca,src=/path/to/ca-bundle.crt .
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -s /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi; \
    python -m venv /venv && /venv/bin/pip install .

FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/venv/bin:$PATH \
    SCHOLARSWARM_DATA_DIR=/data SCHOLARSWARM_GATEWAY_CONFIG=/app/config/gateway.yaml
RUN groupadd --system --gid 10001 swarm && useradd --system --uid 10001 --gid 10001 --home /app swarm && mkdir -p /data && chown swarm /data
WORKDIR /app
COPY --from=build /venv /venv
COPY config ./config
USER swarm
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status==200 else 1)"
ENTRYPOINT ["scholarswarm"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
