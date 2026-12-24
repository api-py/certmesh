# syntax=docker/dockerfile:1

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
WORKDIR /build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/certmesh UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.14.0
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --all-extras --no-install-project
COPY src src
RUN uv sync --locked --no-dev --all-extras --no-editable

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
LABEL org.opencontainers.image.source="https://github.com/api-py/certmesh" \
      org.opencontainers.image.description="TLS certificate lifecycle management" \
      org.opencontainers.image.licenses="MIT"
RUN useradd --uid 10001 --user-group --no-create-home --home-dir /data certmesh \
    && install --directory --owner=certmesh --group=certmesh --mode=0700 /data
COPY --from=build /opt/certmesh /opt/certmesh
ENV PATH=/opt/certmesh/bin:$PATH \
    HOME=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CM_LOGGING_FORMAT=json \
    CM_STATE_FILESYSTEM_PATH=/data/state \
    CM_OUTPUT_FILESYSTEM_PATH=/data/certificates
USER 10001:10001
WORKDIR /data
VOLUME /data
EXPOSE 8080 9090
ENTRYPOINT ["certmesh"]
CMD ["--help"]
