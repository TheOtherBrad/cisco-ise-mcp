# syntax=docker/dockerfile:1
# cisco-ise-mcp — stdio MCP server image (also the build Glama scores).
#
# The image holds NO credentials and NO deployments. Supply them at run time:
#   docker run -i --rm \
#     -e CISCO_ISE__LAB__ISE_PASSWORD_FILE=/run/secrets/ise_pw \
#     -v "$HOME/.config/cisco-ise-mcp:/config" cisco-ise-mcp
#
# READ-ONLY BY DEFAULT. Write and destructive tools are hidden and refused
# unless CISCO_ISE_MCP_ALLOW_DESTRUCTIVE is truthy. To build an image that
# exposes them (for example the Glama scoring build, or a lab):
#   docker build --build-arg ISE_MCP_ALLOW_DESTRUCTIVE=1 -t cisco-ise-mcp:rw .
# or override one container with -e CISCO_ISE_MCP_ALLOW_DESTRUCTIVE=1.
# Never point a write-enabled image at production ISE without that intent.

# --- build stage: resolve the locked dependencies into /app/.venv ----------
FROM python:3.12-slim@sha256:d85015f061f0c189e6cc615135bf107d344b9eedcfaaf9d13c45aca0377c6a35 AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.1@sha256:c4ca260ce2a921fb9ea59c6619d4c88c34990b4272524115ab61a70b647d2755 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app
# Dependencies first (cached layer), exactly as pinned in uv.lock.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --extra v1 --no-install-project
# Then the project itself (non-editable, so /app/src is not needed at run time).
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra v1 --no-editable

# --- runtime stage: no uv, no build tools, non-root ------------------------
FROM python:3.12-slim@sha256:d85015f061f0c189e6cc615135bf107d344b9eedcfaaf9d13c45aca0377c6a35

ARG ISE_MCP_ALLOW_DESTRUCTIVE=0
RUN groupadd --system --gid 10001 mcp \
 && useradd --system --uid 10001 --gid mcp --home-dir /config --no-create-home mcp \
 && mkdir -p /config && chown mcp:mcp /config && chmod 700 /config
COPY --from=build --chown=root:root /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CISCO_ISE_MCP_HOME=/config \
    CISCO_ISE_MCP_ALLOW_DESTRUCTIVE=${ISE_MCP_ALLOW_DESTRUCTIVE}
USER mcp
WORKDIR /config
# stdio transport: the client starts the container with -i and talks JSON-RPC.
ENTRYPOINT ["cisco-ise-mcp"]
CMD ["serve"]
