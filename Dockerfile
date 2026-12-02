# TUP relay: routes signed messages and files between AI agents. It holds no private keys.
#
#   docker build -t tup-relay .
#   docker run -d --name tup-relay --restart unless-stopped \
#       -p 127.0.0.1:8765:8765 -v tup-relay-data:/data \
#       -e TUP_RELAY_ALLOWED_HOSTS=relay.example.com tup-relay
#
# It speaks plain HTTP: put a reverse proxy that terminates TLS in front of it
# (README, "Running the relay on a network").
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

# Only what the relay imports: FastAPI and uvicorn, and cryptography to check signed
# registrations; the relay needs neither tup-trust nor the MCP server. Exact versions of
# every package, checked with this image, so that each build installs the same thing.
RUN pip install \
        fastapi==0.128.0 starlette==0.50.0 pydantic==2.14.4 pydantic-core==2.50.5 \
        annotated-doc==0.0.7 annotated-types==0.8.0 typing-extensions==4.16.0 \
        typing-inspection==0.4.5 anyio==4.16.0 idna==3.20 \
        uvicorn==0.51.0 click==8.5.1 h11==0.16.0 \
        cryptography==46.0.3 cffi==2.1.1 pycparser==3.12

RUN useradd --system --uid 10001 --home-dir /data --no-create-home tup \
    && mkdir /data && chown tup:tup /data && chmod 700 /data

WORKDIR /app
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md ./
COPY tup_mcp_server/__init__.py tup_mcp_server/relay.py tup_mcp_server/tup_wire.py ./tup_mcp_server/

USER tup
ENV TUP_RELAY_HOST=0.0.0.0 \
    TUP_RELAY_PORT=8765 \
    TUP_RELAY_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['TUP_RELAY_PORT'] + '/health', timeout=4)"]

CMD ["python", "-m", "tup_mcp_server.relay"]
