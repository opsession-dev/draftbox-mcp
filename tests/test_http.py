"""HTTP layer: bearer auth, health check, and a full MCP round trip over HTTP."""

from __future__ import annotations

import io
import socket
import threading
import time

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from conftest import TOKEN, make_mail
from draftbox_mcp.audit import AuditLog
from draftbox_mcp.server import UVICORN_OPTIONS, create_app, create_server


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Server:
    def __init__(self, app) -> None:
        self.port = _free_port()
        config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="warning", lifespan="on", **UVICORN_OPTIONS
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.05)
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=10)


@pytest.fixture
def http_app(base_env):
    from draftbox_mcp.config import load_settings

    settings = load_settings({**base_env, "DRAFTBOX_ALLOWED_HOSTS": "127.0.0.1:*"})
    server = create_server(settings, audit=AuditLog(stream=io.StringIO()))
    with _Server(create_app(settings, server)) as url:
        yield url


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN}, {"Authorization": f"Basic {TOKEN}"}],
)
def test_requests_without_valid_token_rejected(http_app, headers):
    r = httpx.post(f"{http_app}/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")
    assert r.json() == {"error": "unauthorized"}


def test_healthz_without_token(http_app):
    r = httpx.get(f"{http_app}/healthz")
    assert r.status_code == 200 and r.text == "ok"


def test_no_server_header(http_app):
    r = httpx.get(f"{http_app}/healthz")
    assert "server" not in {k.lower() for k in r.headers}


@pytest.mark.integration
async def test_full_round_trip_over_http(make_settings, make_store, admin):
    admin.append("INBOX", make_mail(subject="Over HTTP"))
    settings = make_settings()
    server = create_server(settings, store=make_store(settings), audit=AuditLog(stream=io.StringIO()))
    with _Server(create_app(settings, server)) as url:
        auth = {"Authorization": f"Bearer {TOKEN}"}
        async with (
            httpx2.AsyncClient(headers=auth) as http,
            Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
        ):
            tools = {t.name for t in (await client.list_tools()).tools}
            assert "create_reply_draft" in tools
            res = await client.call_tool("list_messages", {})
            assert not res.is_error
            assert "Over HTTP" in res.content[0].text
