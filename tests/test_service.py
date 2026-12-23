from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import httpx


@contextmanager
def _service(tmp_path):
    """The real service process with its own port; yields process, client and log path."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        bind = f"127.0.0.1:{free.getsockname()[1]}"
    log = tmp_path / "service.log"
    env = {**os.environ, "KBEAM_AUTH_BIND": bind, "KBEAM_AUTH_STORE_BACKEND": "memory"}
    with log.open("wb") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "kbeam_auth_gateway.cli"],
            cwd=tmp_path, env=env, stdout=output, stderr=subprocess.STDOUT,
        )
    try:
        proxied = {"X-Real-IP": "192.0.2.44", "X-Forwarded-For": "192.0.2.44"}
        with httpx.Client(base_url=f"http://{bind}", headers=proxied, trust_env=False) as client:
            _wait_for(lambda: _healthy(client), process)
            yield process, client, log
    finally:
        process.kill()
        process.wait(timeout=10)


def _healthy(client):
    try:
        return client.get("/health").status_code == 200
    except httpx.TransportError:
        return False


def _wait_for(condition, process):
    deadline = time.monotonic() + 20
    while not condition():
        assert process.poll() is None and time.monotonic() < deadline
        time.sleep(0.05)


def test_service_log_names_no_client_address_ticket_or_query(tmp_path):
    with _service(tmp_path) as (process, client, log):
        ticket = client.post("/api/auth/device-login").json()["deviceLogin"]
        url = f"/api/auth/device-login/{ticket['ticketId']}"
        assert client.get(url, params={"pollToken": ticket["pollToken"]}).status_code == 200
        assert client.get(url, params={"pollToken": "wrong"}).status_code == 403
        process.terminate()
        process.wait(timeout=10)
        text = log.read_text(encoding="utf-8")
    assert "Application startup complete" in text and "Application shutdown complete" in text
    for value in ("192.0.2.44", ticket["ticketId"], ticket["pollToken"], "/api/auth/"):
        assert value not in text


def test_stop_finishes_a_running_request_and_then_closes_an_open_event_stream(tmp_path):
    with _service(tmp_path) as (process, client, log):
        ticket = client.post("/api/auth/device-login").json()["deviceLogin"]
        url = f"/api/auth/device-login/{ticket['ticketId']}"
        body = json.dumps({"approveToken": "wrong", "address": "kaspa:synthetic"}).encode()
        head = (f"POST {url}/challenge HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nExpect: 100-continue\r\n\r\n").encode()
        host, port = client.base_url.host, client.base_url.port
        with (
            client.stream("GET", f"{url}/events", params={"pollToken": ticket["pollToken"]}) as events,
            socket.create_connection((host, port), timeout=10) as running,
        ):
            chunks = events.iter_text()
            assert next(chunks).startswith("event: status")
            running.sendall(head)
            assert running.recv(4096).startswith(b"HTTP/1.1 100 ")  # Runs and waits for its body.
            stopped_at = time.monotonic()
            process.terminate()
            _wait_for(lambda: "Shutting down" in log.read_text(encoding="utf-8"), process)
            running.sendall(body)
            assert running.recv(4096).startswith(b"HTTP/1.1 403 ")
            process.wait(timeout=12)
            assert 4 < time.monotonic() - stopped_at < 10
        text = log.read_text(encoding="utf-8")
    assert "Application shutdown complete" in text
    assert ticket["ticketId"] not in text and "192.0.2.44" not in text
