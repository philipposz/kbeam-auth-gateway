from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

import httpx


def test_service_log_names_no_client_address_ticket_or_query(tmp_path):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        bind = f"127.0.0.1:{free.getsockname()[1]}"
    log = tmp_path / "service.log"
    env = {**os.environ, "KBEAM_AUTH_BIND": bind, "KBEAM_AUTH_STORE_BACKEND": "memory"}
    with log.open("wb") as output:
        service = subprocess.Popen(
            [sys.executable, "-m", "kbeam_auth_gateway.cli"],
            cwd=tmp_path, env=env, stdout=output, stderr=subprocess.STDOUT,
        )
    try:
        proxied = {"X-Real-IP": "192.0.2.44", "X-Forwarded-For": "192.0.2.44"}
        with httpx.Client(base_url=f"http://{bind}", headers=proxied, trust_env=False) as client:
            deadline = time.monotonic() + 20
            while True:
                try:
                    assert client.get("/health").status_code == 200
                    break
                except httpx.TransportError:
                    assert service.poll() is None and time.monotonic() < deadline
                    time.sleep(0.05)
            ticket = client.post("/api/auth/device-login").json()["deviceLogin"]
            url = f"/api/auth/device-login/{ticket['ticketId']}"
            assert client.get(url, params={"pollToken": ticket["pollToken"]}).status_code == 200
            assert client.get(url, params={"pollToken": "wrong"}).status_code == 403
    finally:
        service.terminate()
        service.wait(timeout=10)
    text = log.read_text(encoding="utf-8")
    assert "Application startup complete" in text and "shutdown complete" in text
    for value in ("192.0.2.44", ticket["ticketId"], ticket["pollToken"], "/api/auth/"):
        assert value not in text
