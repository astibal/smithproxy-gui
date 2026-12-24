"""Start real GUI backends on the same deployment, varying only reporting storage."""

import http.server
import json
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from backend_integration import FakeSmithproxy, free_port, request, wait_for_state, write_gui_bootstrap


def exercise(root, upstream):
    binary, assets = sys.argv[1:]
    port = free_port()
    config = root / "gui.cfg"
    key = root / "gui-api.key"
    key.write_text(FakeSmithproxy.runtime_api_key)
    key.chmod(0o600)
    ca = root / "ca"
    ca.write_text("test-ca")
    ca.chmod(0o600)
    write_gui_bootstrap(config, upstream, ca, key)
    history = root / "reports"

    def run(directory=history, *, expect_history=True):
        process = subprocess.Popen(
            [binary, "--gui-config-file", str(config), "--port", str(port),
             "--assets", assets, "--history-dir", str(directory)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_for_state(port, "ready")
            headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
                       "Content-Type": "application/json", "X-Smithproxy-GUI-CSRF": "1",
                       "Sec-Fetch-Site": "same-origin"}
            status, response, body = request(port, "/api/v1/auth/login", "POST", headers,
                json.dumps({"administrator": "operator", "password": "test-only-password"}))
            assert status == 200, body
            headers["Cookie"] = response["Set-Cookie"].split(";", 1)[0]
            for _ in range(40):
                status, _, body = request(port, "/api/v1/metrics/summary", headers=headers)
                assert status == 200, body
                metrics = json.loads(body)
                if metrics["state"] == "ready" and (metrics["day"] or not expect_history):
                    break
                time.sleep(0.1)
            assert metrics["totals"]["sessions_active"] == 4, metrics
            assert bool(metrics["day"]) == expect_history, metrics
            status, _, body = request(port, "/api/v1/events/recent", headers=headers)
            assert status == 200, body
            events = json.loads(body)["events"]
            assert events[-1]["code"] == "control-plane.ready"
            return metrics["day"], events
        finally:
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, (stdout, stderr)
            assert "sqlite" not in stderr.lower(), stderr

    _, first = run()
    db, = history.glob("*.sqlite3")
    assert db.stat().st_mode & 0o777 == 0o600
    assert FakeSmithproxy.runtime_api_key.encode() not in db.read_bytes()
    with sqlite3.connect(db) as connection:
        slot, ms = connection.execute("SELECT slot,ms FROM traffic ORDER BY slot DESC LIMIT 1").fetchone()
        for delta in range(1, 301):
            connection.execute("INSERT OR REPLACE INTO traffic VALUES(?,?,?,?,?,?)",
                               (slot-delta, ms-delta*300000, 1, 11, 42, 84))
    connection.close()
    day, events = run()
    assert len(day) == 288 and day[1][1:] == [11, 42, 84, True]
    assert day[-1][-1] is False  # No rates across restarts.
    assert first[-1] in events[:-1], events
    assert len({event["id"] for event in events}) == len(events)
    with sqlite3.connect(db) as connection:
        connection.execute("BEGIN EXCLUSIVE")
        run(expect_history=False)
    connection.close()
    assert len(run()[0]) == 288
    db.write_bytes(b"damaged reporting file")
    assert len(run()[0]) <= 2
    with sqlite3.connect(db) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    connection.close()
    with sqlite3.connect(db) as connection:
        connection.execute("ALTER TABLE events RENAME COLUMN code TO broken")
    connection.close()
    run()
    db.unlink()
    run()
    assert db.is_file()
    run(root / "ca", expect_history=False)
    run("off", expect_history=False)


if __name__ == "__main__":
    FakeSmithproxy.runtime_api_key = "private-test-runtime-credential-for-reporting-only"
    FakeSmithproxy.administrators = {"operator": {"password": "test-only-password",
        "enabled": True, "password_authentication": True, "authorized_keys": []}}
    with tempfile.TemporaryDirectory() as folder, http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), FakeSmithproxy) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            exercise(Path(folder), f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
