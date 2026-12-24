#!/usr/bin/env python3

import http.client
import http.server
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def write_gui_bootstrap(path, api_url, ca_file, runtime_key_file,
                        gateway_secret_file=None):
    gateway = ""
    if gateway_secret_file is not None:
        gateway = f'''  gateway = {{ credential_enabled = true;
    secret_file = "{gateway_secret_file}";
    previous_secret_file = "{gateway_secret_file}.previous"; }};\n'''
    path.write_text(f'''gui = {{
  schema_version = 6;
  smithproxy = {{ credential_enabled = true; api_url = "{api_url}";
    ca_cert = "{ca_file}"; api_token_file = "{runtime_key_file}";
    previous_api_token_file = "{runtime_key_file}.previous"; }};
{gateway}}};
''')
    path.chmod(0o600)


def request(port: int, path: str, method: str = "GET", headers=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    body = response.read()
    headers = dict(response.getheaders())
    connection.close()
    return response.status, headers, body


def assert_error_response(result, expected_status: int, expected_code: str) -> str:
    status, headers, body = result
    assert status == expected_status
    request_id = headers["X-Request-ID"]
    assert re.fullmatch(r"[0-9a-f]+-[1-9][0-9]*", request_id)
    document = json.loads(body)
    assert document["error"]["code"] == expected_code
    assert document["error"]["request_id"] == request_id
    assert isinstance(document["error"]["message"], str)
    assert document["error"]["message"]
    assert document["error"]["retryable"] is False
    assert document["error"]["fields"] == []
    assert document["error"]["details"] == {}
    return request_id


def load_api_contract(path: str):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["api_version"] == "v1"
    endpoints = document["endpoints"]
    assert isinstance(endpoints, list)
    assert len({endpoint["path"] for endpoint in endpoints}) == len(endpoints)
    return endpoints


def concrete_api_path(path: str) -> str:
    if path == "/api/v1/jobs/{job-id}":
        return "/api/v1/jobs/gui-api-missing-job"
    if path == "/api/v1/tools/dns/resolve":
        return path + "?name=localhost"
    if path == "/api/v1/config/archive/resource":
        return path + "?path=gui.cfg"
    return path


def assert_gui_api_contract(port: int, gateway_secret: str, administrator_headers,
                            endpoints) -> None:
    gateway_headers = {"X-Smithproxy-GUI-Gateway": gateway_secret}
    wrong_gateway_headers = {
        "X-Smithproxy-GUI-Gateway": "incorrect-gateway-secret-value-000",
    }
    csrf_headers = {
        **gateway_headers,
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-Smithproxy-GUI-CSRF": "1",
        "Sec-Fetch-Site": "same-origin",
    }

    checked_methods = 0
    for endpoint in endpoints:
        path = concrete_api_path(endpoint["path"])
        methods = endpoint["methods"]
        authentication = endpoint["authentication"]

        for method in methods:
            checked_methods += 1
            body = "{}" if method == "POST" else None
            if endpoint["path"] == "/healthz":
                assert request(port, path, method, body=body)[0] == 200
                continue

            assert request(port, path, method, body=body)[0] == 401
            assert request(
                port, path, method, headers=wrong_gateway_headers, body=body)[0] == 401

            if authentication == "public":
                headers = csrf_headers if method == "POST" else gateway_headers
                status = request(port, path, method, headers=headers, body=body)[0]
                assert status not in (401, 403, 404, 405), (method, path, status)
            else:
                status = request(
                    port, path, method, headers=gateway_headers, body=body)[0]
                if method == "POST":
                    assert status == 403, (method, path, status)
                    mutation_headers = dict(csrf_headers)
                    if path.startswith("/api/v1/config/archive/"):
                        mutation_headers["Content-Type"] = "application/octet-stream"
                    status = request(
                        port, path, method, headers=mutation_headers, body=body)[0]
                    assert status not in (401, 403, 405), (method, path, status)
                else:
                    assert status not in (401, 403, 405), (method, path, status)

        # Every currently documented endpoint rejects an unsupported HTTP
        # method before it reaches authentication or application handlers.
        assert request(port, path, "PUT", headers=administrator_headers, body="{}")[0] == 405

    # Unknown future routes fail closed at both authentication boundaries.
    for method in ("GET", "POST"):
        body = "{}" if method == "POST" else None
        assert request(port, "/api/v1/future-endpoint", method, body=body)[0] == 401
        assert request(
            port, "/api/v1/future-endpoint", method,
            headers=gateway_headers, body=body)[0] == 404
        authenticated_headers = csrf_headers if method == "POST" else administrator_headers
        if method == "POST":
            authenticated_headers = {
                **authenticated_headers,
                "Cookie": administrator_headers["Cookie"],
            }
        assert request(
            port, "/api/v1/future-endpoint", method,
            headers=authenticated_headers, body=body)[0] == 404

    print(
        f"gui-api matrix: {len(endpoints)} endpoints, "
        f"{checked_methods} documented method/path pairs")


class FakeSmithproxy(http.server.BaseHTTPRequestHandler):
    api_key = None
    runtime_api_key = None
    gateway_tokens = set()
    response_status = 200
    config_revision = "c" * 32
    archive_hash = "sha256:" + "d" * 64
    initial_gui_resource = '''gui = {
  schema_version = 1;
  backend = { bind_address = "127.0.0.1"; port = 18082; base_path = "/"; };
};
'''
    gui_resource = initial_gui_resource
    gui_resource_status = 200
    published_gui_resource = None
    administrators = {
        "security-admin": {"password": "correct horse battery staple", "enabled": True,
                           "password_authentication": True, "authorized_keys": []},
        "disabled-admin": {"password": "disabled administrator password", "enabled": False,
                           "password_authentication": True, "authorized_keys": []},
    }
    administrator_sessions = {}
    administrator_session_sequence = 0
    administrator_login_requests = 0
    administrator_login_sources = []
    administrator_logout_requests = 0
    administrator_session_requests = 0
    cli_ticket_sequence = 0
    cli_tickets = set()
    administrator_inventory_status = 200
    revision_requests = 0
    state_requests = 0
    health_epoch = None
    state_status = 200
    legacy_section_requests = 0
    transaction_capabilities = {
        "success": {
            "transaction_version": 1,
            "operation_version": 1,
            "stable_entity_ids": True,
            "operations": ["set", "create", "delete", "move"],
            "maximum_operations": 4096,
            "maximum_request_bytes": 1048576,
            "collections": [{
                "id": "policy", "ordered": True, "nested": False,
                "schema_revision": "sha256:" + "a" * 64,
            }],
        },
    }
    config_sections = {
        "*_internal_*": {"schema": "1059"},
        "policy": [{
            "name": "office policy", "disabled": "0",
            "proto": "tcp", "src": ["office"], "sport": ["any"],
            "dst": ["internet"], "dport": ["https"], "action": "accept",
            "nat": "masquerade", "routing": "main", "tls_profile": "inspect",
            "features": ["sinkhole"], "ssh_profile": "", "detection_profile": "default-detection",
            "content_profile": "safe-content", "auth_profile": "", "alg_dns_profile": "",
            "script_profile": "audit-script",
        }],
        "address_objects": {
            "office": {"type": "cidr", "value": "10.0.0.0/24"},
            "internet": {"type": "fqdn", "value": "example.test"},
        },
        "port_objects": {"https": {"start": "443", "end": "443"}},
        "proto_objects": {"tcp": {"id": "6"}},
        "detection_profiles": {"default-detection": {"mode": "1"}},
        "content_profiles": {"safe-content": {
            "write_payload": "false",
            "content_rules": [{
                "match": "private-content-match", "replace": "private-content-replacement",
                "fill_length": "true", "replace_each_nth": "3",
            }],
        }},
        "tls_profiles": {"inspect": {}},
        "ssh_profiles": {"default-ssh": {"host_key": "/redacted/test-key"}},
        "alg_dns_profiles": {},
        "script_profiles": {"audit-script": {}},
        "auth_profiles": {"private-auth": {
            "authenticate": "true", "resolve": "true",
            "identities": {"private-identity-name": {
                "detection_profile": "default-detection",
            }},
        }},
        "routing": {"main": {}},
        "settings": {
            "accept_tproxy": "true", "accept_redirect": "true",
            "accept_socks": "false", "accept_http_connect": "true", "accept_api": "true",
            "extended_local_destination_protection": "true",
            "policy_fail_open": "false", "policy_access_request_fail_open": "false",
            "plaintext_workers": "2", "ssl_workers": "4", "udp_workers": "1",
            "dtls_workers": "1", "quic_workers": "-1", "socks_workers": "-1",
            "http_connect_workers": "1", "ssl_autodetect": "true",
            "plaintext_port": "50080", "ssl_port": "50443", "udp_port": "50080",
            "dtls_port": "50443", "quic_port": "443", "socks_port": "1080",
            "http_connect_port": "3128", "tpool_log": "false",
            "ssl_ocsp_status_ttl": "1800", "ssl_crl_status_ttl": "86400",
            "default_write_payload": "false", "write_payload_dir": "/private/payloads",
            "write_pcap_single_quota": "100", "log_level": "6",
            "log_file": "/private/log/messages.log", "log_console": "true",
            "sslkeylog_file": "/private/log/tls.keys", "syslog_server": "192.0.2.60",
            "syslog_port": "514", "syslog_facility": "23", "syslog_level": "6",
            "syslog_family": "4",
            "udp_quick_ports": ["0"], "certs_path": "/private/certs",
            "certs_ca_key_password": "private-ca-password",
            "certs_ctlog": "/private/ct-log-list.cnf",
            "certs_ctlog_url": "https://ct.example/list",
            "ca_bundle_path": "/private/ca-bundle", "ca_bundle_file": "/private/ca-bundle.pem",
            "messages_dir": "/private/messages", "admin": {"group": "private-admins"},
            "write_payload_file_prefix": "private-prefix",
            "write_payload_file_suffix": "private-suffix",
            "cli": {"ssh": {"enabled": "true", "address": "127.0.0.1", "port": "2200"}},
            "tuning": {
                "host_bufsz_min": "2048", "host_bufsz_max_multiplier": "1024",
                "host_write_full": "200000", "host_io_batch": "262144",
                "tls_write_chunk": "20480", "quic_listener_rcvbuf": "1048576",
                "quic_inbox_packets": "4096", "quic_inbox_bytes": "16777216",
                "host_open_timeout": "7",
                "host_idle_timeout": "3600", "nbr_cache_size": "8000",
            },
            "web_rating": {"wot_key": "private-rating-key"},
            "socks": {
                "async_dns": "true", "ipver_mixing": "true", "prefer_ipv6": "false",
                "proxy_authorization": "true",
            },
            "http_connect": {"proxy_authorization": "false"},
            "ssl_autodetect_harder": "false", "ssl_use_ktls": "false",
            "nameservers": ["192.0.2.53"],
            "http_api": {
                "keys": ["backend-secret-value"], "allowed_ips": ["127.0.0.1"],
                "key_timeout": "3600", "port": "55555", "key_extend_on_access": "true",
                "loopback_only": "true", "pam_login": "false", "allow_api_header": "false",
                "bind_address": "192.0.2.77", "bind_interface": "private-api0",
            },
            "webhook": {
                "enabled": "true", "tls_verify": "true", "synchronous_mode": "true",
                "url": "https://private-webhook.example/", "sift": "true",
                "sift_url": "http://private-sift.example/webhook",
                "sift_tenant_id": "private-tenant", "sift_instance_id": "private-instance",
                "sift_payload_limit_per_direction": "524288", "sift_lored_mode": "required",
                "sift_lored_include_url": "true", "hostid": "private-host-id",
                "bind_interface": "private-webhook0", "api_override": "false",
                "ping_interval": "60", "nbr_update_interval": "600",
                "nbr_tag_refresh_age": "240", "task_debug": "true",
                "task_debug_dump": "false",
            },
        },
        "debug": {
            "log_data_crc": "false", "log_sockets": "true",
            "log_online_cx_name": "false", "log_srclines": "true",
            "log_srclines_always": "false", "log": {"proxy": "7"},
        },
        "captures": {
            "local": {
                "enabled": "true", "dir": "/private/captures", "format": "pcap_single",
                "pcap_quota": "512", "file_prefix": "secret-prefix", "file_suffix": ".pcap",
            },
            "remote": {
                "enabled": "false", "tun_type": "gre", "gre_format": "traffic",
                "tun_dst": "192.0.2.10", "tun_ttl": "1", "bind_interface": "private0",
            },
            "options": {
                "calculate_checksums": "true", "metadata": "true",
                "statistics": "false", "transport": "true", "protocol_events": "false",
            },
        },
        "tls_ca": {
            "default": {"path": "/private/ca/default"},
        },
        "starttls_signatures": [
            {"name": "smtp/starttls", "severity": "2", "on_match_error": "continue",
             "flow": [{"signature": "secret-starttls-regex"}]},
        ],
        "detection_signatures": [
            {"name": "http/request", "severity": "4", "on_match_error": "terminate", "flow": [
                {"signature": "secret-detection-regex"},
                {"signature": "another-secret-regex"},
            ]},
        ],
    }

    def runtime_authenticated(self):
        return (FakeSmithproxy.runtime_api_key is not None and
                self.headers.get("X-API-Key") == FakeSmithproxy.runtime_api_key)

    def bearer_token(self):
        authorization = self.headers.get("Authorization", "")
        return authorization[7:] if authorization.startswith("Bearer ") else ""

    def administrator_authenticated(self):
        administrator = FakeSmithproxy.administrator_sessions.get(self.bearer_token())
        record = FakeSmithproxy.administrators.get(administrator)
        bearer_authenticated = bool(
            administrator and record and record["enabled"])
        gateway_authenticated = (
            self.headers.get("X-Smithproxy-GUI-Gateway") in
            FakeSmithproxy.gateway_tokens)
        return self.runtime_authenticated() and (
            bearer_authenticated or gateway_authenticated)

    def require_runtime(self):
        if self.runtime_authenticated():
            return True
        self.send_error(401)
        return False

    def require_administrator(self):
        if self.administrator_authenticated():
            return True
        self.send_error(401)
        return False

    def do_GET(self):
        runtime_only = {"/api/gui/health"}
        if self.path in runtime_only:
            if not self.require_runtime():
                return
        elif not self.require_administrator():
            return

        if self.path == "/api/gui/health":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(FakeSmithproxy.response_status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            health = {"state": "ready", "gui_authentication": True}
            if FakeSmithproxy.health_epoch is not None:
                health["schema_epoch"] = FakeSmithproxy.health_epoch
            self.wfile.write(json.dumps(health).encode())
            return
        if self.path == "/api/admin/administrators":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(FakeSmithproxy.administrator_inventory_status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if FakeSmithproxy.administrator_inventory_status != 200:
                return
            self.wfile.write(json.dumps({
                "state": "ready", "revision": FakeSmithproxy.config_revision,
                "content_hash": FakeSmithproxy.archive_hash,
                "restart_required": False,
                "authentication": {
                    "socket_enabled": True,
                    "socket_path": "/run/smithproxy/admin-auth.sock",
                },
                "pam_login_available": False,
                "administrators": [
                    {"name": name, "enabled": record["enabled"],
                     "password_authentication": record["password_authentication"],
                     "authorized_keys": record["authorized_keys"]}
                    for name, record in FakeSmithproxy.administrators.items()
                ],
            }).encode())
            return
        if self.path == "/api/session":
            FakeSmithproxy.administrator_session_requests += 1
            token = self.bearer_token()
            administrator = FakeSmithproxy.administrator_sessions.get(token)
            record = FakeSmithproxy.administrators.get(administrator)
            if not administrator or not record or not record["enabled"]:
                self.send_error(401)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "state": "ready", "principal": administrator,
                "authentication_method": "password",
                "capabilities": {"standard": True, "administrator": True, "archive": False},
            }).encode())
            return
        if self.path == "/api/config/archive/resources":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "state": "ready", "content_hash": FakeSmithproxy.archive_hash,
                "resources": [{"path": "gui.cfg", "size": len(FakeSmithproxy.gui_resource),
                               "executable": False}],
            }).encode())
            return
        if self.path == "/api/config/archive/resource?path=gui.cfg":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(FakeSmithproxy.gui_resource_status)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            if FakeSmithproxy.gui_resource_status == 200:
                self.wfile.write(FakeSmithproxy.gui_resource.encode())
            return
        if self.path == "/api/config/v2/capabilities":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(FakeSmithproxy.transaction_capabilities).encode())
            return
        if self.path == "/api/config/state":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            FakeSmithproxy.state_requests += 1
            self.send_response(FakeSmithproxy.state_status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if FakeSmithproxy.state_status != 200:
                return
            self.wfile.write(json.dumps({
                "state": "ready",
                "revision": FakeSmithproxy.config_revision,
                "saved_revision": FakeSmithproxy.config_revision,
                "unsaved": False,
                "config": FakeSmithproxy.config_sections,
            }).encode())
            return
        if self.path == "/api/config/v2/revision":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            FakeSmithproxy.revision_requests += 1
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "success": {"revision": FakeSmithproxy.config_revision},
            }).encode())
            return
        if self.path == "/api/diag/proxy/listener/stats":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"listeners": [
                {"name": "tcp", "workers": 2, "sessions_total": 12,
                 "sessions_active": 3, "bytes_up": 1024, "bytes_down": 2048},
                {"name": "tls", "workers": 1, "sessions_total": 7,
                 "sessions_active": 1, "bytes_up": 512, "bytes_down": 256},
            ]}).encode())
            return
        if self.path == "/api/diag/ssl/cache/stats":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"cache_size":42,"max_size":1000}')
            return
        if self.path == "/api/diag/proxy/neighbor/list?max_days=30":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps([
                {"hostname": "private-neighbor.example", "tags": "office", "last_seen": 1,
                 "stats": [{"relative_days": 0, "counter": 3, "bytes_up": 100, "bytes_down": 200,
                            "labels": ["tls", "browser"]}]},
                {"hostname": "another-private.example", "tags": "", "last_seen": 1,
                 "stats": [{"relative_days": 3, "counter": 4, "bytes_up": 10, "bytes_down": 20}]},
            ]).encode())
            return
        if self.path == "/api/diag/network/interfaces":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "schema_version": 1,
                "state": "ready",
                "generation": 42,
                "snapshot_valid": True,
                "roles_valid": True,
                "route_generation": 8,
                "role_generation": 3,
                "route_changed_at": "2026-11-12T10:00:00Z",
                "role_changed_at": "2026-11-12T10:00:01Z",
                "sampled_at_unix_ms": int(time.time() * 1000),
                "synchronization": {
                    "running": True, "attempts": 3, "successes": 3, "errors": 0,
                    "event_datagrams": 15, "changed_event_datagrams": 4,
                },
                "totals": {
                    "interfaces": 3, "addresses": 5,
                    "ipv4_addresses": 3, "ipv6_addresses": 2,
                },
                "interfaces": [
                    {"ifindex": 1, "name": "lo", "role": "Local", "flags": 73,
                     "uplink": False, "addresses": [
                         {"family": "IPv4", "address": "127.0.0.1", "prefix_length": 8,
                          "scope": 254, "flags": 128},
                         {"family": "IPv6", "address": "::1", "prefix_length": 128,
                          "scope": 254, "flags": 128}]},
                    {"ifindex": 2, "name": "lan0", "role": "Inside", "flags": 69699,
                     "uplink": False, "addresses": [
                         {"family": "IPv4", "address": "192.0.2.10", "prefix_length": 24,
                          "scope": 0, "flags": 128}]},
                    {"ifindex": 3, "name": "wan0", "role": "Outside", "flags": 69699,
                     "uplink": True, "addresses": [
                         {"family": "IPv4", "address": "198.51.100.2", "prefix_length": 24,
                          "scope": 0, "flags": 128},
                         {"family": "IPv6", "address": "2001:db8::2", "prefix_length": 64,
                          "scope": 0, "flags": 0}]},
                ],
                "last_error": "",
                "last_error_code": None,
            }).encode())
            return
        if self.path == "/api/diag/proxy/session/list":
            FakeSmithproxy.api_key = self.headers.get("X-API-Key")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps([
                {
                    "oid": "secret-session-id",
                    "origin": "tls acceptor",
                    "policy": "confidential-policy",
                    "classification": {
                        "sift": ["HTTPS"], "lored": ["Web browsing"],
                        "lored_status": "classified",
                    },
                    "left": [{"host": "10.20.30.40", "port": "43100", "com": "tls"}],
                    "right": [{"host": "private.example", "port": "443", "com": "tls"}],
                    "stats": {
                        "speed": {"up": 100, "down": 200},
                        "counters": {"bytes_up": 1000, "bytes_down": 2000},
                    },
                },
                {
                    "oid": "another-secret-session-id",
                    "origin": "plain acceptor",
                    "policy": "another-confidential-policy",
                    "left": [{"host": "10.20.30.41", "port": "43101", "com": "tcp"}],
                    "right": [{"host": "other.private", "port": "80", "com": "tcp"}],
                    "stats": {
                        "speed": {"up": 25, "down": 50},
                        "counters": {"bytes_up": 250, "bytes_down": 500},
                    },
                },
            ]).encode())
            return
        self.send_error(404)

    def administrator_mutation(self, expected_document, state):
        if (not self.administrator_authenticated() or
                self.headers.get("X-Smithproxy-Expected-Revision") !=
                FakeSmithproxy.config_revision or
                self.headers.get("X-Smithproxy-Archive-SHA256") !=
                FakeSmithproxy.archive_hash):
            self.send_error(401)
            return
        document = json.loads(
            self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        if document != expected_document:
            self.send_error(400)
            return
        name = document["name"]
        if state == "created":
            FakeSmithproxy.administrators[name] = {
                "password": document["password"], "enabled": True,
                "password_authentication": True, "authorized_keys": []}
        elif state == "password_changed":
            FakeSmithproxy.administrators[name]["password"] = document["password"]
        elif state == "enabled_changed":
            FakeSmithproxy.administrators[name]["enabled"] = document["enabled"]
        elif state == "authorized_keys_changed":
            FakeSmithproxy.administrators[name]["authorized_keys"] = document["authorized_keys"]
        elif state == "password_authentication_changed":
            FakeSmithproxy.administrators[name]["password_authentication"] = document["enabled"]
        elif state == "removed":
            FakeSmithproxy.administrators.pop(name, None)
        if state in {"password_changed", "enabled_changed", "removed"}:
            FakeSmithproxy.administrator_sessions = {
                token: owner for token, owner in FakeSmithproxy.administrator_sessions.items()
                if owner != name
            }
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "state": state, "administrator": document["name"],
            "revision": FakeSmithproxy.config_revision,
            "content_hash": FakeSmithproxy.archive_hash,
            "changed": True, "restart_required": False,
        }).encode())

    def do_POST(self):
        runtime_only = {"/api/login"}
        if self.path in runtime_only:
            if not self.require_runtime():
                return
        elif not self.require_administrator():
            return

        if self.path == "/api/logout":
            FakeSmithproxy.administrator_logout_requests += 1
            token = self.bearer_token()
            valid_session = token in FakeSmithproxy.administrator_sessions
            if not valid_session:
                self.send_error(401)
                return
            FakeSmithproxy.administrator_sessions.pop(token, None)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"state": "logged_out"}).encode())
            return
        if self.path == "/api/admin/cli-ticket":
            FakeSmithproxy.cli_ticket_sequence += 1
            ticket = f"{FakeSmithproxy.cli_ticket_sequence:064x}"
            FakeSmithproxy.cli_tickets.add(ticket)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "state": "ready",
                "ticket": ticket,
                "expires_in_seconds": 30,
            }).encode())
            return
        if self.path == "/api/login":
            FakeSmithproxy.administrator_login_requests += 1
            FakeSmithproxy.administrator_login_sources.append(
                self.headers.get("X-Smithproxy-GUI-Client-Address"))
            if self.headers.get("Content-Type") != "application/x-www-form-urlencoded":
                self.send_error(415)
                return
            encoded = self.rfile.read(
                int(self.headers.get("Content-Length", "0"))).decode()
            fields = urllib.parse.parse_qs(
                encoded, keep_blank_values=True, strict_parsing=True)
            unique_fields = all(len(value) == 1 for value in fields.values())
            regular_fields = {"username", "password"}
            initial_fields = {
                "username", "password", "new_password", "confirm_password"}
            field_names = frozenset(fields)
            if field_names not in {frozenset(regular_fields), frozenset(initial_fields)} or \
                    not unique_fields:
                self.send_error(400)
                return
            administrator = fields["username"][0]
            record = FakeSmithproxy.administrators.get(administrator)
            password_unset = record and record["enabled"] and record["password"] is None
            if password_unset and set(fields) == regular_fields:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "error": "password_change_required",
                }).encode())
                return
            if password_unset:
                new_password = fields["new_password"][0]
                confirmed = new_password and new_password == fields["confirm_password"][0]
                if not confirmed:
                    self.send_response(409)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "error": "initial_password_rejected",
                    }).encode())
                    return
                record["password"] = new_password
            accepted = record and record["enabled"] and record["password"] == fields["password"][0]
            if password_unset:
                accepted = record["password"] == fields["new_password"][0]
            if not accepted:
                self.send_error(401)
                return
            FakeSmithproxy.administrator_session_sequence += 1
            access_token = f"{FakeSmithproxy.administrator_session_sequence:032x}"
            FakeSmithproxy.administrator_sessions[access_token] = administrator
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"access_token": access_token}).encode())
            return
        if self.path == "/api/admin/administrators":
            self.administrator_mutation(
                {"name": "operations-admin", "password": "new secure password"},
                "created")
            return
        if self.path != "/api/config/uni/get":
            self.send_error(404)
            return
        FakeSmithproxy.legacy_section_requests += 1
        try:
            length = int(self.headers.get("Content-Length", "0"))
            document = json.loads(self.rfile.read(length))
            section = document["params"]["section"]
            value = FakeSmithproxy.config_sections[section]
        except (KeyError, ValueError, json.JSONDecodeError):
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"success": {section: value}}).encode())

    def do_PUT(self):
        if not self.require_administrator():
            return
        if self.path == "/api/admin/administrators/password":
            self.administrator_mutation(
                {"name": "operations-admin", "password": "rotated secure password"},
                "password_changed")
            return
        if self.path == "/api/admin/administrators/authorized-keys":
            self.administrator_mutation(
                {"name": "operations-admin", "authorized_keys": [
                    "ssh-ed25519 AAAA operations@host"]},
                "authorized_keys_changed")
            return
        if self.path != "/api/config/archive/resource?path=gui.cfg":
            self.send_error(404)
            return
        if (self.headers.get("X-Smithproxy-Expected-Revision") != FakeSmithproxy.config_revision or
                self.headers.get("X-Smithproxy-Archive-SHA256") != FakeSmithproxy.archive_hash):
            self.send_error(409)
            return
        FakeSmithproxy.published_gui_resource = self.rfile.read(
            int(self.headers.get("Content-Length", "0"))).decode()
        FakeSmithproxy.gui_resource = FakeSmithproxy.published_gui_resource
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "state": "written", "content_hash": "sha256:" + "f" * 64,
            "restart_required": True,
        }).encode())

    def do_PATCH(self):
        if not self.require_administrator():
            return
        if self.path == "/api/admin/administrators/enabled":
            self.administrator_mutation(
                {"name": "operations-admin", "enabled": False},
                "enabled_changed")
            return
        if self.path == "/api/admin/administrators/password-authentication":
            self.administrator_mutation(
                {"name": "operations-admin", "enabled": False},
                "password_authentication_changed")
            return
        self.send_error(404)

    def do_DELETE(self):
        if not self.require_administrator():
            return
        if self.path == "/api/admin/administrators":
            self.administrator_mutation(
                {"name": "operations-admin"}, "removed")
            return
        self.send_error(404)

    def log_message(self, *_args):
        return


def wait_for_state(port: int, expected: str):
    last_body = None
    for _ in range(60):
        try:
            status, _, body = request(port, "/healthz")
            last_body = body
            if status == 200 and json.loads(body)["smithproxy"]["state"] == expected:
                return body
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(
        f"server did not reach Smithproxy state {expected}: {last_body!r}")


def wait_for_snapshot_state(port: int, expected: str, headers=None):
    for _ in range(140):
        try:
            status, _, body = request(port, "/api/v1/status", headers=headers)
            snapshot = json.loads(body)
            if status == 200 and snapshot["smithproxy"]["state"] == expected:
                return snapshot
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(f"status endpoint did not reach Smithproxy state {expected}")


def wait_for_config(port: int, gateway_secret: str, headers=None):
    headers = headers or {"X-Smithproxy-GUI-Gateway": gateway_secret}
    last_snapshot = None
    for _ in range(140):
        try:
            status, _, body = request(port, "/api/v1/config/snapshot", headers=headers)
            snapshot = json.loads(body)
            last_snapshot = snapshot
            if status == 200 and snapshot["state"] == "ready":
                return snapshot, body
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(f"configuration endpoint did not become ready: {last_snapshot}")


def wait_for_config_detail(port: int, gateway_secret: str, expected: str, headers=None):
    headers = headers or {"X-Smithproxy-GUI-Gateway": gateway_secret}
    last_snapshot = None
    for _ in range(140):
        try:
            _, _, body = request(port, "/api/v1/config/snapshot", headers=headers)
            snapshot = json.loads(body)
            last_snapshot = snapshot
            if snapshot.get("state") == "unavailable" and snapshot.get("detail") == expected:
                return snapshot, body
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(f"configuration endpoint did not report {expected!r}: {last_snapshot}")


def login_gui(port: int, gateway_secret: str):
    transport_headers = {"X-Smithproxy-GUI-Gateway": gateway_secret}
    mutation_headers = {
        **transport_headers,
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-Smithproxy-GUI-CSRF": "1",
        "Sec-Fetch-Site": "same-origin",
    }
    status, response_headers, body = request(
        port, "/api/v1/auth/login", "POST", mutation_headers,
        json.dumps({
            "administrator": "security-admin",
            "password": "correct horse battery staple",
        }))
    assert status == 200, body
    return {
        **transport_headers,
        "Cookie": response_headers["Set-Cookie"].split(";", 1)[0],
    }


def main() -> int:
    binary, assets, api_contract_path = sys.argv[1:]
    api_contract = load_api_contract(api_contract_path)
    port = free_port()
    environment = os.environ.copy()
    for key in ("SMITHPROXY_API_URL", "SMITHPROXY_API_KEY", "SMITHPROXY_CA_CERT",
                "SMITHPROXY_GUI_RUNTIME_KEY_FILE",
                "SMITHPROXY_GUI_PREVIOUS_RUNTIME_KEY_FILE",
                "SMITHPROXY_GUI_GATEWAY_SECRET",
                "SMITHPROXY_GUI_GATEWAY_SECRET_FILE",
                "SMITHPROXY_GUI_GATEWAY_PREVIOUS_SECRET_FILE"):
        environment.pop(key, None)
    process = subprocess.Popen(
        [binary, "--port", str(port), "--bind", "127.0.0.1", "--base-path",
         "/ws001/smithproxy-gui/", "--assets", assets],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(50):
            try:
                if request(port, "/healthz")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError("server did not become ready")

        status, headers, body = request(port, "/healthz")
        assert status == 200
        health = json.loads(body)
        assert health["smithproxy"]["state"] == "unconfigured"
        assert health["smithproxy"]["checked_at_unix_ms"] is None
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'self'" in headers["Content-Security-Policy"]
        assert "frame-ancestors 'self'" in headers["Content-Security-Policy"]
        assert "form-action 'self'" in headers["Content-Security-Policy"]
        assert headers["X-Frame-Options"] == "SAMEORIGIN"
        assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert headers["Origin-Agent-Cluster"] == "?1"
        assert headers["X-Permitted-Cross-Domain-Policies"] == "none"
        assert "camera=()" in headers["Permissions-Policy"]
        assert headers["Cache-Control"] == "no-store"
        health_request_id = headers["X-Request-ID"]
        assert re.fullmatch(r"[0-9a-f]+-[1-9][0-9]*", health_request_id)
        assert request(port, "/healthz", headers={"Host": "rebind.attacker.invalid"})[0] == 200

        for host in (f"localhost:{port}", f"LOCALHOST.:{port}", f"127.0.0.2:{port}", f"[::1]:{port}"):
            assert request(
                port, "/ws001/smithproxy-gui/api/v1/status", headers={"Host": host})[0] == 401
        for host in (
            "rebind.attacker.invalid", "localhost.attacker.invalid", "127.0.0.1.attacker.invalid",
            "localhost:0", "localhost:65536", "[::1]suffix",
        ):
            assert_error_response(request(
                port, "/ws001/smithproxy-gui/api/v1/status", headers={"Host": host}),
                421, "request.invalid_host")
        status, headers, body = request(port, "/ws001/smithproxy-gui/api/v1/capabilities")
        capabilities = json.loads(body)
        assert status == 200
        assert headers["X-Request-ID"] != health_request_id
        assert capabilities["base_path"] == "/ws001/smithproxy-gui"
        assert capabilities["config_transaction_state"] == "unavailable"
        assert capabilities["features"]["config_read"] is False
        assert capabilities["features"]["config_write"] is False
        assert capabilities["features"]["optional_group_materialization"] is False
        assert capabilities["features"]["structural_drafts"] is False
        assert capabilities["features"]["structural_collections"] == []
        assert capabilities["features"]["drafts"] is False
        assert capabilities["features"]["draft_preflight"] is False
        assert capabilities["features"]["jobs"] is False
        assert capabilities["features"]["events"] is False
        assert capabilities["features"]["alerts"] is False
        assert capabilities["features"]["audit"] is False
        assert capabilities["features"]["smithproxy_events"] is False
        assert capabilities["features"]["metrics"] is False
        assert capabilities["features"]["session_activity"] is False
        assert capabilities["features"]["tls_monitoring"] is False
        assert capabilities["features"]["neighbor_monitoring"] is False
        assert capabilities["features"]["interface_monitoring"] is False

        for protected_path in (
            "/api/v1/status", "/api/v1/metrics/summary", "/api/v1/sessions/activity",
            "/api/v1/tls/cache/summary", "/api/v1/network/neighbors/summary",
            "/api/v1/network/interfaces/summary", "/api/v1/events/recent", "/api/v1/events",
            "/api/v1/alerts", "/api/v1/audit/recent", "/api/v1/jobs",
            "/api/v1/admin/administrators",
        ):
            assert request(port, "/ws001/smithproxy-gui" + protected_path)[0] == 401
        assert_error_response(request(
            port, "/ws001/smithproxy-gui/api/v1/config/draft/clear", "POST",
            headers={"Host": "rebind.attacker.invalid", "Content-Type": "application/json"},
            body=json.dumps({"expected_version": 0})), 421, "request.invalid_host")
        assert request(port, "/ws001/smithproxy-gui/api/v1/jobs/not-a-job")[0] == 401

        status, _, body = request(port, "/ws001/smithproxy-gui/api/v1/auth/session")
        assert status == 200
        assert json.loads(body) == {
            "mode": "standalone", "authenticated": False, "administrator": None}
        assert request(port, "/ws001/smithproxy-gui/api/v1/config/snapshot")[0] == 401

        status, headers, body = request(port, "/ws001/smithproxy-gui/")
        assert status == 200
        assert b"smithproxy-gui" in body
        assert headers["Cache-Control"] == "no-store"
        asset_match = re.search(rb'(?:src|href)="\./(assets/[^"]+)"', body)
        assert asset_match is not None
        asset_path = "/ws001/smithproxy-gui/" + asset_match.group(1).decode("ascii")
        status, headers, _ = request(port, asset_path)
        assert status == 200
        assert headers["Cache-Control"] == "public, max-age=31536000, immutable"
        assert request(port, "/ws001/smithproxy-gui/assets/%2e%2e/secret")[0] == 400
        assert request(port, "/outside")[0] == 404
        assert request(port, "/healthz", "POST")[0] == 405
    finally:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    assert process.returncode == 0, process.stderr.read()

    fake_port = free_port()
    fake = http.server.ThreadingHTTPServer(("127.0.0.1", fake_port), FakeSmithproxy)
    fake_thread = threading.Thread(target=fake.serve_forever, daemon=True)
    fake_thread.start()
    secret = "integration-secret-that-must-not-leak"
    FakeSmithproxy.runtime_api_key = secret
    gateway_secret = "gateway-secret-used-only-by-integration-tests"
    previous_gateway_secret = "previous-gateway-secret-used-by-tests"
    FakeSmithproxy.gateway_tokens = {gateway_secret, previous_gateway_secret}
    with tempfile.NamedTemporaryFile() as certificate, \
            tempfile.TemporaryDirectory(prefix="smithproxy-gui-credentials-") as credentials:
        certificate.write(b"test-ca")
        certificate.flush()
        credential_root = Path(credentials)
        runtime_key_file = credential_root / "gui-api.key"
        runtime_key_file.write_text(secret)
        runtime_key_file.chmod(0o600)
        gateway_secret_file = credential_root / "gui-gateway.key"
        gateway_secret_file.write_text(gateway_secret)
        gateway_secret_file.chmod(0o600)
        previous_gateway_file = Path(str(gateway_secret_file) + ".previous")
        previous_gateway_file.write_text(previous_gateway_secret)
        previous_gateway_file.chmod(0o600)
        configured_gui_file = credential_root / "gui.cfg"
        write_gui_bootstrap(
            configured_gui_file, f"http://127.0.0.1:{fake_port}",
            certificate.name, runtime_key_file, gateway_secret_file)
        FakeSmithproxy.gui_resource = FakeSmithproxy.initial_gui_resource
        FakeSmithproxy.gui_resource_status = 200
        FakeSmithproxy.administrators = {
            "security-admin": {
                "password": "correct horse battery staple", "enabled": True,
                "password_authentication": True, "authorized_keys": []},
            "disabled-admin": {
                "password": "disabled administrator password", "enabled": False,
                "password_authentication": True, "authorized_keys": []},
            "initial-admin": {"password": None, "enabled": True,
                              "password_authentication": True, "authorized_keys": []},
        }
        FakeSmithproxy.administrator_sessions = {}

        configured_port = free_port()
        configured_environment = environment.copy()
        configured_environment.update({
            "HTTP_PROXY": "http://127.0.0.1:1",
        })
        configured = subprocess.Popen(
            [binary, "--history-dir", "off", "--gui-config-file", str(configured_gui_file),
             "--port", str(configured_port), "--assets", assets],
            env=configured_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            gateway_transport_headers = {
                "X-Smithproxy-GUI-Gateway": gateway_secret,
            }
            health_body = wait_for_state(configured_port, "ready")
            assert FakeSmithproxy.api_key == secret
            assert secret.encode() not in health_body
            assert isinstance(json.loads(health_body)["smithproxy"]["checked_at_unix_ms"], int)
            protected_paths = (
                "/api/v1/status", "/api/v1/events/recent", "/api/v1/events", "/api/v1/alerts",
                "/api/v1/audit/recent",
                "/api/v1/metrics/summary", "/api/v1/tls/cache/summary",
                "/api/v1/network/neighbors/summary", "/api/v1/network/interfaces/summary",
                "/api/v1/sessions/activity",
            )
            for path in protected_paths:
                assert request(configured_port, path)[0] == 401
                assert request(configured_port, path, headers={
                    "X-Smithproxy-GUI-Gateway": "incorrect-gateway-secret-value-000",
                })[0] == 401
            assert request(configured_port, "/api/v1/status")[0] == 401
            assert request(configured_port, "/api/v1/future-management-endpoint")[0] == 401
            assert request(
                configured_port, "/api/v1/future-management-endpoint",
                headers=gateway_transport_headers)[0] == 404
            assert request(
                configured_port, "/api/v1/future-mutation", "POST")[0] == 401
            assert request(
                configured_port, "/api/v1/future-mutation", "POST",
                headers=gateway_transport_headers)[0] == 404

            login_headers = {
                **gateway_transport_headers,
                "Host": f"127.0.0.1:{configured_port}",
                "Origin": f"http://127.0.0.1:{configured_port}",
                "Content-Type": "application/json",
                "X-Smithproxy-GUI-CSRF": "1",
                "Sec-Fetch-Site": "same-origin",
            }
            status, _, body = request(
                configured_port, "/api/v1/auth/login", "POST", login_headers,
                json.dumps({"administrator": "initial-admin", "password": ""}))
            assert status == 409, body
            assert FakeSmithproxy.administrator_login_sources[-1] == "127.0.0.1"
            password_change_error = json.loads(body)["error"]
            assert password_change_error["code"] == "auth.password_change_required"
            assert password_change_error["message"] == "password_change_required"
            status, _, body = request(
                configured_port, "/api/v1/auth/login", "POST", login_headers,
                json.dumps({
                    "administrator": "initial-admin",
                    "password": "",
                    "newPassword": "first password for initial admin",
                    "confirmPassword": "first password for initial admin",
                }))
            assert status == 200, body
            assert FakeSmithproxy.administrator_login_sources[-1] == "127.0.0.1"
            assert FakeSmithproxy.administrators["initial-admin"]["password"] == \
                "first password for initial admin"
            FakeSmithproxy.administrator_sessions = {
                token: administrator
                for token, administrator in FakeSmithproxy.administrator_sessions.items()
                if administrator != "initial-admin"
            }
            FakeSmithproxy.administrators.pop("initial-admin")
            status, response_headers, body = request(
                configured_port, "/api/v1/auth/login", "POST", login_headers,
                json.dumps({
                    "administrator": "security-admin",
                    "password": "correct horse battery staple",
                }))
            assert status == 200, body
            assert FakeSmithproxy.administrator_login_sources[-1] == "127.0.0.1"
            gateway_headers = {
                **gateway_transport_headers,
                "Cookie": response_headers["Set-Cookie"].split(";", 1)[0],
            }
            FakeSmithproxy.administrator_session_requests = 0
            status, _, body = request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)
            assert status == 200, body
            assert FakeSmithproxy.administrator_session_requests == 0
            assert_gui_api_contract(
                configured_port, gateway_secret, gateway_headers, api_contract)
            delegated_access_token = next(iter(FakeSmithproxy.administrator_sessions))
            runtime_header = {"X-API-Key": secret}
            bearer_header = {
                "Authorization": f"Bearer {delegated_access_token}",
            }
            assert request(fake_port, "/api/gui/health")[0] == 401
            assert request(
                fake_port, "/api/gui/health", headers=runtime_header)[0] == 200
            assert request(
                fake_port, "/api/config/state", headers=runtime_header)[0] == 401
            assert request(
                fake_port, "/api/config/state", headers=bearer_header)[0] == 401
            assert request(fake_port, "/api/config/state", headers={
                "X-API-Key": "wrong-runtime-key",
                **bearer_header,
            })[0] == 401
            assert request(fake_port, "/api/config/state", headers={
                **runtime_header,
                "Authorization": "Bearer " + "f" * 32,
            })[0] == 401
            assert request(fake_port, "/api/config/state", headers={
                **runtime_header,
                **bearer_header,
            })[0] == 200
            wait_for_config(configured_port, gateway_secret, gateway_headers)
            assert FakeSmithproxy.state_requests >= 1
            status, _, body = request(
                configured_port, "/api/v1/status", headers=gateway_headers)
            snapshot = json.loads(body)
            assert status == 200
            assert snapshot["smithproxy"]["configured"] is True
            assert snapshot["smithproxy"]["state"] == "ready"
            assert snapshot["smithproxy"]["total_probes"] >= 1
            assert isinstance(snapshot["smithproxy"]["latency_ms"], int)
            assert len(snapshot["smithproxy"]["history"]) >= 1
            assert snapshot["smithproxy"]["availability_window"]["successful"] >= 1
            assert request(configured_port, "/api/v1/status", headers={
                **gateway_headers, "Host": "saslik.example.test",
            })[0] == 200
            status, _, body = request(configured_port, "/api/v1/status", headers={
                "X-Smithproxy-GUI-Gateway": previous_gateway_secret,
                "Cookie": gateway_headers["Cookie"],
            })
            assert status == 200
            assert json.loads(body)["smithproxy"]["state"] == "ready"
            status, _, body = request(
                configured_port, "/api/v1/events/recent", headers=gateway_headers)
            events = json.loads(body)
            assert status == 200
            assert events["smithproxy_events_available"] is False
            assert events["events"][-1]["message"] == "Smithproxy management connection is available"
            assert events["events"][-1]["category"] == "control-plane"
            assert events["events"][-1]["code"] == "control-plane.ready"
            assert len(events["events"]) <= 256
            latest_event_id = events["events"][-1]["id"]
            status, headers, body = request(
                configured_port, "/api/v1/events", headers=gateway_headers)
            assert status == 200
            assert headers["Content-Type"] == "text/event-stream; charset=utf-8"
            assert f"id: {latest_event_id}\n".encode() in body
            assert b"event: snapshot\n" in body
            status, _, replay = request(configured_port, "/api/v1/events", headers={
                **gateway_headers, "Last-Event-ID": latest_event_id,
            })
            assert status == 200
            assert b": keepalive\n\n" in replay
            assert b"event: operational\n" not in replay
            status, _, reset = request(configured_port, "/api/v1/events", headers={
                **gateway_headers, "Last-Event-ID": "expired-event-id",
            })
            assert status == 200
            assert b"event: reset\n" in reset
            assert request(configured_port, "/api/v1/events", headers={
                **gateway_headers, "Last-Event-ID": "x" * 97,
            })[0] == 400
            status, _, body = request(
                configured_port, "/api/v1/alerts", headers=gateway_headers)
            alerts = json.loads(body)
            assert status == 200
            assert isinstance(alerts["generated_at_unix_ms"], int)
            assert alerts["alerts"] == []
            last_success = snapshot["smithproxy"]["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/metrics/summary", headers=gateway_headers)
            metrics = json.loads(body)
            assert status == 200
            assert metrics["state"] == "ready"
            assert metrics["totals"] == {
                "workers": 3, "sessions_total": 19, "sessions_active": 4,
                "bytes_up": 1536, "bytes_down": 2304,
            }
            assert [item["name"] for item in metrics["listeners"]] == ["tcp", "tls"]
            assert metrics["history"][-1]["state"] == "ready"
            assert metrics["history"][-1]["sessions_active"] == 4
            metrics_last_success = metrics["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/tls/cache/summary", headers=gateway_headers)
            tls_cache = json.loads(body)
            assert status == 200
            assert tls_cache["state"] == "ready"
            assert tls_cache["size"] == 42
            assert tls_cache["capacity"] == 1000
            tls_cache_last_success = tls_cache["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/network/neighbors/summary", headers=gateway_headers)
            neighbors = json.loads(body)
            assert status == 200
            assert neighbors["state"] == "ready"
            assert neighbors["hosts_total"] == 2
            assert neighbors["active_today"] == 1
            assert neighbors["active_week"] == 2
            assert neighbors["observations"] == 7
            assert neighbors["bytes_up"] == 110
            assert neighbors["bytes_down"] == 220
            assert neighbors["entries"][0]["hostname"] == "private-neighbor.example"
            assert neighbors["entries"][0]["tags"] == "office"
            assert neighbors["entries"][0]["samples"][0]["labels"] == ["tls", "browser"]
            neighbor_last_success = neighbors["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/network/interfaces/summary", headers=gateway_headers)
            interfaces = json.loads(body)
            assert status == 200
            assert interfaces["state"] == "ready"
            assert interfaces["generation"] == 42
            assert interfaces["interfaces"] == 3
            assert interfaces["addresses"] == 5
            assert interfaces["ipv4_addresses"] == 3
            assert interfaces["ipv6_addresses"] == 2
            assert interfaces["snapshot_valid"] is True
            assert interfaces["roles_valid"] is True
            assert interfaces["route_generation"] == 8
            assert interfaces["role_generation"] == 3
            assert interfaces["inventory"][1]["name"] == "lan0"
            assert interfaces["inventory"][2]["uplink"] is True
            assert interfaces["inventory"][2]["addresses"][1]["address"] == "2001:db8::2"
            assert interfaces["last_error_code"] is None
            assert interfaces["last_error_detail"] is None
            assert b"private" not in body
            interface_last_success = interfaces["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/sessions/activity", headers=gateway_headers)
            activity = json.loads(body)
            assert status == 200
            assert activity["state"] == "ready"
            assert activity["total"] == 2
            assert activity["speed_up"] == 125
            assert activity["speed_down"] == 250
            assert [item["protocol"] for item in activity["protocols"]] == ["tcp", "tls"]
            assert b"10.20.30.40" not in body
            assert b"private.example" not in body
            assert b"secret-session-id" not in body
            assert b"confidential-policy" not in body
            activity_last_success = activity["last_success_at_unix_ms"]
            status, _, body = request(
                configured_port, "/api/v1/sessions", headers=gateway_headers)
            sessions = json.loads(body)
            assert status == 200
            assert sessions["state"] == "ready"
            assert sessions["closed_retention_seconds"] == 300
            assert sessions["entries"][0]["sift_classifications"] == []
            assert sessions["entries"][1]["sift_classifications"] == ["HTTPS"]
            assert sessions["entries"][1]["lored_classifications"] == ["Web browsing"]
            assert sessions["entries"][1]["lored_status"] == "classified"

            assert request(configured_port, "/api/v1/config/snapshot")[0] == 401
            assert request(
                configured_port, "/api/v1/config/snapshot",
                headers={"X-Smithproxy-GUI-Gateway": "incorrect-gateway-secret-value-000"},
            )[0] == 401
            config_snapshot, config_body = wait_for_config(
                configured_port, gateway_secret, gateway_headers)
            assert config_snapshot["view"] == "runtime"
            assert config_snapshot["revision"] == FakeSmithproxy.config_revision
            assert FakeSmithproxy.state_requests >= 1

            # Force the legacy parallel section fan-out. Every worker must
            # receive the gateway authority from the request thread.
            legacy_requests = FakeSmithproxy.legacy_section_requests
            FakeSmithproxy.state_status = 404
            time.sleep(1.05)
            try:
                config_snapshot, _ = wait_for_config(
                    configured_port, gateway_secret, gateway_headers)
            finally:
                FakeSmithproxy.state_status = 200
            assert config_snapshot["state"] == "ready"
            assert FakeSmithproxy.legacy_section_requests > legacy_requests

            assert len(config_snapshot["policies"]) == 1
            assert config_snapshot["policies"][0]["name"] == "office policy"
            assert config_snapshot["policies"][0]["enabled"] is True
            assert config_snapshot["policies"][0]["sources"] == ["office"]
            assert config_snapshot["policies"][0]["features"] == ["sinkhole"]
            assert config_snapshot["policies"][0]["detection_profile"] == "default-detection"
            assert config_snapshot["policies"][0]["script_profile"] == "audit-script"
            assert len(config_snapshot["addresses"]) == 2
            assert config_snapshot["ports"][0]["start"] == 443
            assert config_snapshot["protocols"][0]["number"] == 6
            assert config_snapshot["settings"]["ports"] == {
                "plaintext": 50080,
                "tls": 50443,
                "udp": 50080,
                "dtls": 50443,
                "quic": 443,
                "socks": 1080,
                "http_connect": 3128,
            }
            assert config_snapshot["settings"]["ocsp_status_ttl"] == 1800
            assert config_snapshot["settings"]["crl_status_ttl"] == 86400
            assert config_snapshot["settings"]["logging"] == {
                "default_write_payload": False,
                "payload_directory": "/private/payloads",
                "payload_directory_configured": True,
                "pcap_single_quota": 100,
                "level": 6,
                "file_configured": True,
                "file": "/private/log/messages.log",
                "console": True,
                "ssl_key_file_configured": True,
                "ssl_key_file": "/private/log/tls.keys",
                "syslog_server_configured": True,
                "syslog_server": "192.0.2.60",
                "syslog_port": 514,
                "syslog_facility": 23,
                "syslog_level": 6,
                "syslog_family": 4,
            }
            assert config_snapshot["settings"]["auxiliary"] == {
                "udp_quick_port_count": 1,
                "udp_quick_ports": ["0"],
                "certificates_path_configured": True,
                "certificates_path": "/private/certs",
                "certificate_password_configured": True,
                "certificate_password": "private-ca-password",
                "certificate_transparency_log_configured": True,
                "certificate_transparency_log": "/private/ct-log-list.cnf",
                "certificate_transparency_log_url": "https://ct.example/list",
                "custom_certificate_fallback_directory_configured": False,
                "custom_certificate_fallback_directory": "",
                "ca_bundle_path_configured": True,
                "ca_bundle_path": "/private/ca-bundle",
                "ca_bundle_file_configured": True,
                "ca_bundle_file": "/private/ca-bundle.pem",
                "messages_directory_configured": True,
                "messages_directory": "/private/messages",
                "payload_file_prefix_configured": True,
                "payload_file_prefix": "private-prefix",
                "payload_file_suffix_configured": True,
                "payload_file_suffix": "private-suffix",
                "cli_ssh_enabled": True,
                "cli_ssh_address": "127.0.0.1",
                "cli_ssh_port": 2200,
                "cli_ssh_bind_interface_configured": False,
                "cli_ssh_bind_interface": "",
                "web_rating_key_configured": True,
                "web_rating_key": "private-rating-key",
                "admin_group_configured": True,
                "admin_group": "private-admins",
                "tuning": {
                    "host_buffer_min": 2048, "host_buffer_max_multiplier": 1024,
                    "host_write_full": 200000, "host_io_batch": 262144,
                    "tls_write_chunk": 20480, "quic_listener_receive_buffer": 1048576,
                    "quic_inbox_packets": 4096, "quic_inbox_bytes": 16777216,
                    "host_open_timeout": 7,
                    "host_idle_timeout": 3600, "neighbor_cache_size": 8000,
                },
                "thread_pool_logging": False,
                "socks_async_dns": True,
                "socks_ip_version_mixing": True,
                "socks_prefer_ipv6": False,
                "socks_proxy_authorization": True,
                "http_connect_proxy_authorization": False,
            }
            assert config_snapshot["settings"]["nameservers"] == ["192.0.2.53"]
            assert config_snapshot["settings"]["http_api"] == {
                "key_count": 1,
                "keys": ["backend-secret-value"],
                "allowed_ip_count": 1,
                "allowed_ips": ["127.0.0.1"],
                "key_timeout": 3600,
                "port": 55555,
                "key_extend_on_access": True,
                "loopback_only": True,
                "pam_login": False,
                "allow_api_header": False,
                "bind_address_configured": True,
                "bind_address": "192.0.2.77",
                "bind_interface_configured": True,
                "bind_interface": "private-api0",
            }
            assert config_snapshot["settings"]["webhook"] == {
                "enabled": True, "tls_verify": True, "synchronous_mode": True,
                "url_configured": True,
                "url": "https://private-webhook.example/",
                "sift_enabled": True, "sift_url_configured": True,
                "sift_url": "http://private-sift.example/webhook",
                "sift_tenant_configured": True, "sift_instance_configured": True,
                "sift_tenant": "private-tenant", "sift_instance": "private-instance",
                "sift_payload_limit_per_direction": 524288, "sift_lored_mode": "required",
                "sift_lored_include_url": True,
                "hostid_configured": True, "bind_interface_configured": True,
                "hostid": "private-host-id", "bind_interface": "private-webhook0",
                "api_override": False, "ping_interval": 60,
                "nbr_update_interval": 600, "nbr_tag_refresh_age": 240,
                "task_debug": True, "task_debug_dump": False,
            }
            assert config_snapshot["captures"]["local"]["file_prefix_configured"] is True
            assert config_snapshot["captures"]["local"]["file_suffix_configured"] is True
            assert config_snapshot["debug"] == {
                "log_data_crc": False,
                "log_sockets": True,
                "log_online_cx_name": False,
                "log_srclines": True,
                "log_srclines_always": False,
                "module_override_count": 1,
                "module_overrides": [{"name": "proxy", "kind": "integer", "value": 7}],
            }
            assert {item["type"] for item in config_snapshot["profiles"]} == {
                "detection", "content", "tls", "ssh", "script", "authentication", "routing",
            }
            detection_profile = next(
                item for item in config_snapshot["profiles"] if item["type"] == "detection")
            assert detection_profile["private_reference_count"] == 1
            assert all(item["private_reference_count"] == 0
                       for item in config_snapshot["profiles"] if item["type"] != "detection")
            authentication_profile = next(
                item for item in config_snapshot["profiles"] if item["type"] == "authentication")
            assert authentication_profile["authentication"]["identities"] == [{
                "name": "private-identity-name",
                "detection_profile": "default-detection",
                "content_profile": "",
                "tls_profile": "",
                "alg_dns_profile": "",
            }]
            content_profile = next(
                item for item in config_snapshot["profiles"] if item["type"] == "content")
            assert content_profile["content"]["rules"] == [{
                "id": "content-rule-0-0",
                "match": "private-content-match",
                "replacement": "private-content-replacement",
                "match_configured": True,
                "replacement_configured": True,
                "replacement_has_value": True,
                "fill_length": True,
                "replace_each_nth": 3,
            }]
            assert secret.encode() not in config_body
            assert gateway_secret.encode() not in config_body
            # The authenticated administration API intentionally returns the
            # complete editable configuration, including configured secrets.
            assert b"backend-secret-value" in config_body
            assert b"private-ca-password" in config_body
            assert b"private-rating-key" in config_body
            assert b"192.0.2.77" in config_body
            assert b"private-api0" in config_body
            assert b"private-webhook.example" in config_body
            assert b"private-sift.example" in config_body
            assert b"private-tenant" in config_body
            assert b"private-instance" in config_body
            assert b"private-identity-name" in config_body
            assert b"private-host-id" in config_body
            assert b"private-webhook0" in config_body
            assert b"ct-log-list" in config_body
            assert b"ca-bundle.pem" in config_body
            assert b"private-admins" in config_body
            assert b"/private/captures" in config_body
            assert b"192.0.2.10" in config_body
            assert b"private0" in config_body
            assert b"/private/payloads" in config_body
            assert b"/private/log" in config_body
            assert b"192.0.2.60" in config_body
            for operational_value in (
                b"/private/certs", b"/private/ca-bundle", b"/private/messages",
                b"private-prefix", b"private-suffix",
            ):
                assert operational_value in config_body
            assert config_snapshot["security_assets"] == {
                "certificate_authorities": [
                    {"id": "certificate-authority-0", "name": "default", "path_configured": True,
                     "path": "/private/ca/default"},
                ],
                "certificate_authority_count": 1,
                "certificate_authority_path_count": 1,
                "starttls_signature_count": 1,
                "starttls_flow_step_count": 1,
                "detection_signature_count": 1,
                "detection_flow_step_count": 2,
                "signatures": [
                    {
                        "id": "starttls-signature-0", "kind": "starttls", "category": "",
                        "name": "smtp/starttls", "side": "client", "severity": 2, "group": "",
                        "enables": "", "engine": "", "on_match_error": "continue", "flow": [{
                            "id": "starttls-signature-0-flow-0", "side": "r", "type": "regex",
                            "expression_configured": True, "expression": "secret-starttls-regex",
                            "bytes_start": 0, "bytes_max": 0,
                        }],
                    },
                    {
                        "id": "detection-signature-0", "kind": "detection", "category": "",
                        "name": "http/request", "side": "client", "severity": 4, "group": "",
                        "enables": "", "engine": "", "on_match_error": "terminate", "flow": [
                            {
                                "id": "detection-signature-0-flow-0", "side": "r", "type": "regex",
                                "expression_configured": True, "expression": "secret-detection-regex",
                                "bytes_start": 0, "bytes_max": 0,
                            },
                            {
                                "id": "detection-signature-0-flow-1", "side": "r", "type": "regex",
                                "expression_configured": True, "expression": "another-secret-regex",
                                "bytes_start": 0, "bytes_max": 0,
                            },
                        ],
                    },
                ],
            }
            assert config_snapshot["augment_support"] is False
            assert config_snapshot["value_origins"] == []
            assert b"/private/ca/default" in config_body
            assert b"secret-starttls-regex" in config_body
            assert b"secret-detection-regex" in config_body
            assert b"private-content-match" in config_body
            assert b"private-content-replacement" in config_body

            status, _, body = request(configured_port, "/api/v1/auth/session")
            assert status == 401
            status, _, body = request(
                configured_port, "/api/v1/auth/session", headers=gateway_headers)
            assert status == 200
            assert json.loads(body) == {
                "mode": "gateway", "authenticated": True,
                "administrator": None}

            status, _, body = request(
                configured_port, "/api/v1/admin/administrators",
                headers=gateway_headers)
            assert status == 200
            assert json.loads(body) == {
                "state": "ready", "revision": FakeSmithproxy.config_revision,
                "content_hash": FakeSmithproxy.archive_hash,
                "restart_required": False,
                "authentication": {
                    "socket_enabled": True,
                    "socket_path": "/run/smithproxy/admin-auth.sock",
                },
                "pam_login_available": False,
                "administrators": [
                    {"name": "security-admin", "enabled": True,
                     "password_authentication": True, "authorized_keys": []},
                    {"name": "disabled-admin", "enabled": False,
                     "password_authentication": True, "authorized_keys": []},
                ],
            }
            assert FakeSmithproxy.api_key == secret

            administrator_headers = {
                **gateway_headers,
                "Host": f"127.0.0.1:{configured_port}",
                "Origin": f"http://127.0.0.1:{configured_port}",
                "Sec-Fetch-Site": "same-origin",
                "X-Smithproxy-GUI-CSRF": "1",
                "X-Smithproxy-Expected-Revision": FakeSmithproxy.config_revision,
                "X-Smithproxy-Archive-SHA256": FakeSmithproxy.archive_hash,
                "Content-Type": "application/json",
            }
            administrator_mutations = (
                ("create", {"name": "operations-admin",
                            "password": "new secure password"}, "created"),
                ("password", {"name": "operations-admin",
                              "password": "rotated secure password"},
                 "password_changed"),
                ("enabled", {"name": "operations-admin", "enabled": False},
                 "enabled_changed"),
                ("authorized-keys", {"name": "operations-admin", "authorized_keys": [
                    "ssh-ed25519 AAAA operations@host"]}, "authorized_keys_changed"),
                ("password-authentication", {"name": "operations-admin", "enabled": False},
                 "password_authentication_changed"),
                ("remove", {"name": "operations-admin"}, "removed"),
            )
            for operation, payload, expected_state in administrator_mutations:
                status, _, body = request(
                    configured_port,
                    f"/api/v1/admin/administrators/{operation}", "POST",
                    administrator_headers, json.dumps(payload))
                assert status == 200
                response = json.loads(body)
                assert response["state"] == expected_state
                assert response["administrator"] == "operations-admin"
                assert response["changed"] is True

            # A launcher-bootstrapped GUI can create its first persistent
            # gui.cfg through Smithproxy core. Absence is not treated as an
            # invalid existing resource, and the browser never writes CFtar.
            bootstrap_mutation_headers = {
                **gateway_headers,
                "Host": f"127.0.0.1:{configured_port}",
                "Origin": f"http://127.0.0.1:{configured_port}",
                "Sec-Fetch-Site": "same-origin",
                "X-Smithproxy-GUI-CSRF": "1",
                "X-Smithproxy-Expected-Revision": FakeSmithproxy.config_revision,
                "X-Smithproxy-Archive-SHA256": FakeSmithproxy.archive_hash,
                "Content-Type": "application/json",
            }
            FakeSmithproxy.gui_resource_status = 404
            status, _, body = request(
                configured_port, "/api/v1/config/gui", headers=gateway_headers)
            assert status == 200
            assert json.loads(body)["state"] == "absent"
            # A legacy section read has no version. Wait for a fresh atomic
            # snapshot before attempting to publish gui.cfg.
            time.sleep(1.05)
            wait_for_config(configured_port, gateway_secret, gateway_headers)
            first_gui_config = {
                "backend": {
                    "bind_address": "127.0.0.1", "port": configured_port,
                    "base_path": "/",
                },
                "frontend": None,
                "smithproxy": {
                    "api_url": f"http://127.0.0.1:{fake_port}",
                    "ca_cert": "/run/smithproxy-gui/api-ca.pem",
                    "api_token_file": "/run/credentials/smithproxy-gui.api-token",
                    "previous_api_token_file":
                        "/run/credentials/smithproxy-gui.api-token.previous",
                    "credential_enabled": True,
                    "credential_bootstrap_freshness_seconds": 300,
                    "credential_rotation_seconds": 86400,
                    "credential_overlap_seconds": 3600,
                    "cli_socket": "/run/smithproxy-cli.sock",
                },
                "gateway": {
                    "secret_file": "/run/credentials/smithproxy-gui.gateway",
                    "previous_secret_file": "",
                    "credential_enabled": True,
                    "credential_bootstrap_freshness_seconds": 300,
                    "credential_rotation_seconds": 86400,
                    "credential_overlap_seconds": 3600,
                },
            }
            status, _, body = request(
                configured_port, "/api/v1/config/gui/publish", "POST",
                bootstrap_mutation_headers, json.dumps(first_gui_config))
            assert status == 200, body
            assert json.loads(body)["state"] == "written"
            assert FakeSmithproxy.published_gui_resource is not None
            assert "api_token_file = \"/run/credentials/smithproxy-gui.api-token\"" in \
                FakeSmithproxy.published_gui_resource
            assert secret not in FakeSmithproxy.published_gui_resource
            FakeSmithproxy.gui_resource_status = 200
            status, _, body = request(
                configured_port, "/api/v1/config/gui", headers=gateway_headers)
            assert status == 200
            assert json.loads(body)["state"] == "ready"

            assert request(configured_port, "/api/v1/tools/dns/resolve?name=localhost")[0] == 401
            status, _, body = request(
                configured_port, "/api/v1/tools/dns/resolve?name=localhost",
                headers=gateway_headers)
            dns_lookup = json.loads(body)
            assert status == 200
            assert dns_lookup["source"] == "gui-core"
            assert dns_lookup["name"] == "localhost"
            assert dns_lookup["state"] == "resolved"
            assert dns_lookup["addresses"]
            assert request(
                configured_port, "/api/v1/tools/dns/resolve?name=127.0.0.1",
                headers=gateway_headers)[0] == 400
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "config_transaction_state"] == "review-required"
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["config_read"] is True
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["drafts"] is True
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["draft_preflight"] is True
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["structural_drafts"] is False
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["structural_collections"] == []
            assert json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])[
                "features"]["metrics"] is True
            authenticated_features = json.loads(request(
                configured_port, "/api/v1/capabilities", headers=gateway_headers)[2])["features"]
            for feature in ("jobs", "events", "alerts", "metrics", "session_activity",
                            "tls_monitoring", "neighbor_monitoring", "interface_monitoring"):
                assert authenticated_features[feature] is True

            assert request(configured_port, "/api/v1/jobs")[0] == 401
            status, _, body = request(
                configured_port, "/api/v1/jobs", headers=gateway_headers)
            assert status == 200
            assert json.loads(body)["jobs"] == []

            assert request(configured_port, "/api/v1/config/draft")[0] == 401
            status, _, body = request(
                configured_port, "/api/v1/config/draft", headers=gateway_headers)
            assert status == 200
            assert json.loads(body) == {
                "id": "workspace-draft", "base_revision": FakeSmithproxy.config_revision,
                "version": 1, "changes": [], "structural_operations": [],
                "private_profile_references_complete": True,
                "private_profile_references": [
                    {"profile_id": "detection-0", "count": 1},
                ],
            }
            assert request(configured_port, "/api/v1/config/draft/preflight")[0] == 401
            status, _, body = request(
                configured_port, "/api/v1/config/draft/preflight", headers=gateway_headers)
            assert status == 200
            empty_preflight = json.loads(body)
            assert empty_preflight["source"] == "gui-core"
            assert empty_preflight["draft_version"] == 1
            assert empty_preflight["change_count"] == 0
            assert empty_preflight["sensitive_change_count"] == 0
            assert empty_preflight["schema_validation"] == "valid"
            assert empty_preflight["upstream_validation"] == "unavailable"
            assert empty_preflight["validation_available"] is False
            assert empty_preflight["commit_available"] is False
            assert empty_preflight["sections"] == []
            assert [item["code"] for item in empty_preflight["blockers"]] == [
                "draft.empty", "upstream.schema_review_required"]
            draft_change = json.dumps({
                "expected_version": 1, "path": "policy.[0].action", "value": "accept"})
            csrf_failure = request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers={**gateway_headers, "Content-Type": "application/json"}, body=draft_change)
            assert_error_response(csrf_failure, 403, "auth.csrf_failed")
            mutation_headers = {
                **gateway_headers,
                "Host": f"127.0.0.1:{configured_port}",
                "Origin": f"http://127.0.0.1:{configured_port}",
                "Sec-Fetch-Site": "same-origin",
                "X-Smithproxy-GUI-CSRF": "1",
                "Content-Type": "application/json",
            }
            structural_operation = {
                "expected_version": 1,
                "operation": {
                    "op": "create", "local_id": "create-address-1",
                    "collection": "address_objects", "client_id": "new-office-network",
                    "position": {"last": True},
                    "fields": {
                        "name": "office-net", "type": "cidr", "value": "192.0.2.0/24",
                    },
                },
            }
            assert request(
                configured_port, "/api/v1/config/draft/operations", "POST",
                body=json.dumps(structural_operation))[0] == 401
            structural_batch = {
                "expected_version": 1,
                "operations": [structural_operation["operation"]],
            }
            assert request(
                configured_port, "/api/v1/config/draft/operations/batch", "POST",
                body=json.dumps(structural_batch))[0] == 401
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/operations", "POST",
                headers=mutation_headers, body=json.dumps(structural_operation),
            ), 503, "config.structural_unavailable")
            malformed_structural = json.loads(json.dumps(structural_operation))
            malformed_structural["operation"]["unexpected"] = True
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/operations", "POST",
                headers=mutation_headers, body=json.dumps(malformed_structural),
            ), 400, "draft.invalid_request")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/operations/batch", "POST",
                headers=mutation_headers,
                body=json.dumps({"expected_version": 1, "operations": []}),
            ), 400, "draft.invalid_request")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/operations/remove", "POST",
                headers=mutation_headers,
                body=json.dumps({"expected_version": 1, "local_id": "create-address-1"}),
            ), 404, "draft.change_not_found")
            assert request(
                configured_port, "/api/v1/config/draft/validate", "POST",
                body=json.dumps({"expected_version": 1}))[0] == 401
            assert request(
                configured_port, "/api/v1/config/draft/commit", "POST",
                body=json.dumps({"expected_version": 1}))[0] == 401
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/validate", "POST",
                headers={**mutation_headers, "Origin": "https://attacker.invalid"},
                body=json.dumps({"expected_version": 1}),
            ), 403, "auth.csrf_failed")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/commit", "POST",
                headers={**mutation_headers, "Origin": "https://attacker.invalid"},
                body=json.dumps({"expected_version": 1}),
            ), 403, "auth.csrf_failed")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/validate", "POST",
                headers=mutation_headers, body=json.dumps({"expected_version": 1}),
            ), 422, "config.validation_rejected")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers={key: value for key, value in mutation_headers.items() if key != "Origin"},
                body=draft_change,
            ), 403, "auth.csrf_failed")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers={**mutation_headers, "Sec-Fetch-Site": "cross-site"},
                body=draft_change,
            ), 403, "auth.csrf_failed")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers={**mutation_headers, "Content-Type": "text/plain"},
                body=draft_change,
            ), 403, "auth.csrf_failed")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body="{",
            ), 400, "draft.invalid_request")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body="x" * (128 * 1024 + 1),
            ), 413, "request.body_too_large")
            unchanged_after_rejections = json.loads(request(
                configured_port, "/api/v1/config/draft", headers=gateway_headers)[2])
            assert unchanged_after_rejections["version"] == 1
            assert unchanged_after_rejections["changes"] == []
            status, _, body = request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body=draft_change)
            assert status == 200
            assert json.loads(body)["changes"] == [
                {"path": "policy.[0].action", "value": "accept"}]
            assert json.loads(body)["version"] == 2
            conflict = request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body=draft_change)
            conflict_request_id = assert_error_response(
                conflict, 409, "draft.version_conflict")
            status, _, audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            audit = json.loads(audit_body)
            assert audit["actor_available"] is False
            assert audit["entries"][-1] == {
                "id": audit["entries"][-1]["id"],
                "occurred_at_unix_ms": audit["entries"][-1]["occurred_at_unix_ms"],
                "request_id": conflict_request_id,
                "operation": "config.draft.upsert",
                "outcome": "conflict",
                "authentication": "trusted gateway",
                "actor": None,
                "target_count": 1,
                "targets": ["policy.[0].action"],
                "targets_truncated": False,
            }
            assert b'"accept"' not in audit_body
            cross_origin_headers = {**mutation_headers, "Origin": "https://attacker.invalid"}
            assert request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=cross_origin_headers,
                body=json.dumps({"expected_version": 2, "path": "settings.enabled", "value": True}),
            )[0] == 403
            assert request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({"expected_version": 2, "path": "../unsafe", "value": True}),
            )[0] == 400
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({"expected_version": 2, "path": "settings.enabled", "value": True}),
            ), 400, "draft.change_rejected")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 2,
                    "changes": [
                        {"path": "policy.[0].name", "value": "must-not-apply"},
                        {"path": "settings.http_api.port", "value": 22},
                    ],
                }),
            ), 400, "draft.change_rejected")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 2,
                    "path": "policy.[0].auth_profile",
                    "value": "x" * 129,
                }),
            ), 400, "draft.change_rejected")
            status, _, body = request(
                configured_port, "/api/v1/config/draft", headers=gateway_headers)
            assert status == 200
            rejected_snapshot = json.loads(body)
            assert rejected_snapshot["version"] == 2
            assert all(change["path"] != "policy.[0].name" for change in rejected_snapshot["changes"])
            assert request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 2,
                    "path": "tls_profiles.[0].redirect_warning_ports",
                    "value": [443, "8443"],
                }),
            )[0] == 400
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 2,
                    "path": "auth_profiles.[0].identities",
                    "value": [{"name": "missing-profile-binding"}],
                }),
            ), 400, "draft.change_rejected")
            batch_change = json.dumps({
                "expected_version": 2,
                "changes": [
                    {"path": "policy.[0].name", "value": "Office outbound"},
                    {"path": "policy.[0].disabled", "value": True},
                    {"path": "policy.[0].dst", "value": ["internet", "backup"]},
                    {"path": "settings.certs_ca_key_password", "value": "new-private-password"},
                    {"path": "settings.http_api.keys", "value": ["new-api-key", "overlap-api-key"]},
                    {"path": "settings.http_api.key_timeout", "value": 900},
                    {"path": "settings.http_api.port", "value": 55580},
                    {"path": "settings.http_api.key_extend_on_access", "value": False},
                    {"path": "settings.http_api.bind_address", "value": "192.0.2.88"},
                    {"path": "settings.http_api.bind_interface", "value": "private-api1"},
                    {"path": "settings.webhook.sift_url", "value": "http://new-private-sift/webhook"},
                    {"path": "settings.webhook.sift_tenant_id", "value": "new-private-tenant"},
                    {"path": "settings.webhook.sift_instance_id", "value": "new-private-instance"},
                    {"path": "settings.webhook.hostid", "value": "new-private-host"},
                    {"path": "settings.webhook.bind_interface", "value": "private-webhook1"},
                    {"path": "settings.certs_ctlog", "value": "/new/private/ct-log.cnf"},
                    {"path": "settings.ca_bundle_file", "value": "/new/private/ca-bundle.pem"},
                    {"path": "settings.admin.group", "value": "new-private-admins"},
                    {"path": "captures.local.dir", "value": "/new/private/captures"},
                    {"path": "captures.remote.tun_dst", "value": ""},
                    {"path": "ssh_profiles.[0].host_key", "value": "/new/private/ssh-key"},
                    {"path": "script_profiles.[0].script-file", "value": "/new/private/audit.py"},
                    {"path": "tls_profiles.[0].sni_filter_bypass", "value": ["private.example"]},
                    {"path": "tls_profiles.[0].redirect_warning_ports", "value": [443, 44443]},
                    {"path": "content_profiles.[0].rules_session_filter", "value": "secret session expression"},
                    {"path": "content_profiles.[0].content_rules.[0].match", "value": "secret content match"},
                    {"path": "content_profiles.[0].content_rules.[0].replace", "value": "secret content replacement"},
                    {"path": "tls_ca.[0].path", "value": "/new/private/ca/default"},
                    {"path": "detection_signatures.[0].flow.[0].signature", "value": "secret replacement regex"},
                ],
            })
            status, _, body = request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body=batch_change)
            assert status == 200
            batch_snapshot = json.loads(body)
            assert batch_snapshot["version"] == 3
            assert batch_snapshot["private_profile_references_complete"] is True
            assert batch_snapshot["private_profile_references"] == [
                {"profile_id": "detection-0", "count": 1},
            ]
            changes_by_path = {item["path"]: item["value"] for item in batch_snapshot["changes"]}
            assert changes_by_path["policy.[0].dst"] == ["internet", "backup"]
            assert changes_by_path["tls_profiles.[0].redirect_warning_ports"] == [443, 44443]
            assert changes_by_path["settings.http_api.key_timeout"] == 900
            assert changes_by_path["settings.http_api.port"] == 55580
            assert changes_by_path["settings.http_api.key_extend_on_access"] is False
            status, _, preflight_body = request(
                configured_port, "/api/v1/config/draft/preflight", headers=gateway_headers)
            assert status == 200
            preflight = json.loads(preflight_body)
            assert preflight["draft_version"] == 3
            assert preflight["change_count"] == len(batch_snapshot["changes"])
            assert sum(section["change_count"] for section in preflight["sections"]) == preflight["change_count"]
            assert preflight["sensitive_change_count"] > 0
            assert {section["name"] for section in preflight["sections"]} >= {
                "policy", "settings", "captures", "tls_profiles", "content_profiles"}
            assert [item["code"] for item in preflight["blockers"]] == [
                "upstream.schema_review_required"]
            assert b"new-private-password" not in preflight_body
            assert b"secret content replacement" not in preflight_body
            status, _, audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            latest_audit = json.loads(audit_body)["entries"][-1]
            assert latest_audit["outcome"] == "succeeded"
            assert latest_audit["target_count"] == len(json.loads(batch_change)["changes"])
            assert b"new-private-password" not in audit_body
            assert b"secret content replacement" not in audit_body
            validation_result = request(
                configured_port, "/api/v1/config/draft/validate", "POST",
                headers=mutation_headers, body=json.dumps({"expected_version": 3}))
            assert_error_response(validation_result, 503, "config.validation_unavailable")
            status, _, validation_audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            validation_audit = json.loads(validation_audit_body)["entries"][-1]
            assert validation_audit["operation"] == "config.draft.validate"
            assert validation_audit["outcome"] == "rejected"
            assert validation_audit["target_count"] == 0
            assert b"new-private-password" not in validation_audit_body
            assert b"secret content replacement" not in validation_audit_body
            commit_result = request(
                configured_port, "/api/v1/config/draft/commit", "POST",
                headers=mutation_headers, body=json.dumps({"expected_version": 3}))
            assert_error_response(commit_result, 503, "config.commit_unavailable")
            status, _, commit_audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            commit_audit = json.loads(commit_audit_body)["entries"][-1]
            assert commit_audit["operation"] == "config.draft.commit"
            assert commit_audit["outcome"] == "rejected"
            assert commit_audit["target_count"] == 0
            assert b"new-private-password" not in commit_audit_body
            assert b"secret content replacement" not in commit_audit_body
            submitted_changes = {
                item["path"]: item["value"] for item in json.loads(batch_change)["changes"]
            }
            for path, expected_value in submitted_changes.items():
                assert changes_by_path[path] == expected_value
            assert b"new-private-password" in body
            assert b"new-api-key" in body
            assert b"secret content replacement" in body
            remove_change = json.dumps({
                "expected_version": 3, "path": "policy.[0].action"})
            assert request(
                configured_port, "/api/v1/config/draft/changes/remove", "POST",
                headers={**mutation_headers, "Origin": "https://attacker.invalid"},
                body=remove_change,
            )[0] == 403
            reconcile_change = json.dumps({
                "expected_version": 3,
                "changes": [{
                    "path": "policy.[0].name", "value": "Office final",
                }],
                "remove_paths": ["policy.[0].action"],
            })
            status, _, body = request(
                configured_port, "/api/v1/config/draft/changes", "POST",
                headers=mutation_headers, body=reconcile_change)
            assert status == 200
            removed_snapshot = json.loads(body)
            assert removed_snapshot["version"] == 4
            assert any(change == {
                "path": "policy.[0].name", "value": "Office final",
            } for change in removed_snapshot["changes"])
            assert all(change["path"] != "policy.[0].action"
                       for change in removed_snapshot["changes"])
            status, _, audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            reconcile_audit = json.loads(audit_body)["entries"][-1]
            assert reconcile_audit["operation"] == "config.draft.reconcile"
            assert reconcile_audit["target_count"] == 2
            assert reconcile_audit["targets"] == [
                "policy.[0].name", "policy.[0].action"]
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes/remove", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 3, "path": "policy.[0].name"}),
            ), 409, "draft.version_conflict")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes/remove", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 4, "path": "policy.[0].action"}),
            ), 404, "draft.change_not_found")
            assert_error_response(request(
                configured_port, "/api/v1/config/draft/changes/remove", "POST",
                headers=mutation_headers,
                body=json.dumps({"expected_version": 4, "paths": []}),
            ), 400, "draft.invalid_request")
            status, _, body = request(
                configured_port, "/api/v1/config/draft/changes/remove", "POST",
                headers=mutation_headers,
                body=json.dumps({
                    "expected_version": 4,
                    "paths": ["policy.[0].name", "policy.[0].disabled"],
                }))
            assert status == 200
            grouped_snapshot = json.loads(body)
            assert grouped_snapshot["version"] == 5
            assert not {"policy.[0].name", "policy.[0].disabled"}.intersection(
                change["path"] for change in grouped_snapshot["changes"])
            status, _, audit_body = request(
                configured_port, "/api/v1/audit/recent", headers=gateway_headers)
            assert status == 200
            grouped_audit = json.loads(audit_body)["entries"][-1]
            assert grouped_audit["operation"] == "config.draft.remove"
            assert grouped_audit["outcome"] == "succeeded"
            assert grouped_audit["target_count"] == 2
            assert grouped_audit["targets"] == [
                "policy.[0].name", "policy.[0].disabled"]
            clear_change = json.dumps({"expected_version": 5})
            assert request(
                configured_port, "/api/v1/config/draft/clear", "POST",
                headers={**mutation_headers, "Origin": "https://attacker.invalid"},
                body=clear_change,
            )[0] == 403
            status, _, body = request(
                configured_port, "/api/v1/config/draft/clear", "POST",
                headers=mutation_headers, body=clear_change)
            assert status == 200
            cleared_snapshot = json.loads(body)
            assert cleared_snapshot["version"] == 6
            assert cleared_snapshot["changes"] == []
            assert request(
                configured_port, "/api/v1/config/draft/clear", "POST",
                headers=mutation_headers, body=clear_change,
            )[0] == 409

            FakeSmithproxy.response_status = 503
            snapshot = wait_for_snapshot_state(configured_port, "error", gateway_headers)
            assert snapshot["smithproxy"]["consecutive_failures"] == 1
            assert snapshot["smithproxy"]["last_success_at_unix_ms"] == last_success
            assert snapshot["smithproxy"]["history"][-1]["state"] == "error"
            status, _, body = request(
                configured_port, "/api/v1/events/recent", headers=gateway_headers)
            events = json.loads(body)["events"]
            assert events[-1]["severity"] == "error"
            assert events[-1]["category"] == "control-plane"
            assert events[-1]["code"] == "control-plane.error"
            assert events[-1]["message"] == "Smithproxy management connection reported an error"
            assert snapshot["smithproxy"]["availability_window"]["samples"] >= 2
            status, _, body = request(
                configured_port, "/api/v1/metrics/summary", headers=gateway_headers)
            stale_metrics = json.loads(body)
            assert status == 200
            assert stale_metrics["state"] == "unavailable"
            assert stale_metrics["last_success_at_unix_ms"] >= metrics_last_success
            assert stale_metrics["totals"]["sessions_active"] == 4
            assert stale_metrics["history"][-1]["state"] == "unavailable"
            assert len(stale_metrics["history"]) <= 60
            status, _, body = request(
                configured_port, "/api/v1/tls/cache/summary", headers=gateway_headers)
            stale_tls_cache = json.loads(body)
            assert status == 200
            assert stale_tls_cache["state"] == "unavailable"
            assert stale_tls_cache["last_success_at_unix_ms"] >= tls_cache_last_success
            assert stale_tls_cache["size"] == 42
            status, _, body = request(
                configured_port, "/api/v1/network/neighbors/summary", headers=gateway_headers)
            stale_neighbors = json.loads(body)
            assert status == 200
            assert stale_neighbors["state"] == "unavailable"
            assert stale_neighbors["last_success_at_unix_ms"] >= neighbor_last_success
            assert stale_neighbors["hosts_total"] == 2
            status, _, body = request(
                configured_port, "/api/v1/network/interfaces/summary", headers=gateway_headers)
            stale_interfaces = json.loads(body)
            assert status == 200
            assert stale_interfaces["state"] == "unavailable"
            assert stale_interfaces["last_success_at_unix_ms"] >= interface_last_success
            assert stale_interfaces["interfaces"] == 3
            status, _, body = request(
                configured_port, "/api/v1/sessions/activity", headers=gateway_headers)
            stale_activity = json.loads(body)
            assert status == 200
            assert stale_activity["state"] == "unavailable"
            assert stale_activity["last_success_at_unix_ms"] >= activity_last_success
            assert stale_activity["total"] == 2
        finally:
            FakeSmithproxy.response_status = 200
            configured.send_signal(signal.SIGTERM)
            configured.wait(timeout=4)
        output = configured.stdout.read() + configured.stderr.read()
        assert configured.returncode == 0
        assert secret not in output
        assert gateway_secret not in output
        assert previous_gateway_secret not in output

        FakeSmithproxy.state_status = 503
        diagnostic_port = free_port()
        diagnostic = subprocess.Popen(
            [binary, "--history-dir", "off", "--gui-config-file", str(configured_gui_file),
             "--port", str(diagnostic_port), "--assets", assets],
            env=configured_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_state(diagnostic_port, "ready")
            diagnostic_headers = login_gui(diagnostic_port, gateway_secret)
            _, diagnostic_body = wait_for_config_detail(
                diagnostic_port, gateway_secret,
                "Smithproxy configuration state returned HTTP 503",
                diagnostic_headers)
            assert secret.encode() not in diagnostic_body
        finally:
            FakeSmithproxy.state_status = 200
            diagnostic.send_signal(signal.SIGTERM)
            diagnostic.wait(timeout=4)
        diagnostic_output = diagnostic.stdout.read() + diagnostic.stderr.read()
        assert diagnostic.returncode == 0
        assert secret not in diagnostic_output
        assert gateway_secret not in diagnostic_output

        # Empty extension profile collections are normally absent from the
        # running libconfig tree. The atomic state remains complete and usable
        # without manufacturing those optional groups.
        script_profiles = FakeSmithproxy.config_sections.pop("script_profiles")
        auth_profiles = FakeSmithproxy.config_sections.pop("auth_profiles")
        optional_port = free_port()
        optional_sections = subprocess.Popen(
            [binary, "--history-dir", "off", "--gui-config-file", str(configured_gui_file),
             "--port", str(optional_port), "--assets", assets],
            env=configured_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_state(optional_port, "ready")
            optional_headers = login_gui(optional_port, gateway_secret)
            optional_snapshot, _ = wait_for_config(
                optional_port, gateway_secret, optional_headers)
            assert {profile["type"] for profile in optional_snapshot["profiles"]} == {
                "detection", "content", "tls", "ssh", "routing",
            }
            assert "script_profiles" not in optional_snapshot["present_collections"]
            assert "auth_profiles" not in optional_snapshot["present_collections"]

            schema_headers = {
                **optional_headers,
                "Host": f"127.0.0.1:{optional_port}",
                "Origin": f"http://127.0.0.1:{optional_port}",
                "Sec-Fetch-Site": "same-origin",
                "X-Smithproxy-GUI-CSRF": "1",
                "Content-Type": "application/json",
            }
            # Exercise the one-second authorized snapshot cache across Core upgrades.
            for version, warning in [
                (1060, "Upgrade the GUI."), (1055, "Upgrade Smithproxy Core."),
                (None, "Cannot determine"), ("invalid", "Cannot determine"),
                (1058, "Upgrade Smithproxy Core."), (1059, ""),
            ]:
                internal = FakeSmithproxy.config_sections["*_internal_*"]
                if version is None:
                    internal.pop("schema")
                else:
                    internal["schema"] = version
                time.sleep(1.05)
                caps = json.loads(request(
                    optional_port, "/api/v1/capabilities", headers=optional_headers)[2])
                assert caps["features"]["config_read"]
                assert caps["core_epoch"] == caps["gui_epoch"] == 1
                assert caps["features"]["drafts"] == (not warning), caps
                if warning:
                    assert warning in caps["schema_warning"], caps
                    assert not caps["features"]["config_save"]
                    assert not caps["features"]["config_write"]
                    for path in ["draft/changes", "draft/commit", "save", "gui/publish"]:
                        result = request(optional_port, "/api/v1/config/" + path, "POST",
                                         headers=schema_headers, body="{}")
                        assert result[0] == 409 and b"schema is read-only" in result[2], result
                else:
                    assert not caps["schema_warning"]
            internal["schema"] = "1059"
            internal["schema_epoch"] = "2"
            time.sleep(1.05)
            caps = json.loads(request(
                optional_port, "/api/v1/capabilities", headers=optional_headers)[2])
            assert caps["core_epoch"] == 2 and not caps["features"]["config_read"], caps
            assert request(optional_port, "/api/v1/config/snapshot", headers=optional_headers)[0] == 401
            internal.pop("schema_epoch")
        finally:
            optional_sections.send_signal(signal.SIGTERM)
            optional_sections.wait(timeout=4)
            FakeSmithproxy.config_sections["script_profiles"] = script_profiles
            FakeSmithproxy.config_sections["auth_profiles"] = auth_profiles
        optional_output = optional_sections.stdout.read() + optional_sections.stderr.read()
        assert optional_sections.returncode == 0
        assert secret not in optional_output
        assert gateway_secret not in optional_output

        # A future health response can block login before any password is sent.
        # With legacy health the first valid login discovers the epoch from state.
        write_gui_bootstrap(configured_gui_file, f"http://127.0.0.1:{fake_port}",
                            certificate.name, runtime_key_file)
        for health_epoch in [2, None]:
            FakeSmithproxy.health_epoch = health_epoch
            internal["schema_epoch"] = 2
            port = free_port()
            process = subprocess.Popen(
                [binary, "--history-dir", "off", "--gui-config-file", str(configured_gui_file),
                 "--port", str(port), "--assets", assets], env=configured_environment,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                wait_for_state(port, "ready")
                headers = {**login_headers, "Host": f"127.0.0.1:{port}",
                           "Origin": f"http://127.0.0.1:{port}"}
                headers.pop("X-Smithproxy-GUI-Gateway", None)
                before = FakeSmithproxy.administrator_login_requests
                logouts = FakeSmithproxy.administrator_logout_requests
                for _ in range(2):
                    status, response_headers, _ = request(
                        port, "/api/v1/auth/login", "POST", headers,
                        json.dumps({"administrator": "security-admin",
                                    "password": "correct horse battery staple"}))
                    assert status == 409 and "Set-Cookie" not in response_headers, status
                    caps = json.loads(request(port, "/api/v1/capabilities", headers=headers)[2])
                    assert caps["core_epoch"] == 2 and caps["gui_epoch"] == 1, caps
                expected = 1 if health_epoch is None else 0
                assert FakeSmithproxy.administrator_login_requests == before + expected
                assert FakeSmithproxy.administrator_logout_requests == logouts + expected
            finally:
                internal.pop("schema_epoch")
                FakeSmithproxy.health_epoch = None
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=4)
            assert process.returncode == 0
    fake.shutdown()
    fake.server_close()
    fake_thread.join(timeout=2)

    invalid_environment = environment.copy()
    invalid_environment["SMITHPROXY_GUI_RUNTIME_KEY_FILE"] = "relative-key-file"
    invalid = subprocess.run(
        [binary, "--assets", assets], env=invalid_environment,
        capture_output=True, text=True, timeout=3,
    )
    assert invalid.returncode == 2
    assert "relative-key-file" not in invalid.stdout + invalid.stderr
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
