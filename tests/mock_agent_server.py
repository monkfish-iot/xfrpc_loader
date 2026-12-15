#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Monkfish
#
# 最小 agent 通道 mock server（M3 实验室冒烟）：
#   GET  /api/v1/agent/dev-1/config/jobs  第 1 次 204，第 2 次 200+job
#   POST /api/v1/agent/dev-1/config/jobs/job-mock-1/result  200 并落报告
# 用法：python3 mock_agent_server.py <port> <report_path>

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPORT = "/tmp/m3_mock_report.json"


class Handler(BaseHTTPRequestHandler):
    poll_count = 0

    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.path.startswith("/api/v1/agent/dev-1/config/jobs"):
            self.send_response(404)
            self.end_headers()
            return

        Handler.poll_count += 1
        if Handler.poll_count == 1:
            self.send_response(204)
            self.end_headers()
            return

        headers = {
            "X-Ts": self.headers.get("X-Ts"),
            "X-Nonce": self.headers.get("X-Nonce"),
            "X-Signature": self.headers.get("X-Signature"),
        }
        self.server.last_headers = headers
        self._json(200, {
            "error_code": 0,
            "msg": "ok",
            "body": {
                "job_uid": "job-mock-1",
                "type": "readback",
                "revision": 0,
                "package": "wireless",
                "whitelist_version": 1,
                "expires_at": "2099-01-01T00:00:00Z",
                "server_signature": "mock-signature",
                "key_id": "server-auth-v1",
                "restart": "none",
            },
        })

    def do_POST(self):
        if "/config/jobs/job-mock-1/result" not in self.path:
            self.send_response(404)
            self.end_headers()
            return

        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n else b"{}"
        try:
            result = json.loads(raw)
        except Exception:
            result = {"raw": raw.decode("utf-8", "replace")}

        report = {
            "poll_count": Handler.poll_count,
            "poll_headers": getattr(self.server, "last_headers", {}),
            "result_body": result,
        }
        with open(REPORT, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        self._json(200, {"error_code": 0, "msg": "ok", "body": {}})


def main():
    global REPORT
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    if len(sys.argv) > 2:
        REPORT = sys.argv[2]
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
