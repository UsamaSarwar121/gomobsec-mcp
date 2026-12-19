"""A fake GoMobSec API (``/api/v1``) for the tests. No network, no real account."""

from __future__ import annotations

import uuid

import httpx

KEY = "mbsk_test_key_0123456789abcdef"
APK = b"PK\x03\x04" + b"\x00" * 4096


class FakeApi:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.scans: dict[str, dict] = {}
        self.findings: dict[str, list[dict]] = {}
        self.submit_error: tuple[int, object] | None = None
        self.status_sequence: list[str] = []
        # Sandbox state (src/api/routes/sandbox_live.py).
        self.boxes: dict[str, dict] = {}
        self.transfers: dict[str, dict[str, dict]] = {}
        self.box_status_sequence: list[str] = []  # states popped on each GET /sessions/{sid}
        self.exec_result: dict | None = None      # what POST .../exec returns (None = echo)
        self.exec_commands: list[str] = []
        self.sandbox_forbidden = False            # 403 like a key missing the sandbox:use scope
        self.workspaces: list[dict] = []
        self.regions: list[dict] = []
        self.tier = "professional"
        # What /api/v1/me reports. None means "an older platform that does not
        # send this field", which is how the tier fallback gets exercised.
        self.ai_connector: bool | None = None
        self.key = KEY

    def add_scan(self, status="COMPLETED", package="com.example.bank") -> str:
        sid = str(uuid.uuid4())
        self.scans[sid] = {
            "scan_id": sid, "status": status, "progress": 100, "findings_count": 3, "critical_count": 1,
            "high_count": 1, "medium_count": 1, "low_count": 0, "created_at": "2026-10-30T10:00:00+00:00",
            "completed_at": "2026-10-30T10:20:00+00:00" if status == "COMPLETED" else None,
            "error_message": None, "package_name": package, "platform": "Android",
        }
        return sid

    def add_box(self, kind="linux_terminal", state="live") -> str:
        sid = uuid.uuid4().hex
        self.boxes[sid] = {
            "session_id": sid, "kind": kind, "kind_name": "Linux terminal", "access": "terminal",
            "state": state, "created_at": "2026-12-19T10:00:00+00:00", "network": kind != "linux_malware_lab",
            "can_save": kind in ("linux_terminal", "linux_workstation", "linux_paired"),
            "save_state": None, "save_error": None, "restore_state": None,
            "uploads_to": "/root/uploads", "exports_from": "/root",
            "android": kind in ("linux_paired", "training_lab"), "region": None,
        }
        self.transfers.setdefault(sid, {})
        return sid

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.headers.get("X-API-Key") != self.key:
            return httpx.Response(401, json={"detail": "Invalid API key"})
        path, method = request.url.path, request.method
        if path.startswith("/api/sandbox"):
            return self._sandbox(request, path, method)
        if path == "/api/v1/me":
            body = {"user_id": "u", "username": "sam", "tier": self.tier,
                    "is_paid": self.tier != "free"}
            if self.ai_connector is not None:
                body["ai_connector"] = self.ai_connector
            return httpx.Response(200, json=body)
        if path == "/api/v1/usage":
            return httpx.Response(200, json={"total_scans": 12, "scans_this_month": 3, "scan_limit": 50})
        if path == "/api/v1/scans" and method == "GET":
            return httpx.Response(200, json={"scans": list(self.scans.values())[: int(request.url.params["limit"])]})
        if path == "/api/v1/scans" and method == "POST":
            if self.submit_error:
                code, body = self.submit_error
                return httpx.Response(code, json=body)
            sid = self.add_scan("PENDING")
            return httpx.Response(200, json={"scan_id": sid, "status": "PENDING", "message": "ok"})
        parts = path.split("/")
        sid = parts[4] if len(parts) > 4 else ""
        if sid not in self.scans:
            return httpx.Response(404, json={"detail": "Scan not found"})
        if len(parts) == 5:
            if self.status_sequence:
                self.scans[sid]["status"] = self.status_sequence.pop(0)
            return httpx.Response(200, json=self.scans[sid])
        if parts[5] == "findings":
            rows = self.findings.get(sid, [])
            if "severity" in request.url.params:
                rows = [r for r in rows if r["severity"] == request.url.params["severity"]]
            return httpx.Response(200, json={"scan_id": sid, "total": len(rows), "findings": rows})
        if parts[5] == "report":
            fmt = request.url.params["format"]
            return httpx.Response(200, content=f"report-{fmt}".encode())
        return httpx.Response(404, json={"detail": "nope"})

    def _sandbox(self, request: httpx.Request, path: str, method: str) -> httpx.Response:
        import json as _json

        if self.sandbox_forbidden:
            return httpx.Response(403, json={"detail": "API key is missing the required scope: sandbox:use"})
        parts = path.split("/")  # ['', 'api', 'sandbox', <res>, <sid>, <sub>, <fid>, 'content']
        res = parts[3] if len(parts) > 3 else ""
        if res == "regions":
            return httpx.Response(200, json={"regions": self.regions})
        if res == "workspaces":
            if method == "DELETE":
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(200, json={"workspaces": self.workspaces})
        if res != "sessions":
            return httpx.Response(404, json={"detail": "nope"})
        if len(parts) == 4:  # /api/sandbox/sessions
            if method == "POST":
                body = _json.loads(request.content or b"{}")
                sid = self.add_box(kind=body.get("kind", "linux_terminal"), state="provisioning")
                return httpx.Response(200, json={"session_id": sid, "kind": self.boxes[sid]["kind"],
                                                 "state": "provisioning", "metered": True,
                                                 "ends_in_seconds": 3600, "restoring_files": False, "region": None})
            return httpx.Response(200, json={"sessions": list(self.boxes.values())})
        sid = parts[4]
        if sid not in self.boxes:
            return httpx.Response(404, json={"detail": "This sandbox has ended or isn't yours."})
        box = self.boxes[sid]
        if len(parts) == 5:  # /sessions/{sid}
            if method == "DELETE":
                box["state"] = "ended"
                return httpx.Response(200, json={"ok": True})
            if self.box_status_sequence:
                box["state"] = self.box_status_sequence.pop(0)
            return httpx.Response(200, json=box)
        sub = parts[5]
        if sub == "exec":
            cmd = _json.loads(request.content or b"{}").get("command", "")
            self.exec_commands.append(cmd)
            if self.exec_result is not None:
                return httpx.Response(200, json=self.exec_result)
            # The /exec route decodes the agent's base64 before replying, so the
            # HTTP response carries plain output (see run_command in sandbox_live.py).
            return httpx.Response(200, json={"exit_code": 0, "output": f"ran: {cmd}",
                                             "truncated": False, "timed_out": False})
        if sub == "save":
            return httpx.Response(200, json={"state": "saving"})
        if sub == "files" and len(parts) == 6 and method == "POST":  # upload
            fid = uuid.uuid4().hex
            self.transfers[sid][fid] = {"direction": "in", "name": "sample.bin", "state": "sending", "size": 10}
            return httpx.Response(200, json={"file_id": fid, "name": "sample.bin", "size": 10,
                                             "state": "sending", "where": "/root/uploads/sample.bin"})
        if sub == "files" and len(parts) == 7 and parts[6] == "export":  # POST .../files/export
            fid = uuid.uuid4().hex
            body = _json.loads(request.content or b"{}")
            name = (body.get("path", "export").rstrip("/").rsplit("/", 1)[-1]) or "export"
            self.transfers[sid][fid] = {"direction": "out", "name": name, "state": "ready", "size": 7,
                                        "content": f"export:{name}".encode()}
            return httpx.Response(200, json={"file_id": fid, "name": name, "state": "requested"})
        if sub == "files" and len(parts) == 6:  # GET list
            rows = [{"file_id": fid, **{k: v for k, v in t.items() if k != "content"}}
                    for fid, t in self.transfers[sid].items()]
            return httpx.Response(200, json={"files": rows})
        if sub == "files" and len(parts) == 8 and parts[7] == "content":  # download
            t = self.transfers[sid].get(parts[6])
            if not t or t.get("state") != "ready":
                return httpx.Response(404, json={"detail": "That file isn't ready to download."})
            return httpx.Response(200, content=t.get("content", b""),
                                  headers={"content-disposition": f'attachment; filename="{t["name"]}"'})
        return httpx.Response(404, json={"detail": "nope"})
