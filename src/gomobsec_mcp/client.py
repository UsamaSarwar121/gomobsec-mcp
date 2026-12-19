"""A small async client for the GoMobSec public API (``/api/v1``).

Every call carries the user's own API key, so the platform decides what the
key may see and enforces the account's plan (scan quota, scan modes,
concurrency) exactly as it does for the web app and CI.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from gomobsec_mcp import __version__

UPLOAD_TIMEOUT_SECONDS = 300.0
DOWNLOAD_TIMEOUT_SECONDS = 120.0
#: A sandbox session id is 32 lowercase hex characters (uuid4().hex), unlike a
#: scan id which is a dashed UUID. The two never collide, so each has its own check.
_SESSION_ID = re.compile(r"[0-9a-f]{32}")


class GoMobSecError(Exception):
    """A failure worth telling the user about, already phrased for them."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _detail(resp: httpx.Response) -> str | None:
    """The API's ``detail`` when it is a plain sentence; structured validation
    errors are not relayed (they would reach the user as raw JSON)."""
    try:
        body = resp.json()
    except ValueError:
        return None
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, str) and detail.strip():
        text = " ".join(detail.split())
        return text if len(text) <= 400 else text[:399] + "…"
    return None


# What a 401 means to the person reading it depends on where the key came from.
LOCAL_KEY_HELP = ("GoMobSec did not accept the API key (wrong, revoked or expired). "
                  "Create one in GoMobSec → API keys and set GOMOBSEC_API_KEY.")


def _raise_for(resp: httpx.Response, key_help: str = LOCAL_KEY_HELP) -> None:
    code = resp.status_code
    if code < 400:
        return
    if code == 401:
        raise GoMobSecError(key_help, 401)
    detail = _detail(resp)
    if code in (403, 404) and detail in (None, "Scan not found", "Access denied"):
        # One answer for both: confirming that someone else's scan exists is a leak.
        raise GoMobSecError("No scan with that id on this account.", code)
    if code == 429:
        raise GoMobSecError(detail or "Rate limit reached for this API key — try again later.", 429)
    if code >= 500:
        raise GoMobSecError("GoMobSec returned an error — try again in a minute.", code)
    raise GoMobSecError(detail or f"GoMobSec refused the request ({code}).", code)


def check_scan_id(scan_id: str) -> str:
    try:
        return str(uuid.UUID(scan_id.strip()))
    except (ValueError, AttributeError):
        raise GoMobSecError("That is not a scan id — scan ids are UUIDs, e.g. from list_scans.") from None


def check_session_id(sid: str) -> str:
    s = (sid or "").strip().lower()
    if _SESSION_ID.fullmatch(s):
        return s
    raise GoMobSecError(
        "That is not a sandbox id — sandbox ids are 32 hex characters, e.g. from list_sandboxes.")


@dataclass(frozen=True)
class Report:
    content: bytes
    filename: str


@dataclass(frozen=True)
class Download:
    content: bytes
    filename: str


class GoMobSecClient:
    def __init__(self, base_url: str, api_key: str | None, *, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = 30.0, key_help: str = LOCAL_KEY_HELP,
                 http: httpx.AsyncClient | None = None) -> None:
        self._api_key = api_key
        self._key_help = key_help
        self._http = http or httpx.AsyncClient(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            headers={"User-Agent": f"gomobsec-mcp/{__version__}"},
            follow_redirects=False,
        )

    def with_key(self, api_key: str) -> GoMobSecClient:
        """The same connection pool, calling as another account.

        The hosted connector holds one key per connected user; every request
        uses that user's key and nobody else's.
        """
        return GoMobSecClient("", api_key, key_help=self._key_help, http=self._http)

    async def aclose(self) -> None:
        await self._http.aclose()

    def _headers(self) -> dict[str, str]:
        if not self._api_key:
            raise GoMobSecError(
                "No API key configured. Create one in GoMobSec → API keys (every plan, "
                "Free included) and set GOMOBSEC_API_KEY in this MCP server's environment.")
        return {"X-API-Key": self._api_key}

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = self._headers()
        try:
            resp = await self._http.request(method, path, headers=headers, **kwargs)
        except httpx.TimeoutException as exc:
            raise GoMobSecError("GoMobSec did not answer in time — try again.") from exc
        except httpx.HTTPError as exc:
            raise GoMobSecError("Could not reach GoMobSec — check the network or GOMOBSEC_API_URL.") from exc
        _raise_for(resp, self._key_help)
        return resp

    async def _json(self, method: str, path: str, **kwargs: Any) -> dict:
        resp = await self._request(method, path, **kwargs)
        try:
            body = resp.json()
        except ValueError as exc:
            raise GoMobSecError("GoMobSec sent an unexpected response.") from exc
        if not isinstance(body, dict):
            raise GoMobSecError("GoMobSec sent an unexpected response.")
        return body

    # ── reads ────────────────────────────────────────────────────────────────
    async def me(self) -> dict:
        return await self._json("GET", "/api/v1/me")

    async def usage(self) -> dict:
        return await self._json("GET", "/api/v1/usage")

    async def list_scans(self, limit: int = 10) -> list[dict]:
        body = await self._json("GET", "/api/v1/scans", params={"limit": max(1, min(limit, 50))})
        return list(body.get("scans", []))

    async def get_scan(self, scan_id: str) -> dict:
        return await self._json("GET", f"/api/v1/scans/{check_scan_id(scan_id)}")

    async def get_findings(self, scan_id: str, severity: str | None = None, limit: int = 100) -> list[dict]:
        params: dict[str, Any] = {"limit": max(1, min(limit, 500))}
        if severity:
            params["severity"] = severity.upper()
        body = await self._json("GET", f"/api/v1/scans/{check_scan_id(scan_id)}/findings", params=params)
        return list(body.get("findings", []))

    async def download_report(self, scan_id: str, fmt: str) -> Report:
        sid = check_scan_id(scan_id)
        resp = await self._request("GET", f"/api/v1/scans/{sid}/report", params={"format": fmt},
                                   timeout=DOWNLOAD_TIMEOUT_SECONDS)
        return Report(content=resp.content, filename=f"gomobsec-report-{sid}.{fmt}")

    # ── writes ───────────────────────────────────────────────────────────────
    async def submit_scan(self, path: Path, scan_mode: str, project_name: str | None = None) -> dict:
        data = {"scan_mode": scan_mode}
        if project_name:
            data["project_name"] = project_name
        with path.open("rb") as fh:
            return await self._json(
                "POST", "/api/v1/scans",
                files={"file": (path.name, fh, "application/octet-stream")},
                data=data,
                timeout=UPLOAD_TIMEOUT_SECONDS,
            )

    # ── sandbox (Linux boxes, /api/sandbox/*) ─────────────────────────────────
    #
    # A GoMobSec Sandbox is a throwaway Linux box an agent drives over the API:
    # start one, run shell commands in it, move files in and out, end it. These
    # routes live outside /api/v1 and need an API key with the ``sandbox:use``
    # scope (every other call uses the key's default scopes). The platform owns
    # every limit — one box at a time, time-to-live, idle-kill, egress caps.
    async def sandbox_start(self, kind: str, *, region: str | None = None,
                            restore_files: bool = False) -> dict:
        body: dict[str, Any] = {"kind": kind, "restore_files": bool(restore_files)}
        if region:
            body["region"] = region
        return await self._json("POST", "/api/sandbox/sessions", json=body)

    async def sandbox_list(self) -> list[dict]:
        body = await self._json("GET", "/api/sandbox/sessions")
        return list(body.get("sessions", []))

    async def sandbox_get(self, sid: str) -> dict:
        return await self._json("GET", f"/api/sandbox/sessions/{check_session_id(sid)}")

    async def sandbox_end(self, sid: str) -> dict:
        return await self._json("DELETE", f"/api/sandbox/sessions/{check_session_id(sid)}")

    async def sandbox_exec(self, sid: str, command: str, timeout_seconds: int = 300) -> dict:
        # The command may run for up to timeout_seconds; give the HTTP call room
        # beyond that so the box, not httpx, decides when it has waited enough.
        return await self._json(
            "POST", f"/api/sandbox/sessions/{check_session_id(sid)}/exec",
            json={"command": command, "timeout_seconds": timeout_seconds},
            timeout=float(timeout_seconds) + 60.0,
        )

    async def sandbox_upload(self, sid: str, path: Path) -> dict:
        with path.open("rb") as fh:
            return await self._json(
                "POST", f"/api/sandbox/sessions/{check_session_id(sid)}/files",
                files={"file": (path.name, fh, "application/octet-stream")},
                timeout=UPLOAD_TIMEOUT_SECONDS,
            )

    async def sandbox_export(self, sid: str, path: str) -> dict:
        return await self._json(
            "POST", f"/api/sandbox/sessions/{check_session_id(sid)}/files/export",
            json={"path": path})

    async def sandbox_files(self, sid: str) -> list[dict]:
        body = await self._json("GET", f"/api/sandbox/sessions/{check_session_id(sid)}/files")
        return list(body.get("files", []))

    async def sandbox_download(self, sid: str, file_id: str) -> Download:
        resp = await self._request(
            "GET", f"/api/sandbox/sessions/{check_session_id(sid)}/files/{file_id}/content",
            timeout=DOWNLOAD_TIMEOUT_SECONDS)
        return Download(content=resp.content, filename=_filename_from(resp, f"sandbox-{file_id}"))

    async def sandbox_save(self, sid: str) -> dict:
        return await self._json("POST", f"/api/sandbox/sessions/{check_session_id(sid)}/save")

    async def sandbox_workspaces(self) -> list[dict]:
        body = await self._json("GET", "/api/sandbox/workspaces")
        return list(body.get("workspaces", []))

    async def sandbox_regions(self) -> list[dict]:
        body = await self._json("GET", "/api/sandbox/regions")
        regions = body.get("regions", body)
        return list(regions) if isinstance(regions, list) else []


def _filename_from(resp: httpx.Response, fallback: str) -> str:
    """The download's own name, from Content-Disposition, else a safe fallback."""
    disp = resp.headers.get("content-disposition", "")
    m = re.search(r'filename\*?="?([^";]+)"?', disp)
    if m:
        name = m.group(1).strip().split("/")[-1].split("\\")[-1]
        if name and name not in (".", ".."):
            return name
    return fallback
