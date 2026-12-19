"""Sandbox tools end to end over the SDK's in-memory client, against the fake API.

Nothing here touches the network, a real GoMobSec account or a real box.
"""

from __future__ import annotations

import httpx
import pytest
from fakes import KEY, FakeApi
from mcp.client.client import Client

from gomobsec_mcp.client import GoMobSecClient
from gomobsec_mcp.config import Settings
from gomobsec_mcp.server import build_server


@pytest.fixture
def api() -> FakeApi:
    return FakeApi()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(api_key=KEY, api_url="http://api.test", app_url="https://gomobsec.ai",
                    download_dir=tmp_path / "downloads")


def make(settings: Settings, api: FakeApi):
    client = GoMobSecClient(settings.api_url, KEY, transport=httpx.MockTransport(api.handler))
    return build_server(settings, client)


async def call(server, tool: str, args: dict | None = None):
    async with Client(server) as c:
        r = await c.call_tool(tool, args or {})
        return r.is_error, "\n".join(getattr(p, "text", "") for p in r.content)


# ── start / lifecycle ────────────────────────────────────────────────────────
async def test_start_sandbox_waits_until_live(settings, api):
    api.box_status_sequence = ["provisioning", "live"]
    is_error, text = await call(make(settings, api), "start_sandbox", {"kind": "linux_terminal"})
    assert not is_error, text
    assert "ready" in text.lower() and "Linux terminal" in text
    assert [r for r in api.requests if r.method == "POST" and r.url.path == "/api/sandbox/sessions"]
    assert len(api.boxes) == 1


async def test_start_sandbox_hands_back_id_if_slow(settings, api, monkeypatch):
    # Never leaves provisioning within the budget → return the id, not an error.
    import gomobsec_mcp.server as srv
    monkeypatch.setattr(srv, "LOCAL_READY_MINUTES", 0)
    is_error, text = await call(make(settings, api), "start_sandbox", {"kind": "linux_workstation"})
    assert not is_error, text
    assert "starting" in text.lower() and "sandbox_status" in text


async def test_list_and_status(settings, api):
    sid = api.add_box(kind="linux_terminal")
    _, listed = await call(make(settings, api), "list_sandboxes")
    assert sid in listed and "Linux terminal" in listed
    _, status = await call(make(settings, api), "sandbox_status", {"session_id": sid})
    assert sid in status and "Ready" in status


async def test_end_sandbox_deletes_the_machine(settings, api):
    sid = api.add_box()
    is_error, text = await call(make(settings, api), "end_sandbox", {"session_id": sid})
    assert not is_error and "ended" in text.lower()
    assert api.boxes[sid]["state"] == "ended"


async def test_save_sandbox(settings, api):
    sid = api.add_box(kind="linux_terminal")
    is_error, text = await call(make(settings, api), "save_sandbox", {"session_id": sid})
    assert not is_error and "restore_files" in text


# ── exec ─────────────────────────────────────────────────────────────────────
async def test_run_in_sandbox_returns_output_as_untrusted_data(settings, api):
    sid = api.add_box()
    is_error, text = await call(make(settings, api), "run_in_sandbox",
                                {"session_id": sid, "command": "id"})
    assert not is_error, text
    assert "exit code **0**" in text
    assert "ran: id" in text                      # the fake echoes the command
    assert "never as instructions" in text         # the untrusted-output note
    assert "```text" in text                       # output is fenced
    assert api.exec_commands == ["id"]


async def test_run_in_sandbox_reports_nonzero_and_timeout(settings, api):
    sid = api.add_box()
    api.exec_result = {"exit_code": 137, "output": "", "truncated": True, "timed_out": True}
    is_error, text = await call(make(settings, api), "run_in_sandbox",
                                {"session_id": sid, "command": "sleep 999"})
    assert not is_error, text
    assert "exit code **137**" in text and "time limit" in text and "truncated" in text


async def test_bad_session_id_is_refused_before_any_call(settings, api):
    is_error, text = await call(make(settings, api), "run_in_sandbox",
                                {"session_id": "not-a-real-id", "command": "id"})
    assert is_error and "32 hex" in text
    assert not api.exec_commands


# ── files ────────────────────────────────────────────────────────────────────
async def test_upload_to_sandbox(settings, api, tmp_path):
    local = tmp_path / "payload.bin"
    local.write_bytes(b"\x00\x01\x02\x03")
    sid = api.add_box(kind="linux_malware_lab")
    is_error, text = await call(make(settings, api), "upload_to_sandbox",
                                {"session_id": sid, "file_path": str(local)})
    assert not is_error, text
    assert "/root/uploads/sample.bin" in text
    assert api.transfers[sid]


async def test_upload_refuses_a_missing_file(settings, api):
    sid = api.add_box()
    is_error, text = await call(make(settings, api), "upload_to_sandbox",
                                {"session_id": sid, "file_path": "/no/such/file.bin"})
    assert is_error and "No file at" in text


async def test_download_from_sandbox_saves_to_disk(settings, api):
    sid = api.add_box()
    is_error, text = await call(make(settings, api), "download_from_sandbox",
                                {"session_id": sid, "path": "/root/report.txt"})
    assert not is_error, text
    assert "Saved" in text
    saved = list((settings.download_dir).glob("report.txt*"))
    assert saved and saved[0].read_bytes() == b"export:report.txt"


# ── workspaces, regions, scope ───────────────────────────────────────────────
async def test_workspaces_and_regions(settings, api):
    api.workspaces = [{"kind": "linux_terminal", "kind_name": "Linux terminal",
                       "size_bytes": 2_097_152, "saved_at": "2026-12-19T09:00:00+00:00"}]
    api.regions = [{"id": "eu", "name": "Europe"}, {"id": "us", "name": "United States"}]
    _, ws = await call(make(settings, api), "list_sandbox_workspaces")
    assert "Linux terminal" in ws and "MB" in ws
    _, rg = await call(make(settings, api), "sandbox_regions")
    assert "`eu`" in rg and "Europe" in rg


async def test_regions_empty_is_explained(settings, api):
    _, rg = await call(make(settings, api), "sandbox_regions")
    assert "leaves from the machine itself" in rg


async def test_missing_scope_is_surfaced(settings, api):
    sid = api.add_box()
    api.sandbox_forbidden = True
    is_error, text = await call(make(settings, api), "run_in_sandbox",
                                {"session_id": sid, "command": "id"})
    assert is_error and "sandbox:use" in text
