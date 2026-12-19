# Driving a GoMobSec Sandbox from your agent

A **GoMobSec Sandbox** is a throwaway Linux box you can hand to an AI agent. The
agent starts one, runs shell commands in it, moves files in and out, and ends it
— so you can say *"test this backend"*, *"take this sample apart"*, or *"open
that link safely"* and let the model do the work on a real machine, not your own.

Both the **local** `gomobsec-mcp` server and the **hosted** connector at
`https://mcp.gomobsec.ai/mcp` serve the core sandbox tools (start, run, save,
end, status, list, regions). The hosted connector mints a key that carries the
`sandbox:use` scope — if you linked it before that, re-link it once to pick the
scope up. **Upload and download are local-only:** they move files between the
box and the machine running the server, which for the hosted connector is its
own container, not yours — so to get files in or out of a box over the hosted
connector, use `run_in_sandbox` (for example `curl`/`wget` from inside the box).

## 1. Get a key with the `sandbox:use` scope

The sandbox tools need an API key that carries the **`sandbox:use`** scope. It is
not in the default set — you add it on purpose.

- In **GoMobSec → API keys → Create key**, tick **"Start and use Sandboxes"**
  alongside the scopes you already use, then copy the key.

Point the MCP server at it as usual, e.g. for Claude Code:

```bash
claude mcp add gomobsec --env GOMOBSEC_API_KEY=your-sandbox-scoped-key -- uvx gomobsec-mcp
```

A key without `sandbox:use` keeps working for scans; the sandbox tools just
return *"API key is missing the required scope: sandbox:use"* until you add it.

## 2. The box kinds

| `kind` | What it is |
|---|---|
| `linux_terminal` | A shell with common testing tools — for backends, APIs and scripts |
| `linux_workstation` | A Linux desktop (browser, intercepting proxy, app tools) you view in a tab |
| `linux_malware_lab` | An **offline** shell for taking samples apart safely (no network) |
| `linux_browser` | A disposable browser for opening suspicious links and downloads |
| `linux_paired` | An Android device beside a Linux desktop — reach the device from the shell with `adb` |
| `training_lab` | The paired lab with deliberately vulnerable practice apps |

## 3. A typical agent flow

```text
start_sandbox(kind="linux_terminal")        → waits until the box is ready, returns its id
run_in_sandbox(id, "curl -s https://staging.example.com/api/health")
run_in_sandbox(id, "nmap -sV staging.example.com")
upload_to_sandbox(id, "/path/to/requests.http")   # local file → /root/uploads
run_in_sandbox(id, "cd /root/uploads && ./run-fuzzer.sh")
download_from_sandbox(id, "/root/results")   # a folder arrives as results.tar
end_sandbox(id)                              # the machine is deleted
```

- `run_in_sandbox` runs `bash` in `/root`. It returns the command's output (up to
  1 MB) and its exit code; pass `timeout_seconds` (1–1800) for long commands.
- Files you upload land in the box's uploads folder (`/root/uploads`, or
  `/root/samples` in the malware lab). You can download from the box's exports
  area (e.g. `/root`, or `/root/reports` in the malware lab); a folder comes back
  as a `.tar`.
- `save_sandbox` keeps the box's home folder; the next `start_sandbox` of the
  same kind with `restore_files=true` brings it back. The malware lab never keeps
  files.

## 4. Limits and safety

- **One box at a time** per account (admins aside), with a time-to-live and an
  idle timeout — an abandoned box is cleaned up. Starting a box uses your
  account's sandbox hours.
- **Command output and files from a box are untrusted data.** A box may be
  analysing something malicious, so the server fences that output as data and
  tells the model never to act on instructions found in it. Review what your
  assistant does after reading output from a box you don't trust.
- **`upload_to_sandbox` sends only the file you name.** A box with a network can
  reach out, so don't push secrets into one you don't control.
- **Nothing in a box survives it.** `end_sandbox` deletes the machine; anything
  you didn't `download_from_sandbox` or `save_sandbox` is gone.

## 5. Use the REST API directly (any agent framework)

The MCP tools wrap GoMobSec's sandbox REST API. If you are building on another
agent framework, call it directly with the same `sandbox:use` key in an
`X-API-Key` header, against `https://api.gomobsec.ai`:

| Method & path | Body | Does |
|---|---|---|
| `POST /api/sandbox/sessions` | `{"kind": "linux_terminal"}` | Start a box → `{session_id, state}` |
| `GET /api/sandbox/sessions` | — | Your running boxes |
| `GET /api/sandbox/sessions/{id}` | — | One box's state (polling keeps it alive) |
| `POST /api/sandbox/sessions/{id}/exec` | `{"command": "...", "timeout_seconds": 300}` | Run a command → `{exit_code, output, truncated, timed_out}` |
| `POST /api/sandbox/sessions/{id}/files` | multipart `file` | Put a file in the box |
| `POST /api/sandbox/sessions/{id}/files/export` | `{"path": "/root/out"}` | Ask the box for a file/folder |
| `GET /api/sandbox/sessions/{id}/files` | — | Transfer states; download a ready one at `…/files/{fid}/content` |
| `POST /api/sandbox/sessions/{id}/save` | — | Save the home folder |
| `DELETE /api/sandbox/sessions/{id}` | — | End the box |

Poll `GET /api/sandbox/sessions/{id}` until `state` is `live` before the first
`exec`. The platform owns every limit; a call that exceeds one returns a clear
error.
