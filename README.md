# wireshark-gui-mcp

A Windows Model Context Protocol (MCP) server for Wireshark. It lets AI agents capture and analyze network traffic headlessly, jump desktop Wireshark straight to a target packet or filter, and take clean window screenshots.

![Wireshark GUI opened to a filtered loopback capture](docs/demo.png)

## Key Features

- **Headless analysis and desktop handoff.** Capture live traffic, inspect packets and streams, then open Wireshark directly on the exact frame or filter you care about.
- **Built for large captures.** Skips slow DNS lookups by default, paginates packet reads, and enforces bounded capture limits so agents stay fast and within context limits.
- **Single-call workflows.** One-step PCAP triage and open-and-screenshot tools cut down multi-turn round-trips.

## Requirements

- Windows 10 or 11
- [Wireshark](https://www.wireshark.org/) 4.2+ (enable Npcap loopback support during install if you need local loopback captures)
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)

## Getting Started

Set up the server automatically with an AI agent, or install and register it manually below.

### Option 1: Set Up with an AI Agent

Paste this prompt into Antigravity, Claude Code, Cursor, or Codex:

```text
Set up wireshark-gui-mcp from https://github.com/Erlangga235/wireshark-gui-mcp.git on this Windows machine:
1. Verify Python 3.12+, uv, and Wireshark are installed (with Npcap loopback support if needed).
2. Clone the repository and run `uv sync`.
3. Verify it works with:
   uv run python -c "import asyncio; from wireshark_mcp import server, tshark; print('tools:', len(asyncio.run(server.mcp.list_tools())), 'interfaces:', len(asyncio.run(tshark.list_interfaces())))"
4. Add a "wireshark" entry to my MCP client config using command "uv" and args ["--directory", "<repo-path>", "run", "wireshark-mcp"].
5. Tell me to reload the client and confirm wireshark_list_interfaces works.
```

### Option 2: Manual Setup

If you prefer to install and configure it yourself:

```powershell
git clone https://github.com/Erlangga235/wireshark-gui-mcp.git
cd wireshark-gui-mcp
uv sync
```

Add this to your MCP client config (Antigravity, Claude Desktop, or Cursor):

```json
{
  "mcpServers": {
    "wireshark": {
      "command": "uv",
      "args": ["--directory", "C:\\path\\to\\wireshark-gui-mcp", "run", "wireshark-mcp"]
    }
  }
}
```

<details>
<summary>Optional environment variables</summary>

- `WIRESHARK_DIR`: Path to your Wireshark folder if it is not on PATH or in `C:\Program Files\Wireshark`.
- `WIRESHARK_MCP_OUTPUT_DIR`: Output folder for saved captures and screenshots (defaults to `artifacts/` inside the repo).

</details>

## Tools

<details open>
<summary><b>Capture and analysis</b></summary>

| Tool | Description |
|---|---|
| `wireshark_list_interfaces` | List available Windows capture interfaces. |
| `wireshark_capture_packets` | Capture live traffic to a `.pcapng` file with duration or packet limits. |
| `wireshark_read_packets` | Filter, extract fields, and paginate packets from a capture file. |
| `wireshark_packet_details` | Inspect full decoded protocol layers or hex for a single packet. |
| `wireshark_follow_stream` | Reassemble a TCP, UDP, TLS, or HTTP conversation. |
| `wireshark_protocol_stats` | Generate protocol hierarchy, conversation, endpoint, HTTP, or DNS stats. |
| `wireshark_triage_pcap` | Run packet count, protocol summary, TCP conversations, and a preview in one call. |

</details>

<details open>
<summary><b>Windows GUI and screenshots</b></summary>

| Tool | Description |
|---|---|
| `wireshark_open_gui` | Launch desktop Wireshark on a file, display filter, packet number, or live interface. |
| `wireshark_list_windows` | List open Wireshark windows with their handle, PID, title, and size. |
| `wireshark_screenshot` | Capture a PNG screenshot of a Wireshark window. |
| `wireshark_open_and_screenshot` | Open Wireshark on a target view, capture a screenshot, and optionally close it. |
| `wireshark_close_gui` | Close one or all open Wireshark windows. |

</details>

## License

Licensed under the [MIT License](LICENSE).
