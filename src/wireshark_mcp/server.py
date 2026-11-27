"""Local Windows Wireshark MCP Server (`wireshark_mcp`).

Exposes tshark packet capture/analysis tools alongside Windows Wireshark GUI
launching and window screenshot tools over stdio transport.
"""

from __future__ import annotations

import asyncio
import json
from enum import Enum
from typing import Any, Literal, Optional

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import tshark, win_gui

mcp = MCPServer(
    "wireshark_mcp",
    instructions=(
        "Local Windows Wireshark MCP server. Use tshark tools for interface discovery, "
        "packet capture, filtering, deep packet inspection, stream following, and protocol "
        "statistics. Use GUI tools to open Wireshark.exe, list open windows, and capture "
        "PNG screenshots directly from the Wireshark GUI window."
    ),
)


class ResponseFormat(str, Enum):
    """Output format for tool responses."""

    MARKDOWN = "markdown"
    JSON = "json"


class StrictInput(BaseModel):
    """Base Pydantic model enforcing clean whitespace stripping and strict fields."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        extra="forbid",
    )


class ListInterfacesInput(StrictInput):
    include_extcap: bool = Field(
        default=False,
        description="Include extcap interfaces such as USBPcap/etwdump via tshark -D (slower). Default false uses fast dumpcap -D.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' (human-readable) or 'json'.",
    )


class CapturePacketsInput(StrictInput):
    interface: str = Field(
        ...,
        min_length=1,
        description=(
            "Interface ID (e.g., '6'), friendly name (e.g., 'Wi-Fi 3'), or device path "
            "from wireshark_list_interfaces."
        ),
    )
    output_file: Optional[str] = Field(
        default=None,
        description="Optional .pcapng output file path. Defaults to wireshark-mcp/artifacts/captures/.",
    )
    duration_seconds: Optional[int] = Field(
        default=5,
        ge=1,
        le=300,
        description="Auto-stop capture after N seconds (1-300, default 5). Set null if using packet_count only.",
    )
    packet_count: Optional[int] = Field(
        default=None,
        ge=1,
        le=100000,
        description="Auto-stop capture after N packets (1-100000).",
    )
    capture_filter: Optional[str] = Field(
        default=None,
        description="Optional BPF capture filter (e.g., 'tcp port 80', 'icmp', 'host 1.1.1.1').",
    )
    promiscuous: bool = Field(
        default=True,
        description="Enable promiscuous mode (true by default).",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )

    @model_validator(mode="after")
    def _ensure_stop_condition(self) -> "CapturePacketsInput":
        if self.duration_seconds is None and self.packet_count is None:
            raise ValueError("Specify at least one of duration_seconds or packet_count.")
        return self


class ReadPacketsInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    display_filter: Optional[str] = Field(
        default=None,
        description="Optional Wireshark display filter (e.g., 'http', 'tcp.port == 443', 'dns').",
    )
    fields: Optional[list[str]] = Field(
        default=None,
        max_length=25,
        description="Optional list of tshark field names to extract (e.g., ['frame.number', 'ip.src', 'dns.qry.name']).",
    )
    limit: int = Field(default=30, ge=1, le=200, description="Maximum packets to return (1-200).")
    offset: int = Field(default=0, ge=0, description="Number of matching packets to skip for pagination.")
    resolve_names: bool = Field(
        default=False,
        description="Resolve IP/port names via DNS/services. False by default (-n) to avoid DNS stalls.",
    )
    exact_count: bool = Field(
        default=False,
        description="Scan the entire file for an exact total_matched count. False by default to stop early after offset+limit+1 matches.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class PacketDetailsInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    packet_number: int = Field(..., ge=1, description="1-based frame.number of the packet to inspect.")
    output_mode: Literal["tree", "json", "hex"] = Field(
        default="tree",
        description="Detail format: 'tree' (Wireshark -V protocol layers), 'json' (-T json), or 'hex' (-x).",
    )
    resolve_names: bool = Field(
        default=False,
        description="Resolve IP/port names via DNS/services. False by default (-n).",
    )


class FollowStreamInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    protocol: Literal["tcp", "udp", "tls", "http"] = Field(
        default="tcp",
        description="Stream protocol: 'tcp', 'udp', 'tls', or 'http'.",
    )
    stream_index: int = Field(default=0, ge=0, description="0-based stream index to follow.")
    mode: Literal["ascii", "hex", "raw"] = Field(
        default="ascii",
        description="Payload representation: 'ascii', 'hex', or 'raw'.",
    )
    resolve_names: bool = Field(
        default=False,
        description="Resolve IP/port names via DNS/services. False by default (-n).",
    )


class ProtocolStatsInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    stat_type: Literal[
        "io,phs",
        "conv,tcp",
        "conv,udp",
        "conv,ip",
        "endpoints,ip",
        "endpoints,tcp",
        "http,tree",
        "dns,tree",
    ] = Field(
        default="io,phs",
        description="Statistics table: 'io,phs', 'conv,tcp', 'conv,udp', 'conv,ip', 'endpoints,ip', 'endpoints,tcp', 'http,tree', or 'dns,tree'.",
    )
    display_filter: Optional[str] = Field(
        default=None,
        description="Optional Wireshark display filter applied to the statistics report.",
    )
    resolve_names: bool = Field(
        default=False,
        description="Resolve IP/port names via DNS/services. False by default (-n).",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class TriagePcapInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    display_filter: Optional[str] = Field(
        default=None,
        description="Optional Wireshark display filter applied across stats and packet preview.",
    )
    packet_limit: int = Field(
        default=20,
        ge=1,
        le=100,
        description="Maximum preview packets to include (1-100).",
    )
    resolve_names: bool = Field(
        default=False,
        description="Resolve IP/port names via DNS/services. False by default (-n).",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class OpenGuiInput(StrictInput):
    pcap_file: Optional[str] = Field(
        default=None,
        description="Optional .pcap or .pcapng file to open in Wireshark GUI (-r).",
    )
    display_filter: Optional[str] = Field(
        default=None,
        description="Optional initial Wireshark display filter (-Y).",
    )
    packet_number: Optional[int] = Field(
        default=None,
        ge=1,
        description="Optional 1-based packet number to jump to (-g) when pcap_file is provided.",
    )
    jump_filter: Optional[str] = Field(
        default=None,
        description="Optional jump filter (-J) to select the first matching packet.",
    )
    interface: Optional[str] = Field(
        default=None,
        description="Optional capture interface ID/name (-i) for live capture.",
    )
    capture_filter: Optional[str] = Field(
        default=None,
        description="Optional BPF capture filter (-f) when opening a live interface.",
    )
    auto_start: bool = Field(
        default=False,
        description="Start capturing immediately (-k) when interface is specified.",
    )
    maximize: bool = Field(
        default=True,
        description="Maximize the Wireshark window after launch (true by default).",
    )
    fullscreen: bool = Field(
        default=False,
        description="Launch Wireshark in fullscreen mode (--fullscreen).",
    )
    wait_seconds: float = Field(
        default=12.0,
        ge=2.0,
        le=60.0,
        description="Seconds to wait for the Wireshark GUI window to appear.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class ListWindowsInput(StrictInput):
    include_hidden: bool = Field(
        default=False,
        description="Include hidden Wireshark windows if true.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class ScreenshotInput(StrictInput):
    output_file: Optional[str] = Field(
        default=None,
        description="Optional PNG output path. Defaults to wireshark-mcp/artifacts/screenshots/.",
    )
    hwnd: Optional[int] = Field(
        default=None,
        description="Target Wireshark window HWND from wireshark_list_windows or wireshark_open_gui.",
    )
    pid: Optional[int] = Field(
        default=None,
        description="Target Wireshark process PID.",
    )
    title_contains: Optional[str] = Field(
        default=None,
        description="Case-insensitive substring of the Wireshark window title to capture.",
    )
    bring_to_front: bool = Field(
        default=True,
        description="Bring the Wireshark window to the foreground before taking the screenshot.",
    )
    restore_if_minimized: bool = Field(
        default=True,
        description="Restore the window if it is minimized.",
    )
    settle_ms: int = Field(
        default=350,
        ge=0,
        le=5000,
        description="Milliseconds to wait after focusing/restoring before capturing.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class CloseGuiInput(StrictInput):
    pid: Optional[int] = Field(default=None, description="Specific Wireshark PID to close.")
    hwnd: Optional[int] = Field(default=None, description="Specific Wireshark HWND to close.")
    close_all: bool = Field(default=False, description="Close all open Wireshark GUI windows.")
    force: bool = Field(
        default=False,
        description="Force-terminate if Wireshark stays open (e.g. unsaved live capture prompt).",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class OpenAndScreenshotInput(StrictInput):
    pcap_file: str = Field(..., min_length=1, description="Path to an existing .pcap or .pcapng file.")
    display_filter: Optional[str] = Field(
        default=None,
        description="Optional initial Wireshark display filter (-Y).",
    )
    packet_number: Optional[int] = Field(
        default=None,
        ge=1,
        description="Optional 1-based packet number to jump to (-g).",
    )
    jump_filter: Optional[str] = Field(
        default=None,
        description="Optional jump filter (-J) to select the first matching packet.",
    )
    output_file: Optional[str] = Field(
        default=None,
        description="Optional PNG output path. Defaults to wireshark-mcp/artifacts/screenshots/.",
    )
    maximize: bool = Field(default=True, description="Maximize the Wireshark window after launch.")
    wait_seconds: float = Field(
        default=12.0,
        ge=2.0,
        le=60.0,
        description="Seconds to wait for the Wireshark GUI window to appear.",
    )
    settle_ms: int = Field(
        default=350,
        ge=0,
        le=5000,
        description="Milliseconds to wait after focusing before capturing.",
    )
    close_after: bool = Field(
        default=False,
        description="Close the opened Wireshark window automatically after capturing the screenshot.",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


def _format_output(data: Any, fmt: ResponseFormat, markdown_text: str) -> str:
    if fmt == ResponseFormat.JSON:
        return json.dumps(data, indent=2, ensure_ascii=False)
    return markdown_text


def _raise_tool_error(exc: Exception) -> None:
    if isinstance(exc, tshark.WiresharkError):
        raise ToolError(str(exc)) from exc
    raise ToolError(f"Unexpected Wireshark MCP error ({type(exc).__name__}): {exc}") from exc


@mcp.tool(
    name="wireshark_list_interfaces",
    title="List Wireshark Capture Interfaces",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_list_interfaces(params: ListInterfacesInput) -> str:
    """List available Windows network capture interfaces via `dumpcap -D` (or `tshark -D`)."""
    try:
        interfaces = await tshark.list_interfaces(include_extcap=params.include_extcap)
        lines = ["# Wireshark Capture Interfaces", ""]
        for item in interfaces:
            lines.append(f"- **{item['id']}**: `{item['device']}` ({item['description']})")
        return _format_output(
            {"count": len(interfaces), "interfaces": interfaces},
            params.response_format,
            "\n".join(lines),
        )
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_capture_packets",
    title="Capture Live Packets with Dumpcap/TShark",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
async def wireshark_capture_packets(params: CapturePacketsInput) -> str:
    """Capture live network traffic on an interface to a `.pcapng` file."""
    try:
        result = await tshark.capture_packets(
            interface=params.interface,
            output_file=params.output_file,
            duration_seconds=params.duration_seconds,
            packet_count=params.packet_count,
            capture_filter=params.capture_filter,
            promiscuous=params.promiscuous,
        )
        md = "\n".join(
            [
                "# Wireshark Capture Complete",
                f"- **File**: `{result['output_file']}`",
                f"- **Interface**: `{result['interface']}`",
                f"- **Tool**: `{result['capture_tool']}`",
                f"- **Captured packets**: {result['captured_packets']}",
                f"- **Size**: {result['file_size_bytes']} bytes",
                f"- **Capture filter**: `{result['capture_filter'] or 'none'}`",
            ]
        )
        return _format_output(result, params.response_format, md)
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_read_packets",
    title="Read and Filter Capture File Packets",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_read_packets(params: ReadPacketsInput) -> str:
    """Read, filter, and paginate packets from a `.pcap` or `.pcapng` file."""
    try:
        result = await tshark.read_packets(
            pcap_file=params.pcap_file,
            display_filter=params.display_filter,
            fields=params.fields,
            limit=params.limit,
            offset=params.offset,
            resolve_names=params.resolve_names,
            exact_count=params.exact_count,
        )
        matched_suffix = "" if result["is_exact_total"] else "+"
        lines = [
            f"# Packets in `{result['pcap_file']}`",
            f"Matched: **{result['total_matched']}{matched_suffix}** | Showing: **{result['count']}** (offset {result['offset']})",
            "",
        ]
        if result["display_filter"]:
            lines.append(f"Filter: `{result['display_filter']}`\n")
        for pkt in result["packets"]:
            if not params.fields:
                lines.append(
                    f"- **#{pkt['no']}** [{pkt['time']}s] `{pkt['source']}` -> `{pkt['destination']}` "
                    f"**{pkt['protocol']}** ({pkt['length']}B): {pkt['info']}"
                )
            else:
                lines.append(f"- {json.dumps(pkt, ensure_ascii=False)}")
        if result["has_more"]:
            lines.append(f"\n_More packets available. Pass `offset={result['next_offset']}`._")
        return _format_output(result, params.response_format, "\n".join(lines))
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_packet_details",
    title="Inspect Full Decoded Packet",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_packet_details(params: PacketDetailsInput) -> str:
    """Inspect complete decoded protocol layers (`tree`, `json`, or `hex`) for one packet."""
    try:
        result = await tshark.inspect_packet(
            pcap_file=params.pcap_file,
            packet_number=params.packet_number,
            output_mode=params.output_mode,
            resolve_names=params.resolve_names,
        )
        if params.output_mode == "json":
            return json.dumps(result, indent=2, ensure_ascii=False)
        return (
            f"# Packet #{result['packet_number']} ({result['output_mode']})\n\n"
            f"```text\n{result['content']}\n```"
        )
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_follow_stream",
    title="Follow TCP/UDP/TLS/HTTP Stream",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_follow_stream(params: FollowStreamInput) -> str:
    """Reassemble and return payload data for a TCP, UDP, TLS, or HTTP stream."""
    try:
        result = await tshark.follow_stream(
            pcap_file=params.pcap_file,
            protocol=params.protocol,
            stream_index=params.stream_index,
            mode=params.mode,
            resolve_names=params.resolve_names,
        )
        return (
            f"# Follow {params.protocol.upper()} Stream #{params.stream_index}\n\n"
            f"```text\n{result['stream_text']}\n```"
        )
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_protocol_stats",
    title="Generate Wireshark Protocol Statistics",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_protocol_stats(params: ProtocolStatsInput) -> str:
    """Generate Wireshark/tshark statistics (`io,phs`, `conv,tcp`, `endpoints,ip`, etc.)."""
    try:
        result = await tshark.protocol_stats(
            pcap_file=params.pcap_file,
            stat_type=params.stat_type,
            display_filter=params.display_filter,
            resolve_names=params.resolve_names,
        )
        md = (
            f"# {result['stat_label']} (`{result['stat_type']}`)\n\n"
            f"```text\n{result['report']}\n```"
        )
        return _format_output(result, params.response_format, md)
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_triage_pcap",
    title="Triage Capture File in One Call",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_triage_pcap(params: TriagePcapInput) -> str:
    """Run packet count, protocol hierarchy, TCP conversations, and packet preview concurrently."""
    try:
        result = await tshark.triage_pcap(
            pcap_file=params.pcap_file,
            display_filter=params.display_filter,
            packet_limit=params.packet_limit,
            resolve_names=params.resolve_names,
        )
        preview = result["preview"]
        lines = [
            f"# PCAP Triage: `{result['pcap_file']}`",
            f"- **Total packets**: {result['total_packets']} | **Size**: {result['file_size_bytes']} bytes",
            "",
            "## Protocol Hierarchy (`io,phs`)",
            f"```text\n{result['protocol_hierarchy']}\n```",
            "",
            "## TCP Conversations (`conv,tcp`)",
            f"```text\n{result['tcp_conversations']}\n```",
            "",
            f"## Packet Preview (showing {preview['count']})",
        ]
        for pkt in preview["packets"]:
            lines.append(
                f"- **#{pkt['no']}** [{pkt['time']}s] `{pkt['source']}` -> `{pkt['destination']}` "
                f"**{pkt['protocol']}** ({pkt['length']}B): {pkt['info']}"
            )
        return _format_output(result, params.response_format, "\n".join(lines))
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_open_gui",
    title="Open Wireshark GUI on Windows",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
async def wireshark_open_gui(params: OpenGuiInput) -> str:
    """Launch `Wireshark.exe` on the Windows desktop with optional file, filter, packet jump, or live interface."""
    try:
        result = await asyncio.to_thread(
            win_gui.open_wireshark_gui,
            pcap_file=params.pcap_file,
            display_filter=params.display_filter,
            packet_number=params.packet_number,
            jump_filter=params.jump_filter,
            interface=params.interface,
            capture_filter=params.capture_filter,
            auto_start=params.auto_start,
            maximize=params.maximize,
            fullscreen=params.fullscreen,
            wait_seconds=params.wait_seconds,
        )
        md = "\n".join(
            [
                "# Wireshark GUI Opened",
                f"- **Title**: `{result['title']}`",
                f"- **PID**: {result['pid']}",
                f"- **HWND**: {result['hwnd']}",
                f"- **Size**: {result['width']}x{result['height']}",
            ]
        )
        return _format_output(result, params.response_format, md)
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_list_windows",
    title="List Open Wireshark GUI Windows",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
async def wireshark_list_windows(params: ListWindowsInput) -> str:
    """List currently open Wireshark.exe GUI windows with PID, HWND, title, and dimensions."""
    try:
        windows = await asyncio.to_thread(
            win_gui.find_wireshark_windows,
            include_hidden=params.include_hidden,
        )
        lines = ["# Open Wireshark GUI Windows", ""]
        if not windows:
            lines.append("No open Wireshark GUI windows found.")
        for win in windows:
            lines.append(
                f"- **HWND {win['hwnd']}** (PID {win['pid']}): `{win['title']}` "
                f"[{win['width']}x{win['height']}, minimized={win['is_minimized']}]"
            )
        return _format_output(
            {"count": len(windows), "windows": windows},
            params.response_format,
            "\n".join(lines),
        )
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_screenshot",
    title="Screenshot Wireshark GUI Window",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
async def wireshark_screenshot(params: ScreenshotInput) -> str:
    """Capture a PNG screenshot directly from a Windows Wireshark GUI window (not terminal)."""
    try:
        result = await asyncio.to_thread(
            win_gui.capture_wireshark_screenshot,
            output_file=params.output_file,
            hwnd=params.hwnd,
            pid=params.pid,
            title_contains=params.title_contains,
            bring_to_front=params.bring_to_front,
            restore_if_minimized=params.restore_if_minimized,
            settle_ms=params.settle_ms,
        )
        md = "\n".join(
            [
                "# Wireshark GUI Screenshot Saved",
                f"- **File**: `{result['output_file']}`",
                f"- **Window**: `{result['title']}` (HWND {result['hwnd']}, PID {result['pid']})",
                f"- **Resolution**: {result['width']}x{result['height']}",
                f"- **Method**: `{result['capture_method']}`",
            ]
        )
        return _format_output(result, params.response_format, md)
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_open_and_screenshot",
    title="Open Wireshark GUI and Capture Screenshot",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
async def wireshark_open_and_screenshot(params: OpenAndScreenshotInput) -> str:
    """Open `Wireshark.exe` on a capture/filter/packet, capture a PNG screenshot, and optionally close it."""
    try:
        def _run_sequence() -> dict[str, Any]:
            gui_res = win_gui.open_wireshark_gui(
                pcap_file=params.pcap_file,
                display_filter=params.display_filter,
                packet_number=params.packet_number,
                jump_filter=params.jump_filter,
                maximize=params.maximize,
                wait_seconds=params.wait_seconds,
            )
            shot_res = win_gui.capture_wireshark_screenshot(
                output_file=params.output_file,
                hwnd=gui_res["hwnd"],
                settle_ms=params.settle_ms,
            )
            close_res = None
            if params.close_after:
                close_res = win_gui.close_wireshark_gui(hwnd=gui_res["hwnd"], force=True)
            return {
                "gui": gui_res,
                "screenshot": shot_res,
                "closed": close_res,
            }

        combined = await asyncio.to_thread(_run_sequence)
        shot = combined["screenshot"]
        gui = combined["gui"]
        lines = [
            "# Wireshark GUI Opened & Screenshot Saved",
            f"- **Screenshot**: `{shot['output_file']}` ({shot['width']}x{shot['height']}, `{shot['capture_method']}`)",
            f"- **Window**: `{gui['title']}` (HWND {gui['hwnd']}, PID {gui['pid']})",
        ]
        if params.close_after and combined["closed"] is not None:
            lines.append(f"- **Closed**: {combined['closed']['count']} window(s)")
        return _format_output(combined, params.response_format, "\n".join(lines))
    except Exception as exc:
        _raise_tool_error(exc)


@mcp.tool(
    name="wireshark_close_gui",
    title="Close Wireshark GUI Window",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
async def wireshark_close_gui(params: CloseGuiInput) -> str:
    """Close one or all open Wireshark.exe GUI windows."""
    try:
        result = await asyncio.to_thread(
            win_gui.close_wireshark_gui,
            pid=params.pid,
            hwnd=params.hwnd,
            close_all=params.close_all,
            force=params.force,
        )
        lines = [f"# Closed {result['count']} Wireshark Window(s)", ""]
        for item in result["closed"]:
            lines.append(f"- Closed HWND {item['hwnd']} (PID {item['pid']}): `{item['title']}`")
        return _format_output(result, params.response_format, "\n".join(lines))
    except Exception as exc:
        _raise_tool_error(exc)


def main() -> None:
    """Run the Wireshark MCP server over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
