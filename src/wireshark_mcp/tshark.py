"""Async wrappers around Wireshark CLI tools (tshark, capinfos, dumpcap)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_WIRESHARK_DIRS = (
    Path(r"C:\Program Files\Wireshark"),
    Path(r"C:\Program Files (x86)\Wireshark"),
)

DEFAULT_ARTIFACTS_DIR = Path(
    os.environ.get(
        "WIRESHARK_MCP_OUTPUT_DIR",
        str(Path(__file__).resolve().parents[2] / "artifacts"),
    )
)

DEFAULT_PACKET_FIELDS = (
    "frame.number",
    "frame.time_relative",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "_ws.col.protocol",
    "frame.len",
    "_ws.col.info",
)

SUPPORTED_STAT_TYPES: dict[str, str] = {
    "io,phs": "Protocol Hierarchy Statistics",
    "conv,tcp": "TCP Conversations",
    "conv,udp": "UDP Conversations",
    "conv,ip": "IPv4 Conversations",
    "endpoints,ip": "IPv4 Endpoints",
    "endpoints,tcp": "TCP Endpoints",
    "http,tree": "HTTP Packet Counter",
    "dns,tree": "DNS Statistics",
}


class WiresharkError(RuntimeError):
    """Raised when a Wireshark CLI operation fails with an actionable error."""


def find_executable(name: str) -> Path:
    """Locate a Wireshark executable on Windows or PATH."""
    env_dir = os.environ.get("WIRESHARK_DIR")
    if env_dir:
        candidate = Path(env_dir) / name
        if candidate.is_file():
            return candidate

    which_hit = shutil.which(name)
    if which_hit:
        return Path(which_hit)

    for base_dir in DEFAULT_WIRESHARK_DIRS:
        candidate = base_dir / name
        if candidate.is_file():
            return candidate

    raise WiresharkError(
        f"Executable '{name}' was not found. Ensure Wireshark is installed "
        "in 'C:\\Program Files\\Wireshark' or set the WIRESHARK_DIR environment variable."
    )


def get_artifacts_dir(subfolder: str) -> Path:
    """Ensure and return an artifacts subdirectory."""
    target = DEFAULT_ARTIFACTS_DIR / subfolder
    target.mkdir(parents=True, exist_ok=True)
    return target


def default_capture_path(prefix: str = "capture") -> Path:
    """Generate a timestamped .pcapng output path in the artifacts directory."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return get_artifacts_dir("captures") / f"{prefix}_{stamp}.pcapng"


async def run_cli(args: list[str], timeout: float = 60.0) -> tuple[str, str]:
    """Execute a subprocess safely without shell expansion and return (stdout, stderr)."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise WiresharkError(
            f"Command timed out after {timeout:.0f}s: {' '.join(args[:3])}"
        ) from exc

    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")

    if proc.returncode != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {proc.returncode}"
        raise WiresharkError(f"Command failed ({Path(args[0]).name}): {detail}")

    return stdout, stderr


async def list_interfaces(include_extcap: bool = False) -> list[dict[str, Any]]:
    """List capture interfaces via `dumpcap -D` (fast) or `tshark -D` (includes extcap)."""
    exe: Path
    if include_extcap:
        exe = find_executable("tshark.exe")
    else:
        try:
            exe = find_executable("dumpcap.exe")
        except WiresharkError:
            exe = find_executable("tshark.exe")

    stdout, _ = await run_cli([str(exe), "-D"], timeout=20.0)

    pattern = re.compile(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?$")
    interfaces: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = pattern.match(line)
        if match:
            interfaces.append(
                {
                    "id": int(match.group(1)),
                    "device": match.group(2),
                    "description": match.group(3) or "",
                }
            )
        else:
            interfaces.append({"id": None, "device": line, "description": ""})
    return interfaces


async def count_packets_in_file(pcap_path: Path) -> int | None:
    """Return total packet count in a capture file using capinfos or tshark."""
    try:
        capinfos = find_executable("capinfos.exe")
        stdout, _ = await run_cli([str(capinfos), "-c", "-M", str(pcap_path)], timeout=20.0)
        match = re.search(r"Number of packets:\s*(\d+)", stdout)
        if match:
            return int(match.group(1))
    except WiresharkError:
        pass

    tshark = find_executable("tshark.exe")
    stdout, _ = await run_cli(
        [str(tshark), "-n", "-r", str(pcap_path), "-T", "fields", "-e", "frame.number"],
        timeout=30.0,
    )
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    return len(lines)


def _is_extcap_interface(interface: str) -> bool:
    """Return True if the interface looks like an extcap source best handled by tshark."""
    lowered = interface.strip().lower()
    return "usbpcap" in lowered or "etwdump" in lowered or lowered.startswith("randpkt")


def _parse_captured_count(stderr: str) -> int | None:
    """Extract packet count from dumpcap/tshark stderr if reported."""
    for pat in (r"Packets captured:\s*(\d+)", r"Packets:\s*(\d+)"):
        match = re.search(pat, stderr)
        if match:
            return int(match.group(1))
    return None


async def capture_packets(
    interface: str,
    output_file: str | None = None,
    duration_seconds: int | None = None,
    packet_count: int | None = None,
    capture_filter: str | None = None,
    promiscuous: bool = True,
) -> dict[str, Any]:
    """Capture live packets with dumpcap (fast) or tshark to a .pcapng file."""
    if duration_seconds is None and packet_count is None:
        raise WiresharkError(
            "Provide at least one stop condition: duration_seconds or packet_count."
        )

    if _is_extcap_interface(interface):
        capture_exe = find_executable("tshark.exe")
    else:
        try:
            capture_exe = find_executable("dumpcap.exe")
        except WiresharkError:
            capture_exe = find_executable("tshark.exe")

    out_path = Path(output_file).expanduser() if output_file else default_capture_path()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    args: list[str] = [str(capture_exe), "-i", interface, "-w", str(out_path)]
    if not promiscuous:
        args.append("-p")
    if capture_filter:
        args.extend(["-f", capture_filter])
    if duration_seconds is not None:
        args.extend(["-a", f"duration:{duration_seconds}"])
    if packet_count is not None:
        args.extend(["-c", str(packet_count)])

    timeout = float((duration_seconds or 60) + 30)
    _, stderr = await run_cli(args, timeout=timeout)

    if not out_path.is_file():
        raise WiresharkError(f"Capture finished but output file was not created: {out_path}")

    total_packets = _parse_captured_count(stderr)
    if total_packets is None:
        total_packets = await count_packets_in_file(out_path)

    return {
        "output_file": str(out_path.resolve()),
        "interface": interface,
        "capture_tool": capture_exe.name,
        "capture_filter": capture_filter,
        "duration_seconds": duration_seconds,
        "packet_count_limit": packet_count,
        "captured_packets": total_packets,
        "file_size_bytes": out_path.stat().st_size,
        "tshark_notes": stderr.strip(),
    }


async def read_packets(
    pcap_file: str,
    display_filter: str | None = None,
    fields: list[str] | None = None,
    limit: int = 30,
    offset: int = 0,
    resolve_names: bool = False,
    exact_count: bool = False,
) -> dict[str, Any]:
    """Read and paginate packets from a capture file using tshark."""
    pcap_path = Path(pcap_file).expanduser()
    if not pcap_path.is_file():
        raise WiresharkError(f"Capture file not found: {pcap_path}")

    tshark = find_executable("tshark.exe")
    selected_fields = list(fields) if fields else list(DEFAULT_PACKET_FIELDS)

    args: list[str] = [str(tshark)]
    if not resolve_names:
        args.append("-n")
    args.extend(["-r", str(pcap_path)])
    if display_filter:
        args.extend(["-Y", display_filter])
    if not exact_count:
        # Read at most offset + limit + 1 matching packets so large captures stop early.
        args.extend(["-c", str(offset + limit + 1)])
    args.extend(["-T", "fields", "-E", "header=n", "-E", "separator=\t", "-E", "occurrence=f"])
    for field_name in selected_fields:
        args.extend(["-e", field_name])

    stdout, _ = await run_cli(args, timeout=60.0)
    raw_lines = [line for line in stdout.splitlines() if line != ""]
    total_matched = len(raw_lines)
    page_lines = raw_lines[offset : offset + limit]

    packets: list[dict[str, Any]] = []
    for line in page_lines:
        cols = line.split("\t")
        if len(cols) < len(selected_fields):
            cols.extend([""] * (len(selected_fields) - len(cols)))
        row = dict(zip(selected_fields, cols))
        if not fields:
            # Collapse IPv4/IPv6/MAC into concise source & destination columns too.
            src = row.get("ip.src") or row.get("ipv6.src") or row.get("eth.src") or ""
            dst = row.get("ip.dst") or row.get("ipv6.dst") or row.get("eth.dst") or ""
            packets.append(
                {
                    "no": row.get("frame.number", ""),
                    "time": row.get("frame.time_relative", ""),
                    "source": src,
                    "destination": dst,
                    "protocol": row.get("_ws.col.protocol", ""),
                    "length": row.get("frame.len", ""),
                    "info": row.get("_ws.col.info", ""),
                }
            )
        else:
            packets.append(row)

    has_more = (offset + len(packets)) < total_matched
    return {
        "pcap_file": str(pcap_path.resolve()),
        "display_filter": display_filter,
        "total_matched": total_matched if exact_count or not has_more else (offset + len(packets)),
        "is_exact_total": exact_count or not has_more,
        "count": len(packets),
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": (offset + len(packets)) if has_more else None,
        "packets": packets,
    }


async def inspect_packet(
    pcap_file: str,
    packet_number: int,
    output_mode: str = "tree",
    resolve_names: bool = False,
) -> dict[str, Any]:
    """Return full decoded layers (`tree`, `json`, or `hex`) for a single packet."""
    pcap_path = Path(pcap_file).expanduser()
    if not pcap_path.is_file():
        raise WiresharkError(f"Capture file not found: {pcap_path}")

    tshark = find_executable("tshark.exe")
    mode_flags = {
        "tree": ["-V"],
        "json": ["-T", "json"],
        "hex": ["-x"],
    }
    if output_mode not in mode_flags:
        raise WiresharkError(f"Unsupported output_mode '{output_mode}'. Use tree, json, or hex.")

    args = [str(tshark)]
    if not resolve_names:
        args.append("-n")
    args.extend(
        [
            "-r",
            str(pcap_path),
            "-Y",
            f"frame.number == {packet_number}",
            "-c",
            "1",
            *mode_flags[output_mode],
        ]
    )
    stdout, _ = await run_cli(args, timeout=30.0)
    if not stdout.strip():
        raise WiresharkError(
            f"Packet #{packet_number} was not found in '{pcap_path}'."
        )

    parsed_json: Any = None
    if output_mode == "json":
        try:
            parsed_json = json.loads(stdout)
        except json.JSONDecodeError:
            parsed_json = None

    return {
        "pcap_file": str(pcap_path.resolve()),
        "packet_number": packet_number,
        "output_mode": output_mode,
        "content": parsed_json if parsed_json is not None else stdout,
    }


async def follow_stream(
    pcap_file: str,
    protocol: str = "tcp",
    stream_index: int = 0,
    mode: str = "ascii",
    resolve_names: bool = False,
) -> dict[str, Any]:
    """Reassemble and return a TCP/UDP/TLS/HTTP stream using `tshark -z follow,...`."""
    pcap_path = Path(pcap_file).expanduser()
    if not pcap_path.is_file():
        raise WiresharkError(f"Capture file not found: {pcap_path}")

    tshark = find_executable("tshark.exe")
    z_arg = f"follow,{protocol},{mode},{stream_index}"
    args = [str(tshark)]
    if not resolve_names:
        args.append("-n")
    args.extend(["-r", str(pcap_path), "-q", "-z", z_arg])
    stdout, _ = await run_cli(args, timeout=30.0)
    return {
        "pcap_file": str(pcap_path.resolve()),
        "protocol": protocol,
        "stream_index": stream_index,
        "mode": mode,
        "stream_text": stdout.strip(),
    }


async def protocol_stats(
    pcap_file: str,
    stat_type: str = "io,phs",
    display_filter: str | None = None,
    resolve_names: bool = False,
) -> dict[str, Any]:
    """Compute Wireshark/tshark statistics (`io,phs`, `conv,tcp`, `endpoints,ip`, etc.)."""
    pcap_path = Path(pcap_file).expanduser()
    if not pcap_path.is_file():
        raise WiresharkError(f"Capture file not found: {pcap_path}")

    if stat_type not in SUPPORTED_STAT_TYPES:
        allowed = ", ".join(SUPPORTED_STAT_TYPES.keys())
        raise WiresharkError(f"Unsupported stat_type '{stat_type}'. Choose one of: {allowed}")

    tshark = find_executable("tshark.exe")
    z_arg = f"{stat_type},{display_filter}" if display_filter else stat_type
    args = [str(tshark)]
    if not resolve_names:
        args.append("-n")
    args.extend(["-r", str(pcap_path), "-q", "-z", z_arg])
    stdout, _ = await run_cli(args, timeout=30.0)
    return {
        "pcap_file": str(pcap_path.resolve()),
        "stat_type": stat_type,
        "stat_label": SUPPORTED_STAT_TYPES[stat_type],
        "display_filter": display_filter,
        "report": stdout.strip(),
    }


async def triage_pcap(
    pcap_file: str,
    display_filter: str | None = None,
    packet_limit: int = 20,
    resolve_names: bool = False,
) -> dict[str, Any]:
    """Run packet count, protocol hierarchy, TCP conversations, and packet preview concurrently."""
    pcap_path = Path(pcap_file).expanduser()
    if not pcap_path.is_file():
        raise WiresharkError(f"Capture file not found: {pcap_path}")

    total_packets, phs, conv_tcp, preview = await asyncio.gather(
        count_packets_in_file(pcap_path),
        protocol_stats(str(pcap_path), "io,phs", display_filter=display_filter, resolve_names=resolve_names),
        protocol_stats(str(pcap_path), "conv,tcp", display_filter=display_filter, resolve_names=resolve_names),
        read_packets(
            str(pcap_path),
            display_filter=display_filter,
            limit=packet_limit,
            offset=0,
            resolve_names=resolve_names,
        ),
    )

    return {
        "pcap_file": str(pcap_path.resolve()),
        "file_size_bytes": pcap_path.stat().st_size,
        "total_packets": total_packets,
        "display_filter": display_filter,
        "protocol_hierarchy": phs["report"],
        "tcp_conversations": conv_tcp["report"],
        "preview": preview,
    }
