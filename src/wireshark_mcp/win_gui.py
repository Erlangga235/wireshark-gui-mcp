"""Windows GUI automation and screenshot helpers for Wireshark.exe."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from PIL import Image, ImageGrab

from .tshark import WiresharkError, find_executable, get_artifacts_dir

# Ensure high-DPI coordinates match physical screen pixels.
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)

try:
    # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
    _user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        _user32.SetProcessDPIAware()
    except Exception:
        pass

SW_RESTORE = 9
SW_MAXIMIZE = 3
GW_OWNER = 4
WM_CLOSE = 0x0010
DWMWA_EXTENDED_FRAME_BOUNDS = 9
PW_RENDERFULLCONTENT = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
DIB_RGB_COLORS = 0
BI_RGB = 0


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


def _get_process_image_basename(pid: int) -> str:
    """Return lowercase executable basename for a PID, or empty string if inaccessible."""
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_len.value)
        if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
            return Path(buf.value).name.lower()
        return ""
    finally:
        _kernel32.CloseHandle(handle)


def _get_window_title(hwnd: int) -> str:
    length = _user32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    _user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def _get_window_class(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    _user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def _get_window_rect(hwnd: int) -> tuple[int, int, int, int]:
    """Return (left, top, right, bottom) using DWM extended bounds if available."""
    rect = wintypes.RECT()
    hr = _dwmapi.DwmGetWindowAttribute(
        wintypes.HWND(hwnd),
        wintypes.DWORD(DWMWA_EXTENDED_FRAME_BOUNDS),
        ctypes.byref(rect),
        ctypes.sizeof(rect),
    )
    if hr != 0:
        _user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rect))
    return (rect.left, rect.top, rect.right, rect.bottom)


def find_wireshark_windows(include_hidden: bool = False) -> list[dict[str, Any]]:
    """Enumerate top-level Wireshark.exe GUI windows."""
    windows: list[dict[str, Any]] = []
    enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd: int, _lparam: int) -> bool:
        is_visible = bool(_user32.IsWindowVisible(hwnd))
        if not include_hidden and not is_visible:
            return True
        # Skip owned tool/popup windows.
        if _user32.GetWindow(hwnd, GW_OWNER):
            return True

        pid = wintypes.DWORD(0)
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if _get_process_image_basename(pid.value) != "wireshark.exe":
            return True

        title = _get_window_title(hwnd)
        if not title:
            return True

        left, top, right, bottom = _get_window_rect(hwnd)
        width = max(0, right - left)
        height = max(0, bottom - top)
        if width < 100 or height < 100:
            return True

        windows.append(
            {
                "hwnd": int(hwnd),
                "pid": int(pid.value),
                "title": title,
                "class_name": _get_window_class(hwnd),
                "rect": {"left": left, "top": top, "right": right, "bottom": bottom},
                "width": width,
                "height": height,
                "is_minimized": bool(_user32.IsIconic(hwnd)),
                "is_visible": is_visible,
            }
        )
        return True

    _user32.EnumWindows(enum_proc_type(_callback), 0)
    return windows


def open_wireshark_gui(
    pcap_file: str | None = None,
    display_filter: str | None = None,
    packet_number: int | None = None,
    jump_filter: str | None = None,
    interface: str | None = None,
    capture_filter: str | None = None,
    auto_start: bool = False,
    maximize: bool = False,
    fullscreen: bool = False,
    wait_seconds: float = 12.0,
) -> dict[str, Any]:
    """Launch Wireshark.exe in the Windows desktop session and wait for its GUI window."""
    wireshark_exe = find_executable("Wireshark.exe")
    args: list[str] = [str(wireshark_exe)]

    if pcap_file:
        pcap_path = Path(pcap_file).expanduser()
        if not pcap_path.is_file():
            raise WiresharkError(f"Capture file not found: {pcap_path}")
        args.extend(["-r", str(pcap_path.resolve())])
    if display_filter:
        args.extend(["-Y", display_filter])
    if packet_number is not None:
        args.extend(["-g", str(packet_number)])
    if jump_filter:
        args.extend(["-J", jump_filter])
    if interface:
        args.extend(["-i", interface])
    if capture_filter:
        args.extend(["-f", capture_filter])
    if auto_start:
        args.append("-k")
    if fullscreen:
        args.append("--fullscreen")

    proc = subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    deadline = time.monotonic() + wait_seconds
    matched_window: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        for win in find_wireshark_windows():
            if win["pid"] == proc.pid:
                matched_window = win
                break
        if matched_window is not None:
            break
        if proc.poll() is not None:
            raise WiresharkError(
                f"Wireshark.exe exited immediately with code {proc.returncode}."
            )
        time.sleep(0.25)

    if matched_window is None:
        raise WiresharkError(
            f"Launched Wireshark.exe (PID {proc.pid}) but no GUI window appeared within {wait_seconds}s."
        )

    hwnd = matched_window["hwnd"]
    if pcap_file:
        # Wireshark initially shows "The Wireshark Network Analyzer" while loading
        # dissectors/preferences, then updates the title to the capture filename.
        expected_name = Path(pcap_file).name.lower()
        while time.monotonic() < deadline:
            current = next((w for w in find_wireshark_windows() if w["hwnd"] == hwnd), None)
            if current:
                title_lower = current["title"].lower()
                if expected_name in title_lower or (
                    title_lower != "the wireshark network analyzer" and "wireshark" in title_lower
                ):
                    break
            time.sleep(0.25)

    if maximize and not fullscreen:
        _user32.ShowWindow(wintypes.HWND(hwnd), SW_MAXIMIZE)
    # Allow Qt widgets and packet table to finish painting after load/maximize.
    time.sleep(1.5)

    refreshed = next(
        (w for w in find_wireshark_windows() if w["hwnd"] == hwnd),
        matched_window,
    )
    return {
        "pid": proc.pid,
        "hwnd": refreshed["hwnd"],
        "title": refreshed["title"],
        "width": refreshed["width"],
        "height": refreshed["height"],
        "rect": refreshed["rect"],
        "args": args[1:],
    }


def _select_target_window(
    hwnd: int | None = None,
    pid: int | None = None,
    title_contains: str | None = None,
) -> dict[str, Any]:
    """Find the target Wireshark GUI window from explicit criteria or fallback."""
    windows = find_wireshark_windows()
    if not windows:
        raise WiresharkError(
            "No open Wireshark GUI window was found. Open one first with wireshark_open_gui."
        )

    if hwnd is not None:
        for win in windows:
            if win["hwnd"] == hwnd:
                return win
        raise WiresharkError(f"No Wireshark GUI window found with HWND {hwnd}.")

    if pid is not None:
        pid_windows = [w for w in windows if w["pid"] == pid]
        if pid_windows:
            return max(pid_windows, key=lambda w: w["width"] * w["height"])
        raise WiresharkError(f"No Wireshark GUI window found for PID {pid}.")

    if title_contains:
        needle = title_contains.lower()
        title_windows = [w for w in windows if needle in w["title"].lower()]
        if title_windows:
            return max(title_windows, key=lambda w: w["width"] * w["height"])
        raise WiresharkError(
            f"No Wireshark GUI window title contains '{title_contains}'."
        )

    return max(windows, key=lambda w: w["width"] * w["height"])


def _capture_via_printwindow(hwnd: int, width: int, height: int) -> Image.Image | None:
    """Render a window offscreen using Win32 PrintWindow (PW_RENDERFULLCONTENT)."""
    hwnd_dc = _user32.GetWindowDC(wintypes.HWND(hwnd))
    if not hwnd_dc:
        return None
    mem_dc = _gdi32.CreateCompatibleDC(hwnd_dc)
    bitmap = _gdi32.CreateCompatibleBitmap(hwnd_dc, width, height)
    if not mem_dc or not bitmap:
        if bitmap:
            _gdi32.DeleteObject(bitmap)
        if mem_dc:
            _gdi32.DeleteDC(mem_dc)
        _user32.ReleaseDC(wintypes.HWND(hwnd), hwnd_dc)
        return None

    old_obj = _gdi32.SelectObject(mem_dc, bitmap)
    try:
        ok = _user32.PrintWindow(wintypes.HWND(hwnd), mem_dc, PW_RENDERFULLCONTENT)
        if not ok:
            ok = _user32.PrintWindow(wintypes.HWND(hwnd), mem_dc, 0)
        if not ok:
            return None

        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        bmi.bmiHeader.biHeight = -height  # Top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        buf_size = width * height * 4
        pixel_buf = (ctypes.c_ubyte * buf_size)()
        lines = _gdi32.GetDIBits(
            mem_dc,
            bitmap,
            0,
            height,
            pixel_buf,
            ctypes.byref(bmi),
            DIB_RGB_COLORS,
        )
        if lines == 0:
            return None

        img = Image.frombuffer("RGBA", (width, height), bytes(pixel_buf), "raw", "BGRA", 0, 1)
        return img.convert("RGB")
    finally:
        _gdi32.SelectObject(mem_dc, old_obj)
        _gdi32.DeleteObject(bitmap)
        _gdi32.DeleteDC(mem_dc)
        _user32.ReleaseDC(wintypes.HWND(hwnd), hwnd_dc)


def _is_blank_image(img: Image.Image) -> bool:
    """Detect solid-color/blank capture buffers where PrintWindow failed to paint."""
    extrema = img.getextrema()
    return all(lo == hi for lo, hi in extrema)


def capture_wireshark_screenshot(
    output_file: str | None = None,
    hwnd: int | None = None,
    pid: int | None = None,
    title_contains: str | None = None,
    bring_to_front: bool = True,
    restore_if_minimized: bool = True,
    settle_ms: int = 350,
) -> dict[str, Any]:
    """Capture a PNG screenshot of a Wireshark GUI window."""
    target = _select_target_window(hwnd=hwnd, pid=pid, title_contains=title_contains)
    target_hwnd = target["hwnd"]

    if restore_if_minimized and target["is_minimized"]:
        _user32.ShowWindow(wintypes.HWND(target_hwnd), SW_RESTORE)
        time.sleep(0.4)

    if bring_to_front:
        try:
            _user32.AllowSetForegroundWindow(-1)
            _user32.BringWindowToTop(wintypes.HWND(target_hwnd))
            _user32.SetForegroundWindow(wintypes.HWND(target_hwnd))
        except Exception:
            pass
        if settle_ms > 0:
            time.sleep(settle_ms / 1000.0)

    left, top, right, bottom = _get_window_rect(target_hwnd)
    width = max(1, right - left)
    height = max(1, bottom - top)

    method = "printwindow"
    img = _capture_via_printwindow(target_hwnd, width, height)
    if img is None or _is_blank_image(img):
        method = "screen_bbox"
        img = ImageGrab.grab(bbox=(left, top, right, bottom), all_screens=True).convert("RGB")

    if output_file:
        out_path = Path(output_file).expanduser()
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = get_artifacts_dir("screenshots") / f"wireshark_{stamp}.png"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")

    return {
        "output_file": str(out_path.resolve()),
        "width": img.width,
        "height": img.height,
        "hwnd": target_hwnd,
        "pid": target["pid"],
        "title": _get_window_title(target_hwnd) or target["title"],
        "capture_method": method,
    }


def close_wireshark_gui(
    pid: int | None = None,
    hwnd: int | None = None,
    close_all: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Close one or all open Wireshark GUI windows."""
    windows = find_wireshark_windows()
    if not windows:
        return {"closed": [], "count": 0, "message": "No open Wireshark GUI windows found."}

    if close_all:
        targets = windows
    elif hwnd is not None:
        targets = [w for w in windows if w["hwnd"] == hwnd]
    elif pid is not None:
        targets = [w for w in windows if w["pid"] == pid]
    else:
        targets = [windows[0]]

    if not targets:
        raise WiresharkError("No matching Wireshark GUI window found to close.")

    closed: list[dict[str, Any]] = []
    seen_pids: set[int] = set()
    for win in targets:
        _user32.PostMessageW(wintypes.HWND(win["hwnd"]), WM_CLOSE, 0, 0)
        seen_pids.add(win["pid"])
        closed.append({"hwnd": win["hwnd"], "pid": win["pid"], "title": win["title"]})

    # Wait briefly for graceful close; force terminate if requested and still alive.
    time.sleep(1.0)
    if force:
        still_open_pids = {w["pid"] for w in find_wireshark_windows()} & seen_pids
        for target_pid in still_open_pids:
            subprocess.run(
                ["taskkill", "/PID", str(target_pid), "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    return {"closed": closed, "count": len(closed)}
