"""
Windows Native Utilities for Zodiac PN532 Studio:
- Keyboard Wedge (Win32 SendInput Unicode keystroke injection — zero external deps)
- NFC Automation Action Executor (URL, App Launch, Lock PC, Type Macro, Command)
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
import webbrowser
from ctypes import wintypes
from typing import Any


# ============================================================
# Win32 SendInput Keyboard Wedge (Unicode-safe)
# ============================================================
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
VK_RETURN = 0x0D
VK_TAB = 0x09

ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]


def _send_inputs(inputs: list[INPUT]) -> int:
    arr = (INPUT * len(inputs))(*inputs)
    return ctypes.windll.user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))


def type_text_windows(text: str, suffix: str = "enter") -> None:
    """Type arbitrary text into the currently focused Windows application via SendInput."""
    events: list[INPUT] = []
    for ch in text:
        code = ord(ch)
        down = INPUT(type=INPUT_KEYBOARD)
        down.union.ki = KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)
        up = INPUT(type=INPUT_KEYBOARD)
        up.union.ki = KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        events.extend([down, up])

    vk = VK_RETURN if suffix == "enter" else VK_TAB if suffix == "tab" else 0
    if vk:
        down = INPUT(type=INPUT_KEYBOARD)
        down.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        up = INPUT(type=INPUT_KEYBOARD)
        up.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        events.extend([down, up])

    if events:
        _send_inputs(events)


def format_uid_for_wedge(card: dict[str, Any], fmt: str = "hex_upper") -> str:
    uid = str(card.get("uid", "")).upper()
    if fmt == "hex_lower":
        return uid.lower()
    if fmt == "hex_colon":
        return card.get("uid_formatted") or ":".join(uid[i : i + 2] for i in range(0, len(uid), 2))
    if fmt == "dec_be":
        return str(card.get("uid_dec") or (int(uid, 16) if uid else ""))
    if fmt == "dec_le":
        if card.get("uid_dec_le"):
            return str(card["uid_dec_le"])
        if uid:
            return str(int.from_bytes(bytes.fromhex(uid), "little"))
        return ""
    return uid


def execute_automation(rule: dict[str, Any], card: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute an NFC automation trigger action on Windows."""
    action = str(rule.get("action", "")).lower()
    target = str(rule.get("target", "")).strip()
    uid = (card or {}).get("uid", rule.get("uid", ""))
    target_expanded = target.replace("{UID}", uid)

    if action == "open_url":
        if not target_expanded:
            raise ValueError("URL cannot be empty")
        if not target_expanded.startswith(("http://", "https://", "mailto:")):
            target_expanded = "https://" + target_expanded
        webbrowser.open(target_expanded)
        return {"ok": True, "detail": f"Opened URL: {target_expanded}"}

    elif action == "launch_app":
        if not target_expanded:
            raise ValueError("Application path cannot be empty")
        os.startfile(target_expanded)  # type: ignore[attr-defined]
        return {"ok": True, "detail": f"Launched: {target_expanded}"}

    elif action == "lock_pc":
        ctypes.windll.user32.LockWorkStation()
        return {"ok": True, "detail": "Locked Windows workstation"}

    elif action == "type_macro":
        suffix = str(rule.get("suffix", "enter")).lower()
        time.sleep(0.05)
        type_text_windows(target_expanded, suffix=suffix)
        return {"ok": True, "detail": f"Typed macro ({len(target_expanded)} chars)"}

    elif action == "run_command":
        if not target_expanded:
            raise ValueError("Command cannot be empty")
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", target_expanded],
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        return {"ok": True, "detail": f"Started command: {target_expanded[:60]}"}

    else:
        raise ValueError(f"Unknown automation action: {action}")
