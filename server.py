"""
Zodiac NFC — Friendly Flipper-Style Desktop App Backend
Runs strictly on 127.0.0.1 and powers One-Click Auto-Read, Guided 3-Step Card Copy,
My Cards Wallet (with Flipper Zero .nfc import/export), and Easy Smart Tag Maker.
"""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from driver_manager import check_pl2303_driver_status, launch_elevated_driver_install
from flipper_nfc import export_flipper_nfc, parse_flipper_nfc
from ndef import (
    encode_ndef_text,
    encode_ndef_uri,
    encode_ndef_vcard,
    encode_ndef_wifi,
    mifare_dump_to_mfd,
    parse_type2_ndef,
)
from pn532 import (
    DEFAULT_MIFARE_KEYS,
    PN532,
    PN532Error,
    list_serial_ports,
)

# Support both normal Python execution and frozen PyInstaller .exe
if getattr(sys, "frozen", False):
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    APP_DIR = Path(sys.executable).resolve().parent
else:
    BUNDLE_DIR = Path(__file__).resolve().parent
    APP_DIR = BUNDLE_DIR

STATIC_DIR = BUNDLE_DIR / "static"
DATA_DIR = APP_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

VAULT_FILE = DATA_DIR / "vault.json"
KEYS_FILE = DATA_DIR / "keys.json"


def _load_json(path: Path, default: Any) -> Any:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def _save_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


class AppState:
    def __init__(self) -> None:
        self.reader = PN532()
        self.lock = threading.RLock()
        self.progress = {"active": False, "percent": 0, "message": ""}
        self.vault: list[dict[str, Any]] = _load_json(VAULT_FILE, [])
        self.keys: list[str] = _load_json(KEYS_FILE, list(DEFAULT_MIFARE_KEYS))

    def set_progress(self, active: bool, percent: int, message: str) -> None:
        self.progress = {"active": active, "percent": max(0, min(100, percent)), "message": message}

    def smart_auto_read(self, wait_seconds: float = 6.0) -> dict[str, Any]:
        """Flipper-style 1-button auto-read: detects ANY 13.56 MHz card and reads all readable data."""
        if not self.reader.is_connected:
            raise PN532Error("Reader is not connected. Plug in your Zodiac reader and click Reconnect.")

        self.set_progress(True, 8, "Waiting for card... Tap any card on the reader")
        try:
            deadline = time.monotonic() + max(0.5, wait_seconds)
            card = None
            while time.monotonic() < deadline:
                card = self.reader.scan_any(["A", "B", "F212"])
                if card:
                    break
                time.sleep(0.12)

            if not card:
                return {"found": False, "message": "No card detected. Hold a card flat on the reader and try again."}

            family = card.get("family", "unknown")
            uid = card.get("uid", "")
            matched = next((v for v in self.vault if v.get("uid") == uid), None)

            result: dict[str, Any] = {
                "found": True,
                "uid": uid,
                "uid_formatted": card.get("uid_formatted", uid),
                "card_type": card.get("card_type", "NFC Card"),
                "family": family,
                "protocol": card.get("protocol", ""),
                "atqa": card.get("atqa", ""),
                "sak": card.get("sak", ""),
                "memory_desc": card.get("memory_desc", ""),
                "saved_match": {"id": matched["id"], "label": matched["label"]} if matched else None,
                "suggested_category": "Access Key",
                "suggested_color": "blue",
                "summary": f"Detected {card.get('card_type', 'NFC Card')}",
                "can_copy": False,
                "copy_hint": "",
                "highlights": [],
                "dump": None,
                "ntag_dump": None,
                "ndef": None,
                "desfire": None,
                "felica": None,
            }

            # 1. MIFARE Classic (1K / 4K / Mini) -> auto-dump all sectors!
            if family in ("mifare_1k", "mifare_4k", "mifare_mini"):
                num_sec = card.get("sectors") or 16
                self.set_progress(True, 18, f"Found {card['card_type']} — reading {num_sec} sectors...")

                def on_prog(cur: int, tot: int, msg: str) -> None:
                    pct = 18 + int((cur / max(tot, 1)) * 78)
                    self.set_progress(True, pct, f"Reading {card['card_type']} ({cur}/{tot} sectors)...")

                dump = self.reader.mifare_dump_card(self.keys, num_sectors=num_sec, progress_cb=on_prog)
                auth_n = dump["authenticated_sectors"]
                result["dump"] = dump
                result["suggested_category"] = "Access Key"
                result["suggested_color"] = "blue"
                result["can_copy"] = auth_n > 0
                if auth_n == num_sec:
                    result["summary"] = f"Full read complete — all {num_sec} sectors unlocked and ready to save or copy!"
                elif auth_n > 0:
                    result["summary"] = f"Read {auth_n} of {num_sec} sectors ({num_sec - auth_n} encrypted with custom keys)."
                else:
                    result["summary"] = "Card ID read, but all sectors use custom encryption keys."
                result["copy_hint"] = "Copy onto a blank MIFARE Classic card (use a Magic UID card to clone the Card ID too)."
                result["highlights"] = [
                    {"k": "Sectors Read", "v": f"{auth_n} / {num_sec}"},
                    {"k": "Memory Blocks", "v": f"{dump['readable_blocks']} readable"},
                ]

            # 2. NTAG / Ultralight -> read all pages + parse NDEF!
            elif family == "ntag":
                self.set_progress(True, 35, f"Found {card['card_type']} — reading smart tag data...")
                ntag_res = self.reader.ntag_read_all()
                ndef = parse_type2_ndef(bytes.fromhex(ntag_res["raw_hex"]))
                result["ntag_dump"] = {
                    "total_pages": ntag_res["total_pages"],
                    "pages": ntag_res["pages"],
                    "raw_hex": ntag_res["raw_hex"],
                }
                result["ndef"] = ndef
                result["suggested_category"] = "Smart Tag"
                result["suggested_color"] = "emerald"
                result["can_copy"] = True
                result["copy_hint"] = "Copy all smart tag contents onto another blank NTAG213/215/216 tag."
                if ndef.get("found") and ndef.get("records"):
                    rec0 = ndef["records"][0]
                    result["summary"] = f"Smart Tag with {len(ndef['records'])} item(s): {rec0['kind']} — {rec0['decoded'][:60]}"
                    result["highlights"] = [
                        {"k": r["kind"], "v": r["decoded"]} for r in ndef["records"][:3]
                    ]
                else:
                    result["summary"] = f"Empty or custom {card['card_type']} tag ({ntag_res['total_pages']} pages read)."
                    result["highlights"] = [
                        {"k": "Tag Size", "v": card.get("memory_desc", f"{ntag_res['total_pages']} pages")},
                        {"k": "Status", "v": "Ready to write Wi-Fi, Website, or Contact"},
                    ]

            # 3. MIFARE DESFire
            elif family == "desfire":
                self.set_progress(True, 45, "Found MIFARE DESFire — reading card details...")
                result["suggested_category"] = "Access Key"
                result["suggested_color"] = "purple"
                try:
                    ver = self.reader.desfire_get_version()
                    apps = self.reader.desfire_list_apps()
                    result["desfire"] = {"version": ver, "apps": apps.get("applications", [])}
                    result["card_type"] = f"{ver['generation']} ({ver['storage']})"
                    result["summary"] = f"{ver['generation']} · {ver['storage']} · {len(apps.get('applications', []))} app(s)"
                    result["highlights"] = [
                        {"k": "Storage", "v": ver["storage"]},
                        {"k": "Applications", "v": str(len(apps.get("applications", [])))},
                        {"k": "Manufactured", "v": ver["production"]},
                    ]
                except Exception:
                    result["summary"] = "MIFARE DESFire secure smart card detected."

            # 4. Sony FeliCa (Transit / Suica / PASMO / Octopus)
            elif family == "felica":
                self.set_progress(True, 45, "Found FeliCa card — checking transit info...")
                result["suggested_category"] = "Transit Card"
                result["suggested_color"] = "amber"
                result["idm"] = card.get("idm", uid)
                result["pmm"] = card.get("pmm", "")
                try:
                    info = self.reader.felica_inspect(212)
                    suica = None
                    try:
                        suica = self.reader.felica_read_blocks("090F", 0, 5, 212)
                    except Exception:
                        pass
                    result["felica"] = {"info": info, "suica": suica}
                    if suica and suica.get("suica_history"):
                        latest = suica["suica_history"][0]
                        result["summary"] = f"Transit Card · Balance: ¥{latest['balance_yen']:,} (Last used {latest['date']})"
                        result["highlights"] = [
                            {"k": "Balance", "v": f"¥{latest['balance_yen']:,}"},
                            {"k": "Last Activity", "v": f"{latest['process']} ({latest['date']})"},
                        ]
                    else:
                        result["summary"] = f"Sony FeliCa card detected (IDm {uid})."
                except Exception:
                    result["summary"] = f"Sony FeliCa card detected (IDm {uid})."

            else:
                result["suggested_category"] = "Other Card"
                result["suggested_color"] = "slate"
                result["summary"] = f"{card.get('card_type', 'NFC Card')} detected (Card ID read)."

            self.set_progress(True, 100, "Done!")
            return result
        finally:
            self.set_progress(False, 0, "")

    def check_target_card(self, source_family: str) -> dict[str, Any]:
        """Step 2 of Copy Wizard: scan blank/target card and explain compatibility in plain English."""
        if not self.reader.is_connected:
            raise PN532Error("Reader is not connected.")

        card = self.reader.scan_iso14443a(timeout=1.2)
        if not card:
            return {"found": False, "message": "No blank card detected yet. Place your blank card on the reader."}

        t_fam = card.get("family", "unknown")
        is_src_mifare = source_family in ("mifare_1k", "mifare_4k", "mifare_mini")
        is_tgt_mifare = t_fam in ("mifare_1k", "mifare_4k", "mifare_mini")

        if is_src_mifare and is_tgt_mifare:
            gen1a = False
            try:
                g = self.reader.detect_magic_gen1a()
                gen1a = bool(g.get("is_gen1a"))
            except Exception:
                gen1a = False

            if gen1a:
                return {
                    "found": True,
                    "compatible": True,
                    "card": card,
                    "is_gen1a": True,
                    "copy_mode": "mifare_gen1a",
                    "headline": "Magic Gen1A Blank Detected — Full Clone Supported!",
                    "detail": "This blank card allows copying BOTH the card data AND the original Card ID (UID).",
                }
            return {
                "found": True,
                "compatible": True,
                "card": card,
                "is_gen1a": False,
                "copy_mode": "mifare_standard",
                "headline": f"Compatible {card['card_type']} Blank Detected",
                "detail": "All card data will be copied. If this is a Gen2 (CUID) Magic blank, check 'Copy Card ID (UID)' below.",
            }

        if source_family == "ntag" and t_fam == "ntag":
            return {
                "found": True,
                "compatible": True,
                "card": card,
                "is_gen1a": False,
                "copy_mode": "ntag",
                "headline": f"Compatible {card['card_type']} Smart Tag Detected!",
                "detail": "Ready to copy all smart tag contents (Wi-Fi, URL, Contact, or user data) onto this tag.",
            }

        return {
            "found": True,
            "compatible": False,
            "card": card,
            "is_gen1a": False,
            "copy_mode": "mismatch",
            "headline": "Card Type Mismatch",
            "detail": f"Your blank card is '{card['card_type']}', which doesn't match the source card type.",
        }

    def smart_copy(
        self,
        source: dict[str, Any],
        copy_uid: bool = False,
        copy_keys: bool = True,
        gen1a_mode: bool = False,
    ) -> dict[str, Any]:
        """Step 3 of Copy Wizard: execute verified copy for MIFARE Classic or NTAG."""
        if not self.reader.is_connected:
            raise PN532Error("Reader is not connected.")

        family = source.get("family", "")
        if source.get("dump") and source["dump"].get("sectors"):
            dump = source["dump"]
            total_sec = len(dump["sectors"])
            self.set_progress(True, 5, "Starting card copy...")
            try:
                def on_prog(cur: int, tot: int, msg: str) -> None:
                    pct = 5 + int((cur / max(tot, 1)) * 92)
                    self.set_progress(True, pct, f"Copying sector {cur} of {tot}...")

                res = self.reader.mifare_restore_dump(
                    dump=dump,
                    target_keys_hex=self.keys,
                    write_trailers=copy_keys,
                    write_block0=copy_uid,
                    gen1a_mode=gen1a_mode,
                    progress_cb=on_prog,
                )
                self.set_progress(True, 100, "Copy Complete!")
                return {
                    "ok": res["written"] > 0 and res["failed"] == 0,
                    "partial": res["written"] > 0 and res["failed"] > 0,
                    "summary": f"Copied {res['written']} blocks successfully"
                    + (f" ({res['failed']} could not be written)" if res["failed"] else "!"),
                    "details": res,
                }
            finally:
                self.set_progress(False, 0, "")

        if source.get("ntag_dump") and source["ntag_dump"].get("raw_hex"):
            raw = bytes.fromhex(source["ntag_dump"]["raw_hex"])
            user_data = raw[16:]  # Pages 4+
            # Trim trailing empty zero pages to keep write fast & safe
            trimmed = user_data.rstrip(b"\x00")
            if not trimmed:
                trimmed = b"\x00\x00\x00\x00"
            self.set_progress(True, 40, "Writing smart tag pages...")
            try:
                res = self.reader.ntag_write_user_bytes(trimmed, start_page=4)
                self.set_progress(True, 100, "Tag Copy Complete!")
                return {
                    "ok": True,
                    "partial": False,
                    "summary": f"Copied {res['bytes_written']} bytes ({res['pages_written']} pages) to {res['card_type']}!",
                    "details": res,
                }
            finally:
                self.set_progress(False, 0, "")

        raise PN532Error(f"This card ({family or 'unknown'}) doesn't have copyable memory data.")


APP = AppState()


class FriendlyHandler(BaseHTTPRequestHandler):
    server_version = "ZodiacNFC/3.0"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        else:
            rel_path = rel_path.lstrip("/")
        target = (STATIC_DIR / rel_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        ctype, _ = mimetypes.guess_type(str(target))
        self._send_bytes(target.read_bytes(), ctype or "application/octet-stream")

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/api/ports":
                self._send_json({"ports": list_serial_ports()})
            elif path == "/api/status":
                self._send_json({
                    "connected": APP.reader.is_connected,
                    "port": APP.reader.port,
                    "firmware": APP.reader.firmware,
                    "progress": APP.progress,
                    "driver": check_pl2303_driver_status(),
                })
            elif path == "/api/driver/status":
                self._send_json(check_pl2303_driver_status())
            elif path == "/api/progress":
                self._send_json(APP.progress)
            elif path == "/api/vault":
                with APP.lock:
                    self._send_json({"items": APP.vault})
            else:
                self._serve_static(path)
        except Exception as e:
            self._send_json({"error": str(e)}, status=500)

    def do_DELETE(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            if path.startswith("/api/vault/"):
                item_id = path.split("/api/vault/", 1)[1]
                with APP.lock:
                    APP.vault = [v for v in APP.vault if v.get("id") != item_id]
                    _save_json(VAULT_FILE, APP.vault)
                self._send_json({"ok": True})
            else:
                self._send_json({"error": "Not found"}, status=404)
        except Exception as e:
            self._send_json({"error": str(e)}, status=500)

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            body = self._read_json()

            if path == "/api/connect":
                port = body.get("port", "")
                if not port:
                    ports = list_serial_ports()
                    if not ports:
                        raise PN532Error("No Zodiac reader found. Check the USB cable and try again.")
                    port = ports[0]["device"]
                fw = APP.reader.connect(port, 115200)
                self._send_json({"ok": True, "port": port, "firmware": fw})

            elif path == "/api/disconnect":
                APP.reader.disconnect()
                self._send_json({"ok": True})

            elif path == "/api/health":
                res = APP.reader.run_diagnostics()
                all_ok = all(v.get("pass") for v in res.values())
                self._send_json({"ok": all_ok, "results": res})

            elif path == "/api/driver/install":
                APP.reader.disconnect()
                res = launch_elevated_driver_install(DATA_DIR)
                # Try auto-reconnecting right after driver installs
                if res.get("ok") and not res.get("pending"):
                    time.sleep(1.0)
                    for p in list_serial_ports():
                        if p["is_pl2303"]:
                            try:
                                fw = APP.reader.connect(p["device"], 115200)
                                res["reconnected"] = True
                                res["port"] = p["device"]
                                res["firmware"] = fw
                                break
                            except Exception:
                                pass
                self._send_json(res)

            elif path == "/api/smart/read":
                wait_s = float(body.get("wait_seconds", 6.0))
                res = APP.smart_auto_read(wait_seconds=wait_s)
                self._send_json(res)

            elif path == "/api/smart/check-target":
                res = APP.check_target_card(str(body.get("source_family", "")))
                self._send_json(res)

            elif path == "/api/smart/copy":
                res = APP.smart_copy(
                    source=body.get("source", {}),
                    copy_uid=bool(body.get("copy_uid", False)),
                    copy_keys=bool(body.get("copy_keys", True)),
                    gen1a_mode=bool(body.get("gen1a_mode", False)),
                )
                self._send_json(res)

            elif path == "/api/smart/write-tag":
                kind = str(body.get("kind", "wifi")).lower()
                if kind == "wifi":
                    ssid = str(body.get("ssid", "")).strip()
                    if not ssid:
                        raise ValueError("Please enter a Wi-Fi network name (SSID).")
                    tlv = encode_ndef_wifi(ssid, str(body.get("password", "")), str(body.get("auth", "WPA2")))
                elif kind == "uri":
                    uri = str(body.get("uri", "")).strip()
                    if not uri:
                        raise ValueError("Please enter a website URL or link.")
                    if "://" not in uri and not uri.startswith(("tel:", "mailto:")):
                        uri = "https://" + uri
                    tlv = encode_ndef_uri(uri)
                elif kind == "vcard":
                    name = str(body.get("name", "")).strip()
                    if not name:
                        raise ValueError("Please enter a contact name.")
                    tlv = encode_ndef_vcard(
                        name,
                        str(body.get("phone", "")).strip(),
                        str(body.get("email", "")).strip(),
                        str(body.get("org", "")).strip(),
                    )
                elif kind == "text":
                    txt = str(body.get("text", "")).strip()
                    if not txt:
                        raise ValueError("Please enter a message to write.")
                    tlv = encode_ndef_text(txt, "en")
                else:
                    raise ValueError(f"Unsupported smart tag type: {kind}")

                # Wait briefly for user to tap a tag if not already resting on reader
                APP.set_progress(True, 30, "Tap your blank NFC tag on the reader...")
                try:
                    deadline = time.monotonic() + 5.0
                    found = None
                    while time.monotonic() < deadline:
                        found = APP.reader.scan_iso14443a(timeout=0.35)
                        if found:
                            break
                        time.sleep(0.1)
                    if not found:
                        raise PN532Error("No blank NFC tag detected. Hold a tag flat on the reader and try again.")
                    APP.set_progress(True, 75, "Writing smart tag...")
                    res = APP.reader.ntag_write_user_bytes(tlv)
                    APP.set_progress(True, 100, "Done!")
                    self._send_json({"ok": True, "result": res})
                finally:
                    APP.set_progress(False, 0, "")

            elif path == "/api/vault":
                with APP.lock:
                    item_id = body.get("id") or uuid.uuid4().hex[:10]
                    existing = next((v for v in APP.vault if v.get("id") == item_id), None)
                    item = {
                        **(existing or {}),
                        "id": item_id,
                        "label": str(body.get("label", "My Card")).strip() or "My Card",
                        "category": str(body.get("category", "Access Key")),
                        "color": str(body.get("color", "blue")),
                        "notes": str(body.get("notes", "")),
                        "uid": str(body.get("uid", (existing or {}).get("uid", ""))).upper(),
                        "uid_formatted": str(body.get("uid_formatted", (existing or {}).get("uid_formatted", ""))),
                        "card_type": str(body.get("card_type", (existing or {}).get("card_type", "NFC Card"))),
                        "family": str(body.get("family", (existing or {}).get("family", "unknown"))),
                        "protocol": str(body.get("protocol", (existing or {}).get("protocol", ""))),
                        "atqa": str(body.get("atqa", (existing or {}).get("atqa", ""))),
                        "sak": str(body.get("sak", (existing or {}).get("sak", ""))),
                        "summary": str(body.get("summary", (existing or {}).get("summary", ""))),
                        "can_copy": bool(body.get("can_copy", (existing or {}).get("can_copy", False))),
                        "dump": body.get("dump", (existing or {}).get("dump")),
                        "ntag_dump": body.get("ntag_dump", (existing or {}).get("ntag_dump")),
                        "ndef": body.get("ndef", (existing or {}).get("ndef")),
                        "saved_at": time.strftime("%b %d, %Y · %I:%M %p"),
                    }
                    APP.vault = [v for v in APP.vault if v.get("id") != item_id]
                    APP.vault.insert(0, item)
                    _save_json(VAULT_FILE, APP.vault)
                self._send_json({"ok": True, "item": item})

            elif path == "/api/flipper/export":
                card_item = body.get("card", {})
                nfc_text = export_flipper_nfc(card_item)
                safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(card_item.get("label") or card_item.get("uid") or "card"))
                self._send_bytes(nfc_text.encode("utf-8"), "text/plain; charset=utf-8", f"{safe_name}.nfc")

            elif path == "/api/flipper/export-mfd":
                card_item = body.get("card", {})
                mfd = mifare_dump_to_mfd(card_item.get("dump") or {})
                safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(card_item.get("label") or card_item.get("uid") or "card"))
                self._send_bytes(mfd, "application/octet-stream", f"{safe_name}.mfd")

            elif path == "/api/flipper/import":
                filename = str(body.get("filename", "Imported.nfc"))
                kind = str(body.get("kind", "nfc")).lower()
                if kind == "nfc":
                    parsed = parse_flipper_nfc(str(body.get("content", "")), filename=filename)
                elif kind == "mfd":
                    raw = base64.b64decode(str(body.get("content_b64", "")))
                    num_sec = 40 if len(raw) >= 4096 else 16
                    sectors = []
                    off = 0
                    for s in range(num_sec):
                        b_cnt = 4 if s < 32 else 16
                        first = s * 4 if s < 32 else 128 + (s - 32) * 16
                        blks = []
                        for i in range(b_cnt):
                            sl = raw[off : off + 16]
                            off += 16
                            hx = sl.hex().upper().ljust(32, "0")
                            asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in sl)
                            blks.append({
                                "block": first + i,
                                "is_manufacturer": (first + i) == 0,
                                "is_trailer": i == b_cnt - 1,
                                "readable": True,
                                "hex": hx,
                                "ascii": asc,
                            })
                        tr = blks[-1]["hex"]
                        sectors.append({
                            "sector": s,
                            "authenticated": True,
                            "key_a": tr[0:12],
                            "key_b": tr[20:32],
                            "blocks": blks,
                        })
                    uid = sectors[0]["blocks"][0]["hex"][0:8]
                    uid_fmt = ":".join(uid[i : i + 2] for i in range(0, len(uid), 2))
                    parsed = {
                        "label": filename.rsplit(".", 1)[0],
                        "category": "Access Key",
                        "color": "blue",
                        "uid": uid,
                        "uid_formatted": uid_fmt,
                        "card_type": f"MIFARE Classic {'4K' if num_sec == 40 else '1K'}",
                        "family": "mifare_4k" if num_sec == 40 else "mifare_1k",
                        "summary": f"Imported {len(raw)}-byte backup ({num_sec} sectors)",
                        "can_copy": True,
                        "dump": {
                            "card": {"uid": uid, "uid_formatted": uid_fmt},
                            "num_sectors": num_sec,
                            "authenticated_sectors": num_sec,
                            "readable_blocks": 256 if num_sec == 40 else 64,
                            "sectors": sectors,
                        },
                    }
                else:
                    raise ValueError("Unsupported file format (use Flipper .nfc or .mfd)")

                # Save imported card straight into My Cards Wallet
                with APP.lock:
                    parsed["id"] = uuid.uuid4().hex[:10]
                    parsed["can_copy"] = bool(parsed.get("dump") or parsed.get("ntag_dump"))
                    parsed["saved_at"] = time.strftime("%b %d, %Y · %I:%M %p")
                    if not parsed.get("summary"):
                        parsed["summary"] = f"Imported from {filename}"
                    APP.vault.insert(0, parsed)
                    _save_json(VAULT_FILE, APP.vault)
                self._send_json({"ok": True, "item": parsed})

            else:
                self._send_json({"error": "Unknown endpoint"}, status=404)

        except PN532Error as e:
            self._send_json({"error": str(e)}, status=400)
        except ValueError as e:
            self._send_json({"error": str(e)}, status=400)
        except Exception as e:
            self._send_json({"error": str(e)}, status=500)


def open_app_window(url: str) -> None:
    edge_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for edge in edge_candidates:
        if os.path.exists(edge):
            try:
                subprocess.Popen([edge, f"--app={url}", "--window-size=1120,760"])
                return
            except Exception:
                pass
    webbrowser.open(url)


def main() -> None:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    host = "127.0.0.1"
    port = int(os.environ.get("ZODIAC_PORT", "8765"))
    no_browser = "--no-browser" in sys.argv
    url = f"http://{host}:{port}"

    try:
        httpd = ThreadingHTTPServer((host, port), FriendlyHandler)
    except OSError:
        if not no_browser:
            open_app_window(url)
        return

    # Auto-connect to Zodiac PL2303 reader
    for p in list_serial_ports():
        if p["is_pl2303"]:
            try:
                APP.reader.connect(p["device"], 115200)
                break
            except Exception:
                pass

    if not no_browser:
        threading.Timer(0.35, open_app_window, args=(url,)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        APP.reader.disconnect()
        httpd.server_close()


if __name__ == "__main__":
    main()
