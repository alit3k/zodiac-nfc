"""
Pure-Python NDEF Parser/Encoder (Type 2 Tag TLV) and Dump Conversion/Diff Utilities.
Zero external dependencies.
"""

from __future__ import annotations

import struct
from typing import Any


# NFC Forum URI Record Type Definition (RTD) Identifier Codes
URI_PREFIXES = [
    "",
    "http://www.",
    "https://www.",
    "http://",
    "https://",
    "tel:",
    "mailto:",
    "ftp://anonymous:anonymous@",
    "ftp://ftp.",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "ftp://",
    "dav://",
    "news:",
    "telnet://",
    "imap:",
    "rtsp://",
    "urn:",
    "pop:",
    "sip:",
    "sips:",
    "tftp:",
    "btspp://",
    "btl2cap://",
    "btgoep://",
    "tcpobex://",
    "irdaobex://",
    "file://",
    "urn:epc:id:",
    "urn:epc:tag:",
    "urn:epc:pat:",
    "urn:epc:raw:",
    "urn:epc:",
    "urn:nfc:",
]


def _encode_record(tnf: int, rec_type: bytes, payload: bytes, mb: bool = True, me: bool = True) -> bytes:
    sr = len(payload) < 256
    flags = (0x80 if mb else 0) | (0x40 if me else 0) | (0x10 if sr else 0) | (tnf & 0x07)
    out = bytearray([flags, len(rec_type)])
    if sr:
        out.append(len(payload))
    else:
        out.extend(struct.pack(">I", len(payload)))
    out.extend(rec_type)
    out.extend(payload)
    return bytes(out)


def wrap_ndef_tlv(ndef_message: bytes) -> bytes:
    """Wrap raw NDEF message bytes in Type 2 Tag TLV (0x03 <len> <msg> 0xFE)."""
    out = bytearray([0x03])
    n = len(ndef_message)
    if n < 0xFF:
        out.append(n)
    else:
        out.append(0xFF)
        out.extend(struct.pack(">H", n))
    out.extend(ndef_message)
    out.append(0xFE)  # Terminator TLV
    return bytes(out)


def encode_ndef_uri(uri: str) -> bytes:
    prefix_code = 0x00
    body = uri
    # Pick longest matching prefix
    best_len = 0
    for idx, pref in enumerate(URI_PREFIXES):
        if idx > 0 and uri.startswith(pref) and len(pref) > best_len:
            prefix_code = idx
            best_len = len(pref)
            body = uri[len(pref) :]
    payload = bytes([prefix_code]) + body.encode("utf-8")
    return wrap_ndef_tlv(_encode_record(0x01, b"U", payload))


def encode_ndef_text(text: str, lang: str = "en") -> bytes:
    lang_bytes = lang.encode("ascii", errors="ignore")[:63]
    status = len(lang_bytes) & 0x3F  # UTF-8
    payload = bytes([status]) + lang_bytes + text.encode("utf-8")
    return wrap_ndef_tlv(_encode_record(0x01, b"T", payload))


def encode_ndef_wifi(ssid: str, password: str, auth: str = "WPA2") -> bytes:
    """Encode NFC Forum Wi-Fi Simple Configuration (application/vnd.wfa.wsc)."""
    auth_map = {"OPEN": 0x0001, "WPA": 0x0002, "WPA2": 0x0020}
    enc_map = {"OPEN": 0x0001, "WPA": 0x0004, "WPA2": 0x0008}
    auth_val = auth_map.get(auth.upper(), 0x0020)
    enc_val = enc_map.get(auth.upper(), 0x0008)

    def attr(attr_id: int, val: bytes) -> bytes:
        return struct.pack(">HH", attr_id, len(val)) + val

    cred = bytearray()
    cred.extend(attr(0x1026, b"\x01"))  # Network Index
    cred.extend(attr(0x1045, ssid.encode("utf-8")))  # SSID
    cred.extend(attr(0x1003, struct.pack(">H", auth_val)))  # Auth Type
    cred.extend(attr(0x100F, struct.pack(">H", enc_val)))  # Encryption Type
    cred.extend(attr(0x1027, password.encode("utf-8")))  # Network Key
    cred.extend(attr(0x1020, b"\xFF\xFF\xFF\xFF\xFF\xFF"))  # MAC Address

    payload = attr(0x100E, bytes(cred))  # Credential wrapper
    return wrap_ndef_tlv(_encode_record(0x02, b"application/vnd.wfa.wsc", payload))


def encode_ndef_vcard(name: str, phone: str = "", email: str = "", org: str = "") -> bytes:
    lines = ["BEGIN:VCARD", "VERSION:3.0", f"FN:{name}"]
    if org:
        lines.append(f"ORG:{org}")
    if phone:
        lines.append(f"TEL:{phone}")
    if email:
        lines.append(f"EMAIL:{email}")
    lines.append("END:VCARD")
    payload = "\r\n".join(lines).encode("utf-8")
    return wrap_ndef_tlv(_encode_record(0x02, b"text/vcard", payload))


def encode_ndef_mime(mime_type: str, content: str) -> bytes:
    return wrap_ndef_tlv(_encode_record(0x02, mime_type.encode("ascii"), content.encode("utf-8")))


def parse_type2_ndef(raw_tag_bytes: bytes) -> dict[str, Any]:
    """Extract and parse NDEF records from a Type 2 tag dump (user memory starts at byte 16 / page 4)."""
    if len(raw_tag_bytes) < 16:
        return {"found": False, "records": [], "note": "Tag dump too short"}

    cc = raw_tag_bytes[12:16]
    user = raw_tag_bytes[16:]
    i = 0
    ndef_bytes: bytes | None = None

    while i < len(user):
        tlv_type = user[i]
        i += 1
        if tlv_type == 0x00:  # NULL TLV
            continue
        if tlv_type == 0xFE:  # Terminator TLV
            break
        if i >= len(user):
            break
        length = user[i]
        i += 1
        if length == 0xFF:
            if i + 2 > len(user):
                break
            length = (user[i] << 8) | user[i + 1]
            i += 2
        val = user[i : i + length]
        i += length
        if tlv_type == 0x03:  # NDEF Message TLV
            ndef_bytes = val
            break

    if ndef_bytes is None:
        return {
            "found": False,
            "cc": cc.hex().upper(),
            "records": [],
            "note": "No NDEF TLV (0x03) found in user memory",
        }

    records = parse_ndef_message(ndef_bytes)
    return {
        "found": True,
        "cc": cc.hex().upper(),
        "raw_ndef_hex": ndef_bytes.hex().upper(),
        "records": records,
    }


def parse_ndef_message(data: bytes) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    idx = 0
    while idx < len(data):
        header = data[idx]
        idx += 1
        me = bool(header & 0x40)
        sr = bool(header & 0x10)
        il = bool(header & 0x08)
        tnf = header & 0x07

        if idx >= len(data):
            break
        type_len = data[idx]
        idx += 1

        if sr:
            if idx >= len(data):
                break
            payload_len = data[idx]
            idx += 1
        else:
            if idx + 4 > len(data):
                break
            payload_len = struct.unpack(">I", data[idx : idx + 4])[0]
            idx += 4

        id_len = 0
        if il:
            if idx >= len(data):
                break
            id_len = data[idx]
            idx += 1

        rec_type = data[idx : idx + type_len]
        idx += type_len
        rec_id = data[idx : idx + id_len]
        idx += id_len
        payload = data[idx : idx + payload_len]
        idx += payload_len

        parsed: dict[str, Any] = {
            "tnf": tnf,
            "type": rec_type.decode("ascii", errors="replace"),
            "id": rec_id.decode("ascii", errors="replace"),
            "payload_hex": payload.hex().upper(),
            "kind": "Raw",
            "decoded": payload.decode("utf-8", errors="replace"),
        }

        if tnf == 0x01 and rec_type == b"U" and payload:
            code = payload[0]
            prefix = URI_PREFIXES[code] if code < len(URI_PREFIXES) else ""
            parsed["kind"] = "URI"
            parsed["decoded"] = prefix + payload[1:].decode("utf-8", errors="replace")
        elif tnf == 0x01 and rec_type == b"T" and payload:
            status = payload[0]
            lang_len = status & 0x3F
            is_utf16 = bool(status & 0x80)
            lang = payload[1 : 1 + lang_len].decode("ascii", errors="replace")
            text_raw = payload[1 + lang_len :]
            text = text_raw.decode("utf-16" if is_utf16 else "utf-8", errors="replace")
            parsed["kind"] = f"Text ({lang})"
            parsed["decoded"] = text
        elif tnf == 0x02 and rec_type == b"application/vnd.wfa.wsc":
            parsed["kind"] = "Wi-Fi Config"
            parsed["decoded"] = _parse_wsc_summary(payload)
        elif tnf == 0x02 and rec_type in (b"text/vcard", b"text/x-vCard"):
            parsed["kind"] = "vCard Contact"
            parsed["decoded"] = payload.decode("utf-8", errors="replace")
        elif tnf == 0x02:
            parsed["kind"] = f"MIME ({parsed['type']})"

        records.append(parsed)
        if me:
            break

    return records


def _parse_wsc_summary(data: bytes) -> str:
    """Extract SSID & Auth from WSC attributes."""
    ssid = ""
    key = ""
    i = 0

    def walk(buf: bytes) -> None:
        nonlocal ssid, key
        p = 0
        while p + 4 <= len(buf):
            aid, alen = struct.unpack(">HH", buf[p : p + 4])
            p += 4
            val = buf[p : p + alen]
            p += alen
            if aid == 0x100E:
                walk(val)
            elif aid == 0x1045:
                ssid = val.decode("utf-8", errors="replace")
            elif aid == 0x1027:
                key = val.decode("utf-8", errors="replace")

    walk(data)
    if ssid:
        return f"SSID: {ssid} | Password: {'*' * len(key) if key else '(open)'}"
    return data.hex().upper()


def mifare_dump_to_mfd(dump: dict[str, Any]) -> bytes:
    """Convert structured MIFARE dump JSON into raw binary .mfd (1024 or 4096 bytes)."""
    out = bytearray()
    for sec in dump.get("sectors", []):
        for blk in sec.get("blocks", []):
            hx = blk.get("hex", "00" * 16).replace("?", "0")
            try:
                b = bytes.fromhex(hx)
                out.extend(b if len(b) == 16 else b"\x00" * 16)
            except ValueError:
                out.extend(b"\x00" * 16)
    return bytes(out)


def diff_dumps(hex_a: str, hex_b: str, chunk_size: int = 16) -> dict[str, Any]:
    """Compare two hex dumps chunk-by-chunk (16 bytes for MIFARE blocks, 4 bytes for NTAG pages)."""
    a = bytes.fromhex("".join(c for c in hex_a if c in "0123456789abcdefABCDEF"))
    b = bytes.fromhex("".join(c for c in hex_b if c in "0123456789abcdefABCDEF"))
    max_len = max(len(a), len(b))
    total_chunks = (max_len + chunk_size - 1) // chunk_size
    diffs = []
    identical = 0

    for idx in range(total_chunks):
        ca = a[idx * chunk_size : (idx + 1) * chunk_size]
        cb = b[idx * chunk_size : (idx + 1) * chunk_size]
        if ca == cb:
            identical += 1
        else:
            changed_bytes = [
                j for j in range(max(len(ca), len(cb)))
                if (ca[j] if j < len(ca) else None) != (cb[j] if j < len(cb) else None)
            ]
            diffs.append({
                "index": idx,
                "a_hex": ca.hex().upper(),
                "b_hex": cb.hex().upper(),
                "changed_bytes": changed_bytes,
            })

    return {
        "total_chunks": total_chunks,
        "identical_chunks": identical,
        "different_chunks": len(diffs),
        "diffs": diffs,
    }
