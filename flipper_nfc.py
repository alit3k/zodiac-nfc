"""
Flipper Zero .nfc (Version 4) Importer & Exporter
Supports MIFARE Classic (1K / 4K / Mini), NTAG / MIFARE Ultralight,
DESFire, ISO 14443-3A/3B, and FeliCa card files.
"""

from __future__ import annotations

from typing import Any


def _spaced_hex(hex_str: str) -> str:
    clean = "".join(c for c in hex_str.upper() if c in "0123456789ABCDEF?")
    return " ".join(clean[i : i + 2] for i in range(0, len(clean), 2))


def export_flipper_nfc(card_item: dict[str, Any]) -> str:
    """Convert a Zodiac saved card / auto-read result into a valid Flipper Zero v4 .nfc file."""
    uid = str(card_item.get("uid", "")).upper().replace(":", "").replace(" ", "")
    atqa = str(card_item.get("atqa", "")).upper().replace(" ", "")
    sak = str(card_item.get("sak", "")).upper().replace(" ", "")
    family = str(card_item.get("family", "")).lower()
    card_type = str(card_item.get("card_type", "Unknown"))
    dump = card_item.get("dump")
    ntag = card_item.get("ntag_dump")

    lines = [
        "Filetype: Flipper NFC device",
        "Version: 4",
    ]

    # 1. MIFARE Classic
    if dump and dump.get("sectors"):
        num_sec = len(dump["sectors"])
        mf_type = "4K" if num_sec >= 40 else "Mini" if num_sec <= 5 else "1K"
        lines.extend([
            "Device type: Mifare Classic",
            f"UID: {_spaced_hex(uid)}",
            f"ATQA: {_spaced_hex(atqa or ('0002' if mf_type == '4K' else '0004'))}",
            f"SAK: {_spaced_hex(sak or ('18' if mf_type == '4K' else '08'))}",
            f"Mifare Classic type: {mf_type}",
            "Data format version: 2",
        ])
        for sec in dump["sectors"]:
            for blk in sec.get("blocks", []):
                bnum = blk["block"]
                hx = blk.get("hex", "??" * 16)
                lines.append(f"Block {bnum}: {_spaced_hex(hx)}")
        return "\n".join(lines) + "\n"

    # 2. NTAG / MIFARE Ultralight
    if ntag and ntag.get("pages"):
        pages = ntag["pages"]
        model = card_type if ("NTAG" in card_type or "Ultralight" in card_type) else "NTAG213"
        lines.extend([
            "Device type: NTAG/Ultralight",
            f"UID: {_spaced_hex(uid)}",
            f"ATQA: {_spaced_hex(atqa or '0044')}",
            f"SAK: {_spaced_hex(sak or '00')}",
            "Data format version: 2",
            f"NTAG/Ultralight type: {model}",
            f"Pages total: {len(pages)}",
            f"Pages read: {len(pages)}",
        ])
        for p in pages:
            lines.append(f"Page {p['page']}: {_spaced_hex(p['hex'])}")
        return "\n".join(lines) + "\n"

    # 3. FeliCa
    if family == "felica" or "FeliCa" in card_type:
        lines.extend([
            "Device type: FeliCa",
            f"UID: {_spaced_hex(uid)}",
            "Data format version: 2",
            f"Manufacture id: {_spaced_hex(card_item.get('idm', uid))}",
            f"Manufacture parameter: {_spaced_hex(card_item.get('pmm', '00' * 8))}",
        ])
        return "\n".join(lines) + "\n"

    # 4. Generic ISO 14443-3A / DESFire / ISO 14443-3B
    dev_type = "Mifare DESFire" if family == "desfire" else "ISO14443-3B" if family == "iso14443b" else "ISO14443-3A"
    lines.extend([
        f"Device type: {dev_type}",
        f"UID: {_spaced_hex(uid)}",
    ])
    if atqa:
        lines.append(f"ATQA: {_spaced_hex(atqa)}")
    if sak:
        lines.append(f"SAK: {_spaced_hex(sak)}")
    return "\n".join(lines) + "\n"


def parse_flipper_nfc(text: str, filename: str = "Imported Card") -> dict[str, Any]:
    """Parse a Flipper Zero .nfc file into a Zodiac Wallet card object (with dump/ntag_dump)."""
    meta: dict[str, str] = {}
    blocks_map: dict[int, str] = {}
    pages_map: dict[int, str] = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k.startswith("Block "):
            try:
                bnum = int(k.split()[1])
                blocks_map[bnum] = v.replace(" ", "").upper()
            except ValueError:
                pass
        elif k.startswith("Page "):
            try:
                pnum = int(k.split()[1])
                pages_map[pnum] = v.replace(" ", "").upper()
            except ValueError:
                pass
        else:
            meta[k] = v

    dev_type = meta.get("Device type", "ISO14443-3A")
    uid = meta.get("UID", "").replace(" ", "").upper()
    atqa = meta.get("ATQA", "").replace(" ", "").upper()
    sak = meta.get("SAK", "").replace(" ", "").upper()
    uid_formatted = ":".join(uid[i : i + 2] for i in range(0, len(uid), 2)) if uid else ""

    label = filename.rsplit(".", 1)[0] if "." in filename else filename
    card_obj: dict[str, Any] = {
        "label": label,
        "category": "Access Key",
        "color": "blue",
        "uid": uid,
        "uid_formatted": uid_formatted,
        "atqa": atqa,
        "sak": sak,
        "card_type": dev_type,
        "family": "unknown",
        "protocol": "ISO 14443-A (106 kbps)",
        "notes": f"Imported from Flipper Zero .nfc ({dev_type})",
    }

    if "Mifare Classic" in dev_type and blocks_map:
        mf_type = meta.get("Mifare Classic type", "1K").upper()
        num_sec = 40 if "4K" in mf_type else 5 if "MINI" in mf_type else 16
        card_obj["card_type"] = f"MIFARE Classic {mf_type}"
        card_obj["family"] = "mifare_4k" if num_sec == 40 else "mifare_mini" if num_sec == 5 else "mifare_1k"
        sectors = []
        auth_count = 0
        readable_blocks = 0
        for s in range(num_sec):
            first = s * 4 if s < 32 else 128 + (s - 32) * 16
            count = 4 if s < 32 else 16
            trailer = first + count - 1
            s_blocks = []
            sec_readable = False
            for b in range(first, first + count):
                hx = blocks_map.get(b, "??" * 16)
                ok = "?" not in hx and len(hx) == 32
                if ok:
                    sec_readable = True
                    readable_blocks += 1
                    raw = bytes.fromhex(hx)
                    asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in raw)
                else:
                    asc = "?" * 16
                s_blocks.append({
                    "block": b,
                    "is_manufacturer": b == 0,
                    "is_trailer": b == trailer,
                    "readable": ok,
                    "hex": hx,
                    "ascii": asc,
                })
            if sec_readable:
                auth_count += 1
            tr_hex = s_blocks[-1]["hex"]
            sectors.append({
                "sector": s,
                "authenticated": sec_readable,
                "key_a": tr_hex[0:12] if "?" not in tr_hex[0:12] else None,
                "key_b": tr_hex[20:32] if "?" not in tr_hex[20:32] else None,
                "blocks": s_blocks,
            })
        card_obj["dump"] = {
            "card": {
                "uid": uid,
                "uid_formatted": uid_formatted,
                "card_type": card_obj["card_type"],
                "atqa": atqa,
                "sak": sak,
            },
            "num_sectors": num_sec,
            "authenticated_sectors": auth_count,
            "readable_blocks": readable_blocks,
            "sectors": sectors,
        }

    elif ("NTAG" in dev_type or "Ultralight" in dev_type) and pages_map:
        model = meta.get("NTAG/Ultralight type", "NTAG21x")
        card_obj["card_type"] = model
        card_obj["family"] = "ntag"
        card_obj["category"] = "Smart Tag"
        card_obj["color"] = "emerald"
        pages = []
        raw_all = bytearray()
        for pnum in sorted(pages_map.keys()):
            hx = pages_map[pnum]
            if "?" not in hx and len(hx) == 8:
                b = bytes.fromhex(hx)
                raw_all.extend(b)
                asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in b)
            else:
                raw_all.extend(b"\x00\x00\x00\x00")
                asc = "...."
            pages.append({"page": pnum, "hex": hx, "ascii": asc})
        card_obj["ntag_dump"] = {
            "total_pages": len(pages),
            "pages": pages,
            "raw_hex": raw_all.hex().upper(),
        }

    elif "FeliCa" in dev_type:
        card_obj["family"] = "felica"
        card_obj["protocol"] = "ISO 18092 FeliCa"
        card_obj["category"] = "Transit Card"
        card_obj["color"] = "amber"
    elif "DESFire" in dev_type:
        card_obj["family"] = "desfire"
        card_obj["category"] = "Access Key"
        card_obj["color"] = "purple"

    return card_obj
