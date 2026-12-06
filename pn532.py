"""
PN532 High-Speed UART (HSU) Full Protocol Driver for Zodiac v1.6 (PN532 FW 1.6)
Supports ISO14443-A, ISO14443-B, ISO18092 (FeliCa), MIFARE Classic 1K/4K,
NTAG21x / Ultralight, ISO-DEP APDUs, Value Blocks, Diagnostics, and Raw RF.
"""

from __future__ import annotations

import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import serial
import serial.tools.list_ports


# PN532 Frame Constants
PREAMBLE = 0x00
STARTCODE1 = 0x00
STARTCODE2 = 0xFF
POSTAMBLE = 0x00

HOSTTOPN532 = 0xD4
PN532TOHOST = 0xD5

ACK_FRAME = bytes([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00])
NACK_FRAME = bytes([0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00])

# PN532 Commands
CMD_DIAGNOSE = 0x00
CMD_GETFIRMWAREVERSION = 0x02
CMD_GETGENERALSTATUS = 0x04
CMD_READREGISTER = 0x06
CMD_WRITEREGISTER = 0x08
CMD_SAMCONFIGURATION = 0x14
CMD_RFCONFIGURATION = 0x32
CMD_INDATAEXCHANGE = 0x40
CMD_INCOMMUNICATETHRU = 0x42
CMD_INLISTPASSIVETARGET = 0x4A
CMD_INRELEASE = 0x52
CMD_INSELECT = 0x54

# MIFARE / Type 2 Commands
MIFARE_AUTH_A = 0x60
MIFARE_AUTH_B = 0x61
MIFARE_READ = 0x30
MIFARE_WRITE = 0xA0
MIFARE_UL_WRITE = 0xA2
MIFARE_DECREMENT = 0xC0
MIFARE_INCREMENT = 0xC1
MIFARE_RESTORE = 0xC2
MIFARE_TRANSFER = 0xB0
NTAG_GET_VERSION = 0x60

# Command name table for packet monitor
CMD_NAMES = {
    0x00: "Diagnose",
    0x02: "GetFirmwareVersion",
    0x04: "GetGeneralStatus",
    0x06: "ReadRegister",
    0x08: "WriteRegister",
    0x14: "SAMConfiguration",
    0x32: "RFConfiguration",
    0x40: "InDataExchange",
    0x42: "InCommunicateThru",
    0x4A: "InListPassiveTarget",
    0x52: "InRelease",
    0x54: "InSelect",
}

# PN532 Error Codes (UM0701-02 Section 7.1)
PN532_ERRORS = {
    0x00: "Success",
    0x01: "Timeout — target did not answer",
    0x02: "CRC error detected by CIU",
    0x03: "Parity error detected by CIU",
    0x04: "Erroneous bit count during anticollision",
    0x05: "Framing error during MIFARE operation",
    0x06: "Abnormal bit-collision",
    0x07: "Communication buffer size insufficient",
    0x09: "RF buffer overflow",
    0x0A: "RF field not switched on in time",
    0x0B: "RF protocol error",
    0x0D: "Temperature error (overheating)",
    0x0E: "Internal buffer overflow",
    0x10: "Invalid parameter",
    0x12: "DEP Protocol: unsupported command",
    0x13: "DEP Protocol / MIFARE: data format error",
    0x14: "MIFARE: Authentication error (wrong key)",
    0x23: "ISO/IEC 14443-3: UID Check byte is wrong",
    0x25: "DEP Protocol: invalid device state",
    0x26: "Operation not allowed in this configuration",
    0x27: "Command not acceptable in current context",
    0x29: "Target released by initiator",
    0x2A: "Card ID mismatch",
    0x2B: "Card disappeared from RF field",
    0x2C: "NFCID3 mismatch",
    0x2D: "Over-current event detected",
    0x2E: "NAD missing in DEP frame",
}

# Common APDU SW1/SW2 descriptions
APDU_SW_CODES = {
    "9000": "OK — Command completed successfully",
    "61": "More data available (use GET RESPONSE)",
    "6281": "Part of returned data may be corrupted",
    "6282": "End of file/record reached before reading Le bytes",
    "6283": "Selected file invalidated",
    "6300": "Verification failed / No information given",
    "6400": "Execution error (state unchanged)",
    "6581": "Memory failure",
    "6700": "Wrong length (Lc/Le)",
    "6881": "Logical channel not supported",
    "6882": "Secure messaging not supported",
    "6982": "Security status not satisfied",
    "6983": "Authentication method blocked",
    "6984": "Referenced data invalidated",
    "6985": "Conditions of use not satisfied",
    "6986": "Command not allowed (no current EF)",
    "6A80": "Incorrect parameters in command data field",
    "6A81": "Function not supported",
    "6A82": "File or application not found",
    "6A83": "Record not found",
    "6A84": "Not enough memory space",
    "6A86": "Incorrect P1 or P2 parameter",
    "6A88": "Referenced data not found",
    "6B00": "Wrong P1/P2 offset",
    "6C": "Wrong Le field (exact length in SW2)",
    "6D00": "Instruction code (INS) not supported or invalid",
    "6E00": "Class (CLA) not supported",
    "6F00": "No precise diagnosis",
    "9100": "DESFire: Operation OK",
    "91AF": "DESFire: Additional frame expected (send 90 AF 00 00 00)",
    "91AE": "DESFire: Authentication error",
    "91CA": "DESFire: Command aborted",
    "919D": "DESFire: Permission denied",
    "91A0": "DESFire: Application not found",
}

DEFAULT_MIFARE_KEYS = [
    "FFFFFFFFFFFF",
    "A0A1A2A3A4A5",
    "D3F7D3F7D3F7",
    "000000000000",
    "B0B1B2B3B4B5",
    "4D3A99C351DD",
    "1A982C7E459A",
    "AABBCCDDEEFF",
    "714C5C886E97",
    "587EE5F9350F",
    "A0478CC39091",
    "533CB6C723F6",
    "8FD0A4F256E9",
    "FC00018778F7",
]


def hex_str(data: bytes | bytearray) -> str:
    return " ".join(f"{b:02X}" for b in data)


def parse_hex(s: str) -> bytes:
    cleaned = "".join(c for c in s if c in "0123456789abcdefABCDEF")
    if len(cleaned) % 2 != 0:
        raise ValueError("Hex string must have an even number of hex digits")
    return bytes.fromhex(cleaned)


def decode_sw(sw1: int, sw2: int) -> str:
    code = f"{sw1:02X}{sw2:02X}"
    if code in APDU_SW_CODES:
        return APDU_SW_CODES[code]
    prefix = f"{sw1:02X}"
    if prefix in APDU_SW_CODES:
        return f"{APDU_SW_CODES[prefix]} (SW2=0x{sw2:02X})"
    if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
        return f"Verification failed — {sw2 & 0x0F} retries remaining"
    return f"Status 0x{code}"


def identify_iso14443a_card(atqa: bytes, sak: int, uid: bytes, ats: bytes = b"") -> dict[str, Any]:
    """Identify card type from ATQA, SAK, UID length, and ATS."""
    atqa_hex = atqa.hex().upper()
    card_type = "Unknown ISO 14443-A"
    family = "unknown"
    sectors = 0
    pages = 0
    memory_desc = "Unknown"
    supports_apdu = bool(sak & 0x20)

    if sak == 0x00:
        card_type = "MIFARE Ultralight / NTAG21x"
        family = "ntag"
        pages = 16
        memory_desc = "64 B – 888 B (run NTAG GetVersion to confirm exact size)"
    elif sak == 0x08:
        card_type = "MIFARE Classic 1K (S50)"
        family = "mifare_1k"
        sectors = 16
        memory_desc = "1024 bytes (16 sectors × 4 blocks)"
    elif sak == 0x09:
        card_type = "MIFARE Mini (S20)"
        family = "mifare_mini"
        sectors = 5
        memory_desc = "320 bytes (5 sectors × 4 blocks)"
    elif sak == 0x18:
        card_type = "MIFARE Classic 4K (S70)"
        family = "mifare_4k"
        sectors = 40
        memory_desc = "4096 bytes (32×4 + 8×16 blocks)"
    elif sak == 0x10:
        card_type = "MIFARE Plus 2K (SL2)"
        family = "mifare_plus"
        sectors = 32
        memory_desc = "2048 bytes"
    elif sak == 0x11:
        card_type = "MIFARE Plus 4K (SL2)"
        family = "mifare_plus"
        sectors = 40
        memory_desc = "4096 bytes"
    elif sak == 0x20:
        if atqa == b"\x03\x44":
            card_type = "MIFARE DESFire (EV1/EV2/EV3)"
            family = "desfire"
            memory_desc = "2K / 4K / 8K ISO-DEP"
        elif atqa in (b"\x00\x44", b"\x00\x42", b"\x00\x04"):
            card_type = "MIFARE Plus (SL3) / ISO 14443-4 Smart Card"
            family = "isodep"
            memory_desc = "ISO-DEP / APDU"
        else:
            card_type = "ISO 14443-4 Smart Card (EMV / JavaCard / NFC Phone)"
            family = "isodep"
            memory_desc = "ISO-DEP / APDU"
    elif sak == 0x28:
        card_type = "JCOP / Dual-Interface Smart Card (MIFARE 1K Emulation + ISO-DEP)"
        family = "mifare_1k"
        sectors = 16
        memory_desc = "1K MIFARE + ISO-DEP APDU"
    elif sak == 0x38:
        card_type = "JCOP / Dual-Interface Smart Card (MIFARE 4K Emulation + ISO-DEP)"
        family = "mifare_4k"
        sectors = 40
        memory_desc = "4K MIFARE + ISO-DEP APDU"
    elif sak == 0x88:
        card_type = "Infineon MIFARE Classic 1K"
        family = "mifare_1k"
        sectors = 16
        memory_desc = "1024 bytes (16 sectors)"
    elif sak == 0x98 or sak == 0xB8:
        card_type = "Gemplus MPCOS / Pro"
        family = "isodep"
    elif sak == 0x40:
        card_type = "NFC P2P Target (DEP)"
        family = "p2p"

    return {
        "card_type": card_type,
        "family": family,
        "sectors": sectors,
        "pages": pages,
        "memory_desc": memory_desc,
        "supports_apdu": supports_apdu,
        "uid_len": len(uid),
        "atqa": atqa_hex,
        "sak": f"{sak:02X}",
        "ats": ats.hex().upper() if ats else "",
    }


def decode_access_bits(trailer: bytes) -> dict[str, Any]:
    """Decode MIFARE Classic 3-byte access bits from a 16-byte sector trailer."""
    if len(trailer) != 16:
        return {"valid": False, "error": "Trailer must be 16 bytes"}

    b6, b7, b8 = trailer[6], trailer[7], trailer[8]
    c1_inv = b6 & 0x0F
    c2_inv = (b6 >> 4) & 0x0F
    c3_inv = b7 & 0x0F
    c1 = (b7 >> 4) & 0x0F
    c2 = b8 & 0x0F
    c3 = (b8 >> 4) & 0x0F

    valid = (c1 == (~c1_inv & 0x0F)) and (c2 == (~c2_inv & 0x0F)) and (c3 == (~c3_inv & 0x0F))

    data_rules = {
        (0, 0, 0): "R: A|B, W: A|B, Inc: A|B, Dec: A|B (Transport)",
        (0, 1, 0): "R: A|B, W: Never, Inc: Never, Dec: Never (Read-Only)",
        (1, 0, 0): "R: A|B, W: B, Inc: Never, Dec: Never",
        (1, 1, 0): "R: A|B, W: B, Inc: B, Dec: A|B (Value Purse)",
        (0, 0, 1): "R: A|B, W: Never, Inc: Never, Dec: A|B (Decrement-Only)",
        (0, 1, 1): "R: B, W: B, Inc: Never, Dec: Never",
        (1, 0, 1): "R: B, W: Never, Inc: Never, Dec: Never",
        (1, 1, 1): "R: Never, W: Never (Locked)",
    }

    trailer_rules = {
        (0, 0, 0): "KeyA: W(A), Access: R(A), KeyB: R/W(A)",
        (0, 1, 0): "KeyA: Never, Access: R(A), KeyB: R(A)",
        (1, 0, 0): "KeyA: W(B), Access: R(A|B), KeyB: W(B)",
        (1, 1, 0): "KeyA: Never, Access: R(A|B), KeyB: Never",
        (0, 0, 1): "KeyA: W(A), Access: R/W(A), KeyB: R/W(A) (Default Transport)",
        (0, 1, 1): "KeyA: W(B), Access: R(A|B) W(B), KeyB: W(B)",
        (1, 0, 1): "KeyA: Never, Access: R(A|B) W(B), KeyB: Never",
        (1, 1, 1): "KeyA: Never, Access: R(A|B), KeyB: Never (Locked)",
    }

    blocks = []
    for i in range(4):
        bits = ((c1 >> i) & 1, (c2 >> i) & 1, (c3 >> i) & 1)
        desc = trailer_rules.get(bits, "Unknown") if i == 3 else data_rules.get(bits, "Unknown")
        blocks.append({
            "index": i,
            "bits": f"{bits[0]}{bits[1]}{bits[2]}",
            "rule": desc,
        })

    return {
        "valid": valid,
        "key_a": trailer[0:6].hex().upper(),
        "access_bytes": trailer[6:9].hex().upper(),
        "gpb": f"{trailer[9]:02X}",
        "key_b": trailer[10:16].hex().upper(),
        "blocks": blocks,
    }


def list_serial_ports() -> list[dict[str, str]]:
    ports = []
    for p in serial.tools.list_ports.comports():
        ports.append({
            "device": p.device,
            "description": p.description or "",
            "hwid": p.hwid or "",
            "manufacturer": p.manufacturer or "",
            "is_pl2303": "067B" in (p.hwid or "").upper() or "PROLIFIC" in (p.description or "").upper(),
        })
    ports.sort(key=lambda x: (not x["is_pl2303"], x["device"]))
    return ports


class PN532Error(Exception):
    def __init__(self, message: str, code: Optional[int] = None):
        super().__init__(message)
        self.code = code


class PN532:
    """Thread-safe PN532 HSU serial driver with live wire-frame logging."""

    def __init__(self) -> None:
        self._ser: Optional[serial.Serial] = None
        self._lock = threading.RLock()
        self.port: Optional[str] = None
        self.baudrate: int = 115200
        self.firmware: Optional[dict[str, Any]] = None
        self.rf_field_on: bool = True
        self._wire_log: deque[dict[str, Any]] = deque(maxlen=400)
        self._log_seq = 0

    @property
    def is_connected(self) -> bool:
        return self._ser is not None and self._ser.is_open

    def _record_wire(self, direction: str, data: bytes, note: str = "") -> None:
        self._log_seq += 1
        self._wire_log.append({
            "seq": self._log_seq,
            "ts": time.strftime("%H:%M:%S") + f".{int((time.time() % 1) * 1000):03d}",
            "dir": direction,
            "hex": hex_str(data),
            "len": len(data),
            "note": note,
        })

    def get_wire_log(self, since_seq: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return [entry for entry in self._wire_log if entry["seq"] > since_seq]

    def clear_wire_log(self) -> None:
        with self._lock:
            self._wire_log.clear()

    def connect(self, port: str, baudrate: int = 115200) -> dict[str, Any]:
        with self._lock:
            self.disconnect()
            try:
                self._ser = serial.Serial(
                    port=port,
                    baudrate=baudrate,
                    bytesize=serial.EIGHTBITS,
                    parity=serial.PARITY_NONE,
                    stopbits=serial.STOPBITS_ONE,
                    timeout=0.05,
                    write_timeout=0.5,
                )
                self.port = port
                self.baudrate = baudrate
                time.sleep(0.08)

                # Retry handshake up to 3 times with inline HSU wakeup preamble
                fw = None
                last_err: Optional[Exception] = None
                for _ in range(3):
                    try:
                        fw = self.get_firmware_version(wake=True)
                        break
                    except Exception as e:
                        last_err = e
                        time.sleep(0.08)
                if fw is None:
                    raise last_err or PN532Error("No response from PN532")

                self.sam_configuration()
                self.set_max_retries(0x14)
                self.firmware = fw
                self.rf_field_on = True
                return fw
            except Exception as e:
                self.disconnect()
                raise PN532Error(f"Failed to connect to PN532 on {port}: {e}") from e

    def disconnect(self) -> None:
        with self._lock:
            if self._ser is not None:
                try:
                    if self._ser.is_open:
                        self._ser.close()
                except Exception:
                    pass
                self._ser = None
            self.firmware = None

    def wakeup(self) -> None:
        """Send HSU wakeup preamble sequence."""
        if not self.is_connected:
            raise PN532Error("Reader not connected")
        assert self._ser is not None
        wake = bytes([0x55, 0x55] + [0x00] * 14)
        self._ser.reset_input_buffer()
        self._ser.write(wake)
        self._ser.flush()
        self._record_wire("TX", wake, "HSU Wakeup Preamble")

    def _build_frame(self, payload: bytes) -> bytes:
        length = len(payload)
        if length <= 255:
            lcs = (-length) & 0xFF
            dcs = (-sum(payload)) & 0xFF
            return bytes([PREAMBLE, STARTCODE1, STARTCODE2, length, lcs]) + payload + bytes([dcs, POSTAMBLE])
        else:
            # Extended information frame
            len_m = (length >> 8) & 0xFF
            len_l = length & 0xFF
            lcs = (-(len_m + len_l)) & 0xFF
            dcs = (-sum(payload)) & 0xFF
            return (
                bytes([PREAMBLE, STARTCODE1, STARTCODE2, 0xFF, 0xFF, len_m, len_l, lcs])
                + payload
                + bytes([dcs, POSTAMBLE])
            )

    def _read_exact(self, count: int, timeout: float) -> bytes:
        assert self._ser is not None
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while len(buf) < count and time.monotonic() < deadline:
            chunk = self._ser.read(count - len(buf))
            if chunk:
                buf.extend(chunk)
        return bytes(buf)

    def _read_frame(self, timeout: float = 1.0) -> bytes:
        """Read a complete PN532 response frame (after ACK)."""
        assert self._ser is not None
        deadline = time.monotonic() + timeout

        # Scan for 0x00 0xFF start code
        prev = None
        while time.monotonic() < deadline:
            b = self._ser.read(1)
            if not b:
                continue
            cur = b[0]
            if prev == 0x00 and cur == 0xFF:
                break
            prev = cur
        else:
            raise TimeoutError("Timed out waiting for PN532 frame start")

        header = self._read_exact(2, max(deadline - time.monotonic(), 0.25))
        if len(header) < 2:
            raise PN532Error("Truncated PN532 frame header")

        length, lcs = header[0], header[1]

        # ACK or NACK frame check
        if length == 0x00 and lcs == 0xFF:
            self._read_exact(1, 0.15)
            return b"__ACK__"
        if length == 0xFF and lcs == 0x00:
            self._read_exact(1, 0.15)
            return b"__NACK__"

        # Extended frame
        if length == 0xFF and lcs == 0xFF:
            ext = self._read_exact(3, max(deadline - time.monotonic(), 0.25))
            if len(ext) < 3:
                raise PN532Error("Truncated extended PN532 header")
            length = (ext[0] << 8) | ext[1]
            ext_lcs = ext[2]
            if ((ext[0] + ext[1] + ext_lcs) & 0xFF) != 0:
                raise PN532Error("Extended frame LCS checksum mismatch")
            raw_prefix = bytes([0x00, 0x00, 0xFF, 0xFF, 0xFF]) + ext
        else:
            if ((length + lcs) & 0xFF) != 0:
                raise PN532Error(f"Frame LCS checksum mismatch (LEN={length:02X}, LCS={lcs:02X})")
            raw_prefix = bytes([0x00, 0x00, 0xFF, length, lcs])

        rest = self._read_exact(length + 2, max(deadline - time.monotonic(), 0.5))
        if len(rest) < length + 2:
            raise PN532Error(f"Truncated PN532 payload (expected {length + 2}, got {len(rest)})")

        payload = rest[:length]
        dcs = rest[length]

        if ((sum(payload) + dcs) & 0xFF) != 0:
            raise PN532Error("PN532 payload DCS checksum mismatch")

        full_raw = raw_prefix + rest
        self._record_wire("RX", full_raw, f"Frame len={length}")
        return payload

    def call(self, cmd: int, params: bytes = b"", timeout: float = 1.0, wake: bool = False) -> bytes:
        """Send a PN532 command and return the response data bytes (after TFI and cmd+1)."""
        with self._lock:
            if not self.is_connected:
                raise PN532Error("Reader is not connected")
            assert self._ser is not None

            payload = bytes([HOSTTOPN532, cmd]) + params
            frame = self._build_frame(payload)
            if wake:
                frame = bytes([0x55, 0x55] + [0x00] * 13) + frame
            cmd_name = CMD_NAMES.get(cmd, f"0x{cmd:02X}")

            self._ser.reset_input_buffer()
            self._ser.write(frame)
            self._ser.flush()
            self._record_wire("TX", frame, f"{cmd_name} (0x{cmd:02X})" + (" + Wake" if wake else ""))

            # Read ACK
            ack = self._read_frame(timeout=0.6)
            if ack == b"__NACK__":
                self._record_wire("RX", NACK_FRAME, "NACK")
                raise PN532Error(f"PN532 returned NACK for {cmd_name}")
            if ack != b"__ACK__":
                raise PN532Error(f"Expected ACK for {cmd_name}, got unexpected frame")
            self._record_wire("RX", ACK_FRAME, "ACK")

            # Read actual response frame
            resp = self._read_frame(timeout=timeout)
            if resp in (b"__ACK__", b"__NACK__"):
                raise PN532Error(f"Unexpected control frame instead of {cmd_name} response")

            if len(resp) < 2 or resp[0] != PN532TOHOST or resp[1] != ((cmd + 1) & 0xFF):
                raise PN532Error(
                    f"Unexpected response header for {cmd_name}: {hex_str(resp)}"
                )

            return resp[2:]

    # ------------------------------------------------------------------
    # Hardware & Diagnostic Commands
    # ------------------------------------------------------------------
    def get_firmware_version(self, wake: bool = False) -> dict[str, Any]:
        resp = self.call(CMD_GETFIRMWAREVERSION, timeout=1.0, wake=wake)
        if len(resp) < 4:
            raise PN532Error("Invalid GetFirmwareVersion response")
        ic, ver, rev, support = resp[0], resp[1], resp[2], resp[3]
        protocols = []
        if support & 0x01:
            protocols.append("ISO/IEC 14443-A")
        if support & 0x02:
            protocols.append("ISO/IEC 14443-B")
        if support & 0x04:
            protocols.append("ISO 18092 (FeliCa)")
        return {
            "ic": f"PN5{ic:02X}",
            "ic_code": f"0x{ic:02X}",
            "version": f"{ver}.{rev}",
            "ver": ver,
            "rev": rev,
            "support_mask": f"0x{support:02X}",
            "protocols": protocols,
        }

    def sam_configuration(self, mode: int = 0x01, timeout_val: int = 0x14, use_irq: int = 0x01) -> None:
        self.call(CMD_SAMCONFIGURATION, bytes([mode, timeout_val, use_irq]), timeout=1.0)

    def get_general_status(self) -> dict[str, Any]:
        resp = self.call(CMD_GETGENERALSTATUS, timeout=1.0)
        if len(resp) < 3:
            raise PN532Error("Invalid GetGeneralStatus response")
        err = resp[0]
        field_detected = bool(resp[1])
        nb_tg = resp[2]
        sam_status = resp[-1] if len(resp) >= 4 else 0
        return {
            "last_error_code": f"0x{err:02X}",
            "last_error": PN532_ERRORS.get(err, f"Error 0x{err:02X}"),
            "external_rf_field": field_detected,
            "active_targets": nb_tg,
            "sam_status": f"0x{sam_status:02X}",
            "raw": hex_str(resp),
        }

    def set_rf_field(self, enabled: bool) -> None:
        cfg = 0x01 if enabled else 0x00
        self.call(CMD_RFCONFIGURATION, bytes([0x01, cfg]), timeout=1.0)
        self.rf_field_on = enabled

    def set_max_retries(self, max_passive: int = 0x14) -> None:
        # CfgItem 0x05: MxRtyATR=0xFF, MxRtyPSL=0x01, MxRtyPassiveActivation=max_passive
        self.call(CMD_RFCONFIGURATION, bytes([0x05, 0xFF, 0x01, max_passive & 0xFF]), timeout=1.0)

    def run_diagnostics(self) -> dict[str, Any]:
        results: dict[str, Any] = {}

        # 1. Communication Line Test (0x00)
        test_payload = b"ZODIAC-PN532-OK"
        try:
            r = self.call(CMD_DIAGNOSE, bytes([0x00]) + test_payload, timeout=1.0)
            ok = r == (bytes([0x00]) + test_payload)
            results["comm_line"] = {"pass": ok, "detail": "Loopback verified" if ok else f"Mismatch: {hex_str(r)}"}
        except Exception as e:
            results["comm_line"] = {"pass": False, "detail": str(e)}

        # 2. ROM Test (0x01) — PN532 ROM checksum takes ~1.5-2.5s
        try:
            r = self.call(CMD_DIAGNOSE, bytes([0x01]), timeout=4.0)
            ok = len(r) >= 1 and r[0] == 0x00
            results["rom_test"] = {"pass": ok, "detail": "ROM checksum OK" if ok else f"ROM status 0x{r.hex()}"}
        except Exception as e:
            results["rom_test"] = {"pass": False, "detail": str(e)}

        # 3. RAM Test (0x02)
        try:
            r = self.call(CMD_DIAGNOSE, bytes([0x02]), timeout=2.5)
            ok = len(r) >= 1 and r[0] == 0x00
            results["ram_test"] = {"pass": ok, "detail": "Internal RAM OK" if ok else f"RAM status 0x{r.hex()}"}
        except Exception as e:
            results["ram_test"] = {"pass": False, "detail": str(e)}

        # 4. Antenna Self-Test (0x07) — threshold 0x01 (low-current open-antenna check)
        try:
            r = self.call(CMD_DIAGNOSE, bytes([0x07, 0x01]), timeout=1.5)
            # Status byte 0x00 = pass; 0x40 = RF level normal / no fault on some PN532 revisions
            ok = len(r) >= 1 and r[0] in (0x00, 0x40)
            results["antenna_test"] = {
                "pass": ok,
                "detail": "Antenna circuit OK" if ok else f"Fault status 0x{r.hex()}",
            }
        except Exception as e:
            results["antenna_test"] = {"pass": False, "detail": str(e)}

        # Re-apply SAM config after diagnostics
        try:
            self.sam_configuration()
        except Exception:
            pass

        return results

    # ------------------------------------------------------------------
    # Multi-Protocol Passive Target Scanning
    # ------------------------------------------------------------------
    def scan_iso14443a(self, timeout: float = 0.45) -> Optional[dict[str, Any]]:
        """Scan for an ISO 14443 Type A card (106 kbps)."""
        with self._lock:
            self.set_max_retries(0x0A)
            try:
                resp = self.call(CMD_INLISTPASSIVETARGET, bytes([0x01, 0x00]), timeout=timeout)
            except TimeoutError:
                return None

            if not resp or resp[0] == 0:
                return None

            # Response: NbTg, Tg, SENS_RES(2), SEL_RES(1), NFCIDLength(1), NFCID(n), [ATS...]
            if len(resp) < 6:
                return None
            tg = resp[1]
            atqa = resp[2:4]
            sak = resp[4]
            uid_len = resp[5]
            uid = resp[6 : 6 + uid_len]
            ats = resp[6 + uid_len :] if len(resp) > 6 + uid_len else b""

            info = identify_iso14443a_card(atqa, sak, uid, ats)
            result = {
                "protocol": "ISO 14443-A (106 kbps)",
                "target": tg,
                "uid": uid.hex().upper(),
                "uid_formatted": ":".join(f"{b:02X}" for b in uid),
                "uid_dec": str(int.from_bytes(uid, "big")) if uid else "",
                "uid_dec_le": str(int.from_bytes(uid, "little")) if uid else "",
                **info,
            }

            # If Type 2 (SAK=0x00), try NTAG GET_VERSION for exact model
            if sak == 0x00:
                ntag_ver = self.ntag_get_version()
                if ntag_ver:
                    result["ntag_version"] = ntag_ver
                    result["card_type"] = ntag_ver["model"]
                    result["pages"] = ntag_ver["total_pages"]
                    result["memory_desc"] = ntag_ver["memory_desc"]

            return result

    def scan_iso14443b(self, timeout: float = 0.45) -> Optional[dict[str, Any]]:
        """Scan for an ISO 14443 Type B card (106 kbps)."""
        with self._lock:
            self.set_max_retries(0x0A)
            try:
                # BrTy=0x03 (106 kbps Type B), AFI=0x00 (all families)
                resp = self.call(CMD_INLISTPASSIVETARGET, bytes([0x01, 0x03, 0x00]), timeout=timeout)
            except TimeoutError:
                return None

            if not resp or resp[0] == 0 or len(resp) < 13:
                return None

            tg = resp[1]
            atqb = resp[2:14]  # 0x50 + PUPI(4) + AppData(4) + ProtInfo(3)
            pupi = atqb[1:5]
            app_data = atqb[5:9]
            prot_info = atqb[9:12]
            return {
                "protocol": "ISO 14443-B (106 kbps)",
                "target": tg,
                "uid": pupi.hex().upper(),
                "uid_formatted": ":".join(f"{b:02X}" for b in pupi),
                "card_type": "ISO 14443-B Smart Card",
                "family": "iso14443b",
                "atqb": atqb.hex().upper(),
                "app_data": app_data.hex().upper(),
                "prot_info": prot_info.hex().upper(),
                "supports_apdu": True,
                "memory_desc": "ISO 14443-B / Type B",
            }

    def scan_felica(self, baud: int = 212, timeout: float = 0.45) -> Optional[dict[str, Any]]:
        """Scan for an ISO 18092 FeliCa card (212 or 424 kbps)."""
        with self._lock:
            self.set_max_retries(0x0A)
            brty = 0x01 if baud == 212 else 0x02
            # Polling payload: 0x00, SysCode=0xFFFF, ReqCode=0x01, TimeSlot=0x00
            try:
                resp = self.call(
                    CMD_INLISTPASSIVETARGET,
                    bytes([0x01, brty, 0x00, 0xFF, 0xFF, 0x01, 0x00]),
                    timeout=timeout,
                )
            except TimeoutError:
                return None

            if not resp or resp[0] == 0 or len(resp) < 20:
                return None

            tg = resp[1]
            # resp[2]=len, resp[3]=0x01, resp[4:12]=IDm, resp[12:20]=PMm, resp[20:22]=SysCode
            idm = resp[4:12]
            pmm = resp[12:20]
            sys_code = resp[20:22] if len(resp) >= 22 else b""
            return {
                "protocol": f"ISO 18092 FeliCa ({baud} kbps)",
                "target": tg,
                "uid": idm.hex().upper(),
                "uid_formatted": ":".join(f"{b:02X}" for b in idm),
                "card_type": "Sony FeliCa (ISO 18092)",
                "family": "felica",
                "idm": idm.hex().upper(),
                "pmm": pmm.hex().upper(),
                "system_code": sys_code.hex().upper(),
                "supports_apdu": False,
                "memory_desc": "FeliCa Blocks",
            }

    def scan_any(self, protocols: Optional[list[str]] = None) -> Optional[dict[str, Any]]:
        """Scan across selected protocols (A, B, FeliCa212, FeliCa424)."""
        protos = protocols or ["A", "B", "F212"]
        with self._lock:
            for p in protos:
                if p == "A":
                    card = self.scan_iso14443a()
                elif p == "B":
                    card = self.scan_iso14443b()
                elif p == "F212":
                    card = self.scan_felica(212)
                elif p == "F424":
                    card = self.scan_felica(424)
                else:
                    card = None
                if card:
                    return card
        return None

    def in_release(self, target: int = 0) -> None:
        try:
            self.call(CMD_INRELEASE, bytes([target]), timeout=0.5)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # MIFARE Classic 1K / 4K Operations
    # ------------------------------------------------------------------
    def _ensure_card_a(self, expected_uid: Optional[bytes] = None) -> bytes:
        card = self.scan_iso14443a(timeout=0.6)
        if not card:
            raise PN532Error("No ISO 14443-A card detected on reader")
        uid = bytes.fromhex(card["uid"])
        if expected_uid and uid != expected_uid:
            raise PN532Error(f"Card UID changed ({card['uid']} != {expected_uid.hex().upper()})")
        return uid

    def mifare_authenticate(self, uid: bytes, block: int, key_type: str, key: bytes) -> bool:
        """Authenticate a MIFARE Classic block using Key A or Key B."""
        if len(key) != 6:
            raise PN532Error("MIFARE key must be 6 bytes")
        cmd = MIFARE_AUTH_A if key_type.upper() == "A" else MIFARE_AUTH_B
        # PN532 uses last 4 bytes of UID for 7-byte UID MIFARE Classic auth
        uid4 = uid[-4:] if len(uid) >= 4 else uid
        params = bytes([0x01, cmd, block & 0xFF]) + key + uid4
        resp = self.call(CMD_INDATAEXCHANGE, params, timeout=0.6)
        return len(resp) >= 1 and resp[0] == 0x00

    def mifare_read_block(self, block: int) -> bytes:
        resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01, MIFARE_READ, block & 0xFF]), timeout=0.6)
        if not resp or resp[0] != 0x00:
            code = resp[0] if resp else 0xFF
            raise PN532Error(PN532_ERRORS.get(code, f"Read failed (0x{code:02X})"), code)
        if len(resp) < 17:
            raise PN532Error("Short MIFARE block response")
        return resp[1:17]

    def mifare_write_block(self, block: int, data: bytes) -> None:
        if len(data) != 16:
            raise PN532Error("MIFARE block data must be exactly 16 bytes")
        resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01, MIFARE_WRITE, block & 0xFF]) + data, timeout=0.8)
        if not resp or resp[0] != 0x00:
            code = resp[0] if resp else 0xFF
            raise PN532Error(PN532_ERRORS.get(code, f"Write failed (0x{code:02X})"), code)

    def mifare_dump_card(
        self,
        keys_hex: list[str],
        num_sectors: int = 16,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
    ) -> dict[str, Any]:
        """Authenticate and read all sectors of a MIFARE Classic 1K (16) or 4K (40)."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a MIFARE Classic card on the reader first")
            uid = bytes.fromhex(card["uid"])

            if num_sectors <= 0:
                num_sectors = card.get("sectors") or 16

            parsed_keys = []
            for k in keys_hex:
                try:
                    kb = parse_hex(k)
                    if len(kb) == 6 and kb not in parsed_keys:
                        parsed_keys.append(kb)
                except ValueError:
                    continue
            if not parsed_keys:
                parsed_keys = [bytes.fromhex(k) for k in DEFAULT_MIFARE_KEYS]

            sectors_out = []
            found_key_count = 0
            total_blocks = 0

            for s in range(num_sectors):
                if s < 32:
                    first_block = s * 4
                    block_count = 4
                else:
                    first_block = 128 + (s - 32) * 16
                    block_count = 16
                trailer_block = first_block + block_count - 1

                if progress_cb:
                    progress_cb(s, num_sectors, f"Authenticating Sector {s}...")

                key_a_found: Optional[bytes] = None
                key_b_found: Optional[bytes] = None
                auth_ok = False
                used_type = ""

                # Try Key A first, then Key B
                for k in parsed_keys:
                    try:
                        if self.mifare_authenticate(uid, trailer_block, "A", k):
                            key_a_found = k
                            auth_ok = True
                            used_type = "A"
                            break
                        else:
                            # Re-select card after failed auth!
                            self.scan_iso14443a(timeout=0.4)
                    except Exception:
                        self.scan_iso14443a(timeout=0.4)

                if not auth_ok:
                    for k in parsed_keys:
                        try:
                            if self.mifare_authenticate(uid, trailer_block, "B", k):
                                key_b_found = k
                                auth_ok = True
                                used_type = "B"
                                break
                            else:
                                self.scan_iso14443a(timeout=0.4)
                        except Exception:
                            self.scan_iso14443a(timeout=0.4)

                blocks_out = []
                if auth_ok:
                    found_key_count += 1
                    for b in range(first_block, first_block + block_count):
                        try:
                            raw = self.mifare_read_block(b)
                            # Patch known Key A into trailer display since cards mask Key A as 000000000000 on read
                            display_raw = bytearray(raw)
                            if b == trailer_block:
                                if key_a_found:
                                    display_raw[0:6] = key_a_found
                                if key_b_found and all(x == 0 for x in raw[10:16]):
                                    display_raw[10:16] = key_b_found
                            blocks_out.append({
                                "block": b,
                                "is_trailer": b == trailer_block,
                                "is_manufacturer": b == 0,
                                "readable": True,
                                "hex": bytes(display_raw).hex().upper(),
                                "ascii": "".join(chr(x) if 32 <= x <= 126 else "." for x in display_raw),
                            })
                            total_blocks += 1
                        except Exception as e:
                            blocks_out.append({
                                "block": b,
                                "is_trailer": b == trailer_block,
                                "is_manufacturer": b == 0,
                                "readable": False,
                                "hex": "00" * 16,
                                "ascii": "." * 16,
                                "error": str(e),
                            })

                    # Also check if we can discover the opposite key for completeness
                    if key_a_found and not key_b_found:
                        trailer_bytes = bytes.fromhex(blocks_out[-1]["hex"])
                        candidate_b = trailer_bytes[10:16]
                        # Test trailer's visible Key B first
                        if any(x != 0 for x in candidate_b):
                            try:
                                if self.mifare_authenticate(uid, trailer_block, "B", candidate_b):
                                    key_b_found = candidate_b
                                else:
                                    self.scan_iso14443a(timeout=0.4)
                            except Exception:
                                self.scan_iso14443a(timeout=0.4)

                    access_decoded = decode_access_bits(bytes.fromhex(blocks_out[-1]["hex"]))
                else:
                    for b in range(first_block, first_block + block_count):
                        blocks_out.append({
                            "block": b,
                            "is_trailer": b == trailer_block,
                            "is_manufacturer": b == 0,
                            "readable": False,
                            "hex": "??" * 16,
                            "ascii": "?" * 16,
                        })
                    access_decoded = None

                sectors_out.append({
                    "sector": s,
                    "authenticated": auth_ok,
                    "auth_key_type": used_type,
                    "key_a": key_a_found.hex().upper() if key_a_found else None,
                    "key_b": key_b_found.hex().upper() if key_b_found else None,
                    "access": access_decoded,
                    "blocks": blocks_out,
                })

            if progress_cb:
                progress_cb(num_sectors, num_sectors, "Dump complete")

            return {
                "card": card,
                "num_sectors": num_sectors,
                "authenticated_sectors": found_key_count,
                "readable_blocks": total_blocks,
                "sectors": sectors_out,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            }

    def mifare_write_single_block(
        self, block: int, data_hex: str, key_type: str, key_hex: str, allow_dangerous: bool = False
    ) -> dict[str, Any]:
        """Authenticate and write a single 16-byte MIFARE Classic block."""
        with self._lock:
            data = parse_hex(data_hex)
            if len(data) != 16:
                raise PN532Error("Block data must be exactly 16 bytes (32 hex chars)")
            key = parse_hex(key_hex)
            if len(key) != 6:
                raise PN532Error("Key must be 6 bytes (12 hex chars)")

            is_trailer = (block < 128 and block % 4 == 3) or (block >= 128 and (block - 128) % 16 == 15)
            if block == 0 and not allow_dangerous:
                raise PN532Error("Block 0 (Manufacturer/UID) write is locked. Enable 'Allow Block 0 / Trailer Write' to proceed.")
            if is_trailer:
                decoded = decode_access_bits(data)
                if not decoded["valid"]:
                    raise PN532Error("ABORTED: Invalid sector trailer access bits! Writing this would permanently brick the sector.")
                if not allow_dangerous:
                    raise PN532Error("Sector Trailer write is locked. Enable 'Allow Block 0 / Trailer Write' to proceed.")

            uid = self._ensure_card_a()
            if not self.mifare_authenticate(uid, block, key_type, key):
                raise PN532Error(f"Authentication failed for block {block} with Key {key_type.upper()}")

            self.mifare_write_block(block, data)
            # Verify by reading back
            readback = self.mifare_read_block(block)
            return {
                "block": block,
                "written": data.hex().upper(),
                "readback": readback.hex().upper(),
                "verified": (readback == data) or is_trailer,
            }

    def mifare_value_block(
        self, block: int, action: str, value: int, key_type: str, key_hex: str
    ) -> dict[str, Any]:
        """Format, read, increment, or decrement a MIFARE Classic Value Block."""
        with self._lock:
            key = parse_hex(key_hex)
            uid = self._ensure_card_a()
            if not self.mifare_authenticate(uid, block, key_type, key):
                raise PN532Error(f"Authentication failed for block {block}")

            if action == "read":
                raw = self.mifare_read_block(block)
                v1, v_inv, v2 = struct.unpack("<iIi", raw[0:12])
                valid = (v1 == v2) and (((v1 & 0xFFFFFFFF) ^ v_inv) == 0xFFFFFFFF) and raw[12] == raw[14] and (raw[12] ^ raw[13]) == 0xFF
                return {
                    "block": block,
                    "valid_value_block": valid,
                    "value": v1 if valid else None,
                    "raw": raw.hex().upper(),
                }

            elif action == "format":
                v_le = struct.pack("<i", value)
                v_inv = struct.pack("<I", (~value) & 0xFFFFFFFF)
                addr = block & 0xFF
                addr_inv = (~addr) & 0xFF
                payload = v_le + v_inv + v_le + bytes([addr, addr_inv, addr, addr_inv])
                self.mifare_write_block(block, payload)
                return {"block": block, "action": "format", "value": value, "raw": payload.hex().upper()}

            elif action in ("increment", "decrement"):
                cmd = MIFARE_INCREMENT if action == "increment" else MIFARE_DECREMENT
                delta = struct.pack("<i", abs(value))
                r1 = self.call(CMD_INDATAEXCHANGE, bytes([0x01, cmd, block & 0xFF]) + delta, timeout=0.6)
                if not r1 or r1[0] != 0x00:
                    raise PN532Error(f"Value {action} failed (0x{r1[0]:02X})" if r1 else "No response")
                r2 = self.call(CMD_INDATAEXCHANGE, bytes([0x01, MIFARE_TRANSFER, block & 0xFF]), timeout=0.6)
                if not r2 or r2[0] != 0x00:
                    raise PN532Error(f"Transfer failed (0x{r2[0]:02X})" if r2 else "No response")
                raw = self.mifare_read_block(block)
                new_val = struct.unpack("<i", raw[0:4])[0]
                return {"block": block, "action": action, "delta": abs(value), "new_value": new_val, "raw": raw.hex().upper()}

            else:
                raise PN532Error(f"Unknown value block action: {action}")

    # ------------------------------------------------------------------
    # Magic Gen1A Detection
    # ------------------------------------------------------------------
    def detect_magic_gen1a(self) -> dict[str, Any]:
        """Safely probe whether an ISO14443-A card responds to Magic Gen1A backdoor (0x40 / 0x43)."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.6)
            if not card:
                raise PN532Error("No ISO 14443-A card detected")
            try:
                # Halt card: 50 00 (with CRC handled by PN532 InCommunicateThru)
                self.call(CMD_INCOMMUNICATETHRU, bytes([0x50, 0x00]), timeout=0.4)
            except Exception:
                pass

            # Configure CIU_TxMode (0x6302) & CIU_RxMode (0x6303) to disable CRC, BitFraming (0x633D) = 7 bits
            try:
                self.call(CMD_WRITEREGISTER, bytes([0x63, 0x02, 0x00, 0x63, 0x03, 0x00, 0x63, 0x3D, 0x07]), timeout=0.5)
                r1 = self.call(CMD_INCOMMUNICATETHRU, bytes([0x40]), timeout=0.4)
                # Restore 8-bit framing
                self.call(CMD_WRITEREGISTER, bytes([0x63, 0x3D, 0x00]), timeout=0.5)
                if len(r1) >= 2 and r1[0] == 0x00 and (r1[1] & 0x0F) == 0x0A:
                    r2 = self.call(CMD_INCOMMUNICATETHRU, bytes([0x43]), timeout=0.4)
                    is_gen1a = len(r2) >= 2 and r2[0] == 0x00 and (r2[1] & 0x0F) == 0x0A
                else:
                    is_gen1a = False
            except Exception:
                is_gen1a = False
            finally:
                # Always restore normal CRC & RF config
                try:
                    self.call(CMD_WRITEREGISTER, bytes([0x63, 0x02, 0x80, 0x63, 0x03, 0x80, 0x63, 0x3D, 0x00]), timeout=0.5)
                    self.sam_configuration()
                except Exception:
                    pass

            return {
                "uid": card["uid"],
                "is_gen1a": is_gen1a,
                "note": "Magic Gen1A backdoor detected (UID/Block 0 rewritable via backdoor)"
                if is_gen1a
                else "No Gen1A backdoor response (standard card, or Gen2/CUID which accepts normal Block 0 write)",
            }

    # ------------------------------------------------------------------
    # NTAG21x / MIFARE Ultralight Operations
    # ------------------------------------------------------------------
    def ntag_get_version(self) -> Optional[dict[str, Any]]:
        """Send GET_VERSION (0x60) to identify NTAG213/215/216 or Ultralight EV1."""
        try:
            resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01, NTAG_GET_VERSION]), timeout=0.4)
            if not resp or resp[0] != 0x00 or len(resp) < 9:
                return None
            v = resp[1:9]
            vendor, ptype, psub, major, minor, storage, proto = v[1], v[2], v[3], v[4], v[5], v[6], v[7]
            model = "NTAG / Ultralight (Unknown)"
            total_pages = 45
            user_pages = (4, 39)
            memory_desc = f"Storage code 0x{storage:02X}"

            if vendor == 0x04 and ptype == 0x04:
                if storage == 0x0F:
                    model = "NTAG213"
                    total_pages = 45
                    user_pages = (4, 39)
                    memory_desc = "180 bytes total (144 bytes user, pages 4–39)"
                elif storage == 0x11:
                    model = "NTAG215"
                    total_pages = 135
                    user_pages = (4, 129)
                    memory_desc = "540 bytes total (504 bytes user, pages 4–129)"
                elif storage == 0x13:
                    model = "NTAG216"
                    total_pages = 231
                    user_pages = (4, 225)
                    memory_desc = "924 bytes total (888 bytes user, pages 4–225)"
            elif vendor == 0x04 and ptype == 0x03:
                if storage == 0x0B:
                    model = "MIFARE Ultralight EV1 (MF0UL11)"
                    total_pages = 20
                    user_pages = (4, 15)
                    memory_desc = "80 bytes total (48 bytes user)"
                elif storage == 0x0E:
                    model = "MIFARE Ultralight EV1 (MF0UL21)"
                    total_pages = 41
                    user_pages = (4, 35)
                    memory_desc = "164 bytes total (128 bytes user)"

            return {
                "model": model,
                "raw": v.hex().upper(),
                "vendor_id": f"0x{vendor:02X}",
                "product_type": f"0x{ptype:02X}",
                "storage_code": f"0x{storage:02X}",
                "total_pages": total_pages,
                "user_start": user_pages[0],
                "user_end": user_pages[1],
                "memory_desc": memory_desc,
            }
        except Exception:
            return None

    def ntag_read_all(self, max_pages: int = 0) -> dict[str, Any]:
        """Dump all 4-byte pages from an NTAG21x or MIFARE Ultralight tag."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place an NTAG / Ultralight tag on the reader first")

            if max_pages <= 0:
                max_pages = card.get("pages") or 45

            pages_out = []
            raw_bytes = bytearray()
            page = 0
            while page < max_pages:
                resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01, MIFARE_READ, page & 0xFF]), timeout=0.6)
                if not resp or resp[0] != 0x00 or len(resp) < 17:
                    break
                chunk = resp[1:17]  # 4 pages × 4 bytes
                for offset in range(4):
                    pnum = page + offset
                    if pnum >= max_pages:
                        break
                    pdata = chunk[offset * 4 : (offset + 1) * 4]
                    raw_bytes.extend(pdata)
                    pages_out.append({
                        "page": pnum,
                        "hex": pdata.hex().upper(),
                        "ascii": "".join(chr(x) if 32 <= x <= 126 else "." for x in pdata),
                    })
                page += 4

            return {
                "card": card,
                "total_pages": len(pages_out),
                "pages": pages_out,
                "raw_hex": raw_bytes.hex().upper(),
            }

    def ntag_write_page(self, page: int, data4: bytes) -> None:
        if len(data4) != 4:
            raise PN532Error("NTAG page write requires exactly 4 bytes")
        if page < 4:
            raise PN532Error("Refusing to write protected UID/Lock/CC page (< 4)")
        resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01, MIFARE_UL_WRITE, page & 0xFF]) + data4, timeout=0.8)
        if not resp or resp[0] != 0x00:
            code = resp[0] if resp else 0xFF
            raise PN532Error(PN532_ERRORS.get(code, f"Page {page} write failed (0x{code:02X})"), code)

    def ntag_write_user_bytes(self, tlv_bytes: bytes, start_page: int = 4) -> dict[str, Any]:
        """Write an NDEF TLV byte stream across NTAG user pages starting at page 4."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place an NTAG / Ultralight tag on the reader first")

            # Determine safe user memory boundary
            user_end = 39
            if "ntag_version" in card:
                user_end = card["ntag_version"]["user_end"]
            max_bytes = (user_end - start_page + 1) * 4

            # Pad to 4-byte page boundary
            padded = bytearray(tlv_bytes)
            while len(padded) % 4 != 0:
                padded.append(0x00)

            if len(padded) > max_bytes:
                raise PN532Error(f"Payload ({len(padded)} bytes) exceeds tag user memory ({max_bytes} bytes)")

            pages_written = 0
            for i in range(0, len(padded), 4):
                pnum = start_page + (i // 4)
                self.ntag_write_page(pnum, bytes(padded[i : i + 4]))
                pages_written += 1

            return {
                "uid": card["uid"],
                "card_type": card["card_type"],
                "pages_written": pages_written,
                "bytes_written": len(padded),
            }

    # ------------------------------------------------------------------
    # ISO 14443-4 APDU & Raw RF Exchange
    # ------------------------------------------------------------------
    def send_apdu(self, apdu_hex: str, auto_select: bool = True) -> dict[str, Any]:
        """Send an ISO-DEP APDU command via InDataExchange."""
        with self._lock:
            apdu = parse_hex(apdu_hex)
            if not apdu:
                raise PN532Error("Empty APDU command")
            if auto_select:
                card = self.scan_iso14443a(timeout=0.6)
                if not card:
                    card = self.scan_iso14443b(timeout=0.6)
                if not card:
                    raise PN532Error("No ISO-DEP card detected on reader")

            resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01]) + apdu, timeout=2.0)
            if not resp:
                raise PN532Error("Empty response from InDataExchange")
            status = resp[0]
            if status != 0x00:
                raise PN532Error(PN532_ERRORS.get(status, f"InDataExchange error 0x{status:02X}"), status)

            data = resp[1:]
            sw1 = data[-2] if len(data) >= 2 else 0
            sw2 = data[-1] if len(data) >= 2 else 0
            body = data[:-2] if len(data) >= 2 else data

            return {
                "tx": hex_str(apdu),
                "rx": hex_str(data),
                "data_hex": hex_str(body),
                "data_ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in body),
                "sw": f"{sw1:02X}{sw2:02X}" if len(data) >= 2 else "",
                "sw_desc": decode_sw(sw1, sw2) if len(data) >= 2 else "No SW1/SW2",
            }

    def send_raw_rf(self, raw_hex: str) -> dict[str, Any]:
        """Send raw contactless bytes via InCommunicateThru (0x42)."""
        with self._lock:
            payload = parse_hex(raw_hex)
            if not payload:
                raise PN532Error("Empty raw RF payload")
            resp = self.call(CMD_INCOMMUNICATETHRU, payload, timeout=1.5)
            status = resp[0] if resp else 0xFF
            data = resp[1:] if len(resp) > 1 else b""
            return {
                "status_code": f"0x{status:02X}",
                "status": PN532_ERRORS.get(status, f"0x{status:02X}"),
                "rx_hex": hex_str(data),
                "rx_ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in data),
            }

    # ------------------------------------------------------------------
    # MIFARE Classic Full Restore / Backup Clone Wizard
    # ------------------------------------------------------------------
    def _write_block0_gen1a(self, data16: bytes) -> bool:
        """Write Block 0 via Magic Gen1A backdoor (0x40 7-bit + 0x43 + A0 00 + data16)."""
        try:
            self.call(CMD_INCOMMUNICATETHRU, bytes([0x50, 0x00]), timeout=0.4)
        except Exception:
            pass
        try:
            # Disable CRC, 7-bit frame for 0x40
            self.call(CMD_WRITEREGISTER, bytes([0x63, 0x02, 0x00, 0x63, 0x03, 0x00, 0x63, 0x3D, 0x07]), timeout=0.5)
            r1 = self.call(CMD_INCOMMUNICATETHRU, bytes([0x40]), timeout=0.4)
            self.call(CMD_WRITEREGISTER, bytes([0x63, 0x3D, 0x00]), timeout=0.5)
            if not (len(r1) >= 2 and r1[0] == 0x00 and (r1[1] & 0x0F) == 0x0A):
                return False
            r2 = self.call(CMD_INCOMMUNICATETHRU, bytes([0x43]), timeout=0.4)
            if not (len(r2) >= 2 and r2[0] == 0x00 and (r2[1] & 0x0F) == 0x0A):
                return False
            # Re-enable Tx CRC for MIFARE write command + data
            self.call(CMD_WRITEREGISTER, bytes([0x63, 0x02, 0x80, 0x63, 0x03, 0x00]), timeout=0.5)
            r3 = self.call(CMD_INCOMMUNICATETHRU, bytes([MIFARE_WRITE, 0x00]), timeout=0.5)
            if not (len(r3) >= 2 and r3[0] == 0x00 and (r3[1] & 0x0F) == 0x0A):
                return False
            r4 = self.call(CMD_INCOMMUNICATETHRU, data16, timeout=0.6)
            return len(r4) >= 2 and r4[0] == 0x00 and (r4[1] & 0x0F) == 0x0A
        finally:
            try:
                self.call(CMD_WRITEREGISTER, bytes([0x63, 0x02, 0x80, 0x63, 0x03, 0x80, 0x63, 0x3D, 0x00]), timeout=0.5)
                self.sam_configuration()
            except Exception:
                pass

    def mifare_restore_dump(
        self,
        dump: dict[str, Any],
        target_keys_hex: list[str],
        write_trailers: bool = False,
        write_block0: bool = False,
        gen1a_mode: bool = False,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
    ) -> dict[str, Any]:
        """Write a saved MIFARE dump sector-by-sector onto a blank/target card with verification."""
        with self._lock:
            sectors = dump.get("sectors") or []
            if not sectors:
                raise PN532Error("Dump has no sectors to restore")

            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a target MIFARE Classic card on the reader first")
            uid = bytes.fromhex(card["uid"])

            parsed_keys = []
            for k in target_keys_hex:
                try:
                    kb = parse_hex(k)
                    if len(kb) == 6 and kb not in parsed_keys:
                        parsed_keys.append(kb)
                except ValueError:
                    continue
            if not parsed_keys:
                parsed_keys = [bytes.fromhex(k) for k in DEFAULT_MIFARE_KEYS]

            written = 0
            skipped = 0
            failed = 0
            details: list[dict[str, Any]] = []
            total = len(sectors)

            for idx, sec in enumerate(sectors):
                snum = int(sec.get("sector", idx))
                blocks = sec.get("blocks") or []
                if not blocks:
                    continue
                if progress_cb:
                    progress_cb(idx, total, f"Restoring Sector {snum}...")

                trailer_block = int(blocks[-1]["block"])
                # Authenticate target sector using target_keys (try Key A then Key B)
                authed = False
                for kt in ("A", "B"):
                    for k in parsed_keys:
                        try:
                            if self.mifare_authenticate(uid, trailer_block, kt, k):
                                authed = True
                                break
                            else:
                                self.scan_iso14443a(timeout=0.35)
                        except Exception:
                            self.scan_iso14443a(timeout=0.35)
                    if authed:
                        break

                if not authed:
                    for blk in blocks:
                        failed += 1
                        details.append({"block": blk["block"], "status": "failed", "reason": "Target sector auth failed"})
                    continue

                for blk in blocks:
                    bnum = int(blk["block"])
                    hx = str(blk.get("hex", ""))
                    if "?" in hx or len(hx) != 32:
                        skipped += 1
                        details.append({"block": bnum, "status": "skipped", "reason": "Unreadable source block"})
                        continue
                    raw = bytes.fromhex(hx)
                    is_trailer = bool(blk.get("is_trailer"))
                    is_mfr = bnum == 0

                    if is_mfr:
                        if not write_block0:
                            skipped += 1
                            details.append({"block": 0, "status": "skipped", "reason": "Block 0 skipped (default safe mode)"})
                            continue
                        # Auto-verify BCC for 4-byte UID
                        bcc = raw[0] ^ raw[1] ^ raw[2] ^ raw[3]
                        if bcc != raw[4]:
                            fixed = bytearray(raw)
                            fixed[4] = bcc
                            raw = bytes(fixed)
                        try:
                            if gen1a_mode:
                                ok = self._write_block0_gen1a(raw)
                                if not ok:
                                    raise PN532Error("Gen1A backdoor rejected Block 0 write")
                                # Re-select card after Gen1A write
                                new_card = self.scan_iso14443a(timeout=0.6)
                                if new_card:
                                    uid = bytes.fromhex(new_card["uid"])
                            else:
                                self.mifare_write_block(0, raw)
                            written += 1
                            details.append({"block": 0, "status": "written", "reason": "Block 0 written"})
                        except Exception as e:
                            failed += 1
                            details.append({"block": 0, "status": "failed", "reason": str(e)})
                        continue

                    if is_trailer:
                        if not write_trailers:
                            skipped += 1
                            details.append({"block": bnum, "status": "skipped", "reason": "Trailer skipped (safe mode)"})
                            continue
                        acc = decode_access_bits(raw)
                        if not acc["valid"]:
                            skipped += 1
                            details.append({"block": bnum, "status": "skipped", "reason": "Blocked invalid access bits"})
                            continue

                    try:
                        self.mifare_write_block(bnum, raw)
                        written += 1
                        details.append({"block": bnum, "status": "written"})
                    except Exception as e:
                        failed += 1
                        details.append({"block": bnum, "status": "failed", "reason": str(e)})

            if progress_cb:
                progress_cb(total, total, "Restore complete")

            return {
                "target_uid": uid.hex().upper(),
                "written": written,
                "skipped": skipped,
                "failed": failed,
                "details": details,
            }

    # ------------------------------------------------------------------
    # MIFARE DESFire (ISO 7816 Wrapped Native Commands)
    # ------------------------------------------------------------------
    def _desfire_cmd(self, ins: int, data: bytes = b"") -> tuple[bytes, str]:
        """Execute a wrapped DESFire APDU (90 <INS> 00 00 [Lc Data] 00) and auto-chain 91 AF frames."""
        def make_apdu(code: int, payload: bytes) -> bytes:
            if payload:
                return bytes([0x90, code, 0x00, 0x00, len(payload)]) + payload + bytes([0x00])
            return bytes([0x90, code, 0x00, 0x00, 0x00])

        out = bytearray()
        cur_apdu = make_apdu(ins, data)
        for _ in range(32):
            resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01]) + cur_apdu, timeout=2.0)
            if not resp or resp[0] != 0x00:
                code = resp[0] if resp else 0xFF
                raise PN532Error(PN532_ERRORS.get(code, f"DESFire RF error 0x{code:02X}"), code)
            body = resp[1:]
            if len(body) < 2:
                raise PN532Error("Truncated DESFire response")
            sw = f"{body[-2]:02X}{body[-1]:02X}"
            out.extend(body[:-2])
            if sw == "91AF":
                cur_apdu = make_apdu(0xAF, b"")
                continue
            return bytes(out), sw
        raise PN532Error("DESFire response exceeded 32 frames")

    def desfire_get_version(self) -> dict[str, Any]:
        """Select PICC master and fetch full 28-byte DESFire GetVersion info."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a MIFARE DESFire card on the reader first")
            # Select Master Application (000000)
            try:
                self._desfire_cmd(0x5A, b"\x00\x00\x00")
            except Exception:
                pass

            raw, sw = self._desfire_cmd(0x60)
            if sw != "9100" or len(raw) < 28:
                raise PN532Error(f"DESFire GetVersion failed (SW={sw}, len={len(raw)})")

            hw_vendor, hw_type, hw_sub, hw_maj, hw_min, hw_size, hw_proto = raw[0:7]
            sw_vendor, sw_type, sw_sub, sw_maj, sw_min, sw_size, sw_proto = raw[7:14]
            uid = raw[14:21]
            batch = raw[21:26]
            prod_week = raw[26]
            prod_year = 2000 + ((raw[27] >> 4) * 10 + (raw[27] & 0x0F))

            size_bytes = 1 << (hw_size >> 1) if hw_size else 0
            size_label = f"{size_bytes // 1024} KB" if size_bytes >= 1024 else f"{size_bytes} B"
            ev_map = {0: "DESFire (MF3ICD40)", 1: "DESFire EV1", 2: "DESFire EV2", 3: "DESFire EV3"}
            gen = ev_map.get(hw_maj, f"DESFire (HW v{hw_maj}.{hw_min})")

            return {
                "card": card,
                "generation": gen,
                "hw_version": f"{hw_maj}.{hw_min}",
                "sw_version": f"{sw_maj}.{sw_min}",
                "storage": size_label,
                "uid": uid.hex().upper(),
                "batch": batch.hex().upper(),
                "production": f"Week {prod_week:02X}, {prod_year}",
                "raw": raw.hex().upper(),
            }

    def desfire_list_apps(self) -> dict[str, Any]:
        """List all 3-byte Application IDs (AIDs) on a MIFARE DESFire card."""
        with self._lock:
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a MIFARE DESFire card on the reader first")
            self._desfire_cmd(0x5A, b"\x00\x00\x00")
            raw, sw = self._desfire_cmd(0x6A)
            if sw != "9100":
                raise PN532Error(f"GetApplicationIDs failed (SW={sw})")
            aids = [raw[i : i + 3].hex().upper() for i in range(0, len(raw) - (len(raw) % 3), 3)]
            return {"uid": card["uid"], "applications": aids}

    def desfire_inspect_app(self, aid_hex: str) -> dict[str, Any]:
        """Select an AID, list all File IDs, and fetch each file's settings."""
        with self._lock:
            aid = parse_hex(aid_hex)
            if len(aid) != 3:
                raise PN532Error("DESFire AID must be exactly 3 bytes (6 hex chars)")
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a MIFARE DESFire card on the reader first")
            _, sw = self._desfire_cmd(0x5A, aid)
            if sw != "9100":
                raise PN532Error(f"SelectApplication {aid_hex} failed (SW={sw})")

            fids_raw, sw = self._desfire_cmd(0x6F)
            if sw != "9100":
                raise PN532Error(f"GetFileIDs failed (SW={sw} — may require app authentication)")

            file_type_names = {
                0x00: "Standard Data",
                0x01: "Backup Data",
                0x02: "Value File",
                0x03: "Linear Record",
                0x04: "Cyclic Record",
            }
            comm_names = {0x00: "Plain", 0x01: "MAC", 0x03: "Enciphered"}

            files = []
            for fid in fids_raw:
                entry: dict[str, Any] = {"file_id": fid, "file_id_hex": f"{fid:02X}"}
                try:
                    fs, fsw = self._desfire_cmd(0xF5, bytes([fid]))
                    if fsw == "9100" and len(fs) >= 4:
                        ftype = fs[0]
                        comm = fs[1] & 0x03
                        access = fs[2:4].hex().upper()
                        entry["type_code"] = ftype
                        entry["type"] = file_type_names.get(ftype, f"Type 0x{ftype:02X}")
                        entry["comm"] = comm_names.get(comm, f"0x{comm:02X}")
                        entry["access_rights"] = access
                        if ftype in (0x00, 0x01) and len(fs) >= 7:
                            entry["size"] = int.from_bytes(fs[4:7], "little")
                        elif ftype in (0x03, 0x04) and len(fs) >= 13:
                            entry["record_size"] = int.from_bytes(fs[4:7], "little")
                            entry["max_records"] = int.from_bytes(fs[7:10], "little")
                            entry["cur_records"] = int.from_bytes(fs[10:13], "little")
                        entry["raw_settings"] = fs.hex().upper()
                    else:
                        entry["error"] = f"GetFileSettings SW={fsw}"
                except Exception as e:
                    entry["error"] = str(e)
                files.append(entry)

            return {"aid": aid.hex().upper(), "files": files}

    def desfire_read_file(self, aid_hex: str, file_id: int, file_type: int = 0, offset: int = 0, length: int = 0) -> dict[str, Any]:
        """Read an open/free-read DESFire file (Standard/Backup/Value/Record)."""
        with self._lock:
            aid = parse_hex(aid_hex)
            card = self.scan_iso14443a(timeout=0.8)
            if not card:
                raise PN532Error("Place a MIFARE DESFire card on the reader first")
            _, sw = self._desfire_cmd(0x5A, aid)
            if sw != "9100":
                raise PN532Error(f"SelectApplication failed (SW={sw})")

            if file_type == 0x02:  # Value file
                raw, sw = self._desfire_cmd(0x6C, bytes([file_id]))
                if sw != "9100":
                    raise PN532Error(f"GetValue failed (SW={sw} — authentication may be required)")
                val = struct.unpack("<i", raw[:4])[0] if len(raw) >= 4 else 0
                return {"file_id": file_id, "value": val, "hex": raw.hex().upper(), "ascii": str(val)}
            elif file_type in (0x03, 0x04):  # Record file
                params = bytes([file_id]) + offset.to_bytes(3, "little") + length.to_bytes(3, "little")
                raw, sw = self._desfire_cmd(0xBB, params)
            else:  # Standard / Backup data file
                params = bytes([file_id]) + offset.to_bytes(3, "little") + length.to_bytes(3, "little")
                raw, sw = self._desfire_cmd(0xBD, params)

            if sw != "9100":
                raise PN532Error(f"Read file {file_id} failed (SW={sw} — file may require authentication)")

            return {
                "file_id": file_id,
                "length": len(raw),
                "hex": raw.hex().upper(),
                "ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in raw),
            }

    # ------------------------------------------------------------------
    # Sony FeliCa (ISO 18092) Explorer & Suica/PASMO History Parser
    # ------------------------------------------------------------------
    def felica_inspect(self, baud: int = 212) -> dict[str, Any]:
        """Poll FeliCa card and query its System Codes (cmd 0x0C)."""
        with self._lock:
            card = self.scan_felica(baud=baud, timeout=0.8)
            if not card:
                raise PN532Error(f"No FeliCa ({baud} kbps) card detected on reader")
            idm = bytes.fromhex(card["idm"])

            system_codes = []
            if card.get("system_code"):
                system_codes.append(card["system_code"])
            try:
                # Request System Code: [len=10, cmd=0x0C, IDm(8)]
                req = bytes([10, 0x0C]) + idm
                resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01]) + req, timeout=1.0)
                if resp and resp[0] == 0x00 and len(resp) >= 12 and resp[2] == 0x0D:
                    count = resp[11]
                    for i in range(count):
                        pos = 12 + i * 2
                        if pos + 2 <= len(resp):
                            sc = resp[pos : pos + 2].hex().upper()
                            if sc not in system_codes:
                                system_codes.append(sc)
            except Exception:
                pass

            card["system_codes"] = system_codes
            return card

    def felica_read_blocks(
        self, service_code_hex: str = "090F", start_block: int = 0, count: int = 10, baud: int = 212
    ) -> dict[str, Any]:
        """Read unencrypted 16-byte FeliCa blocks via Read Without Encryption (0x06)."""
        with self._lock:
            sc_bytes = parse_hex(service_code_hex)
            if len(sc_bytes) != 2:
                raise PN532Error("FeliCa Service Code must be 2 bytes (e.g. 090F)")
            card = self.scan_felica(baud=baud, timeout=0.8)
            if not card:
                raise PN532Error(f"No FeliCa ({baud} kbps) card detected on reader")
            idm = bytes.fromhex(card["idm"])
            # FeliCa transmits service code in little-endian byte order!
            sc_le = bytes([sc_bytes[1], sc_bytes[0]])

            blocks_out = []
            suica_rides = []
            count = max(1, min(count, 20))

            # Read in chunks of 4 blocks for maximum card compatibility
            idx = 0
            while idx < count:
                chunk_n = min(4, count - idx)
                blk_list = bytearray()
                for b in range(start_block + idx, start_block + idx + chunk_n):
                    blk_list.extend([0x80, b & 0xFF])  # 2-byte block element, service index 0

                body = bytes([0x06]) + idm + bytes([0x01]) + sc_le + bytes([chunk_n]) + bytes(blk_list)
                req = bytes([len(body) + 1]) + body
                resp = self.call(CMD_INDATAEXCHANGE, bytes([0x01]) + req, timeout=1.2)
                if not resp or resp[0] != 0x00 or len(resp) < 13:
                    raise PN532Error("FeliCa Read Without Encryption failed (service may not exist or requires auth)")
                # resp[1]=len, resp[2]=0x07, resp[3:11]=IDm, resp[11]=SF1, resp[12]=SF2, resp[13]=num_blocks, resp[14:]=data
                sf1, sf2 = resp[11], resp[12]
                if sf1 != 0x00 or sf2 != 0x00:
                    raise PN532Error(f"FeliCa returned status flags SF1=0x{sf1:02X}, SF2=0x{sf2:02X}")
                n_ret = resp[13]
                data_start = 14
                for j in range(n_ret):
                    braw = resp[data_start + j * 16 : data_start + (j + 1) * 16]
                    if len(braw) < 16:
                        break
                    bnum = start_block + idx + j
                    blocks_out.append({
                        "block": bnum,
                        "hex": braw.hex().upper(),
                        "ascii": "".join(chr(x) if 32 <= x <= 126 else "." for x in braw),
                    })
                    # Auto-parse Suica / PASMO / ICOCA ride history (service 0x090F)
                    if service_code_hex.upper() == "090F" and any(braw):
                        date_raw = (braw[4] << 8) | braw[5]
                        yr = 2000 + ((date_raw >> 9) & 0x7F)
                        mo = (date_raw >> 5) & 0x0F
                        dy = date_raw & 0x1F
                        balance_yen = braw[10] | (braw[11] << 8)
                        proc_map = {
                            1: "Fare Exit", 2: "Charge / Top-up", 3: "Ticket Purchase",
                            7: "New Card", 13: "Bus / Tram", 20: "Auto-Charge",
                            70: "Retail Purchase", 72: "Point Charge",
                        }
                        suica_rides.append({
                            "block": bnum,
                            "date": f"{yr:04d}-{mo:02d}-{dy:02d}" if mo and dy else "—",
                            "process": proc_map.get(braw[1], f"Code 0x{braw[1]:02X}"),
                            "balance_yen": balance_yen,
                            "in_station": f"{braw[6]:02X}-{braw[7]:02X}",
                            "out_station": f"{braw[8]:02X}-{braw[9]:02X}",
                        })
                idx += chunk_n

            return {
                "card": card,
                "service_code": service_code_hex.upper(),
                "blocks": blocks_out,
                "suica_history": suica_rides,
            }
