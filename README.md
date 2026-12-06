# Zodiac NFC

A simple, offline, Flipper Zero style desktop app for **Zodiac v1.6** and any **NXP PN532** (Firmware v1.6) 13.56 MHz USB-UART NFC / RFID reader.

Designed for everyday users and customers with zero hex jargon, clean Light and Dark themes, Flipper Zero `.nfc` file compatibility, and a built-in one-click USB driver helper for Windows 10/11.

## Features

- **One-Click Auto Read Card:** Tap any 13.56 MHz card and let the app automatically detect and read it (MIFARE Classic 1K/4K/Mini sectors, NTAG213/215/216 smart records, MIFARE DESFire version and apps, or Sony FeliCa / Suica / PASMO balance).
- **Guided 3-Step Card Copy Wizard:**
  1. Tap an original card, pick a saved card from **My Cards**, or import a Flipper Zero `.nfc` / `.mfd` file.
  2. Tap a blank card for automatic compatibility checking (including Magic Gen1A UID-writable detection).
  3. Copy and verify with live progress and built-in protection against corrupting sector trailers.
- **My Cards Wallet + Flipper Zero `.nfc` Support:** Save cards with custom names, categories, notes, and color themes. Import and export standard **Flipper Zero v4 `.nfc`** files and `.mfd` binary dumps.
- **Easy Smart Tag Maker (For Phones):** Program NTAG213/215/216 stickers or cards for **Share Wi-Fi**, **Website / Social Links**, **Digital Business Cards (vCard)**, or **Quick Notes** with a live smartphone preview.
- **Built-In PL2303HXA Driver Fixer (Windows 10/11):** Automatically detects the Prolific *"PL2303HXA PHASED OUT SINCE 2012"* driver block and installs the working legacy `v3.3.11.152` driver offline in one click (when bundled in the release `.exe`).

## Supported Hardware

- **Reader Controller:** NXP PN532 (Firmware v1.6, High-Speed UART @ 115200 baud)
- **USB Bridge:** Prolific PL2303HXA (auto-detected) or any standard USB-to-TTL serial bridge (CP2102, CH340, FT232)
- **Protocols:** ISO/IEC 14443-A, ISO/IEC 14443-B, ISO 18092 (FeliCa 212/424 kbps)
- **OS:** Windows 10 / Windows 11 (64-bit)

> Note: PN532 is a 13.56 MHz HF reader/writer. It does not read 125 kHz LF proximity keyfobs.

## Quick Start

### Option 1: Standalone Windows App (Recommended)
1. Download **`ZodiacNFC.exe`** from the [Releases](../../releases) page.
2. Plug in your Zodiac v1.6 / PN532 USB reader and double-click **`ZodiacNFC.exe`**.
3. If Windows shows a missing or blocked Prolific driver banner, click **Install USB Driver (1-Click)** and approve the Windows UAC prompt.

### Option 2: Run from Source
```bash
git clone https://github.com/alit3k/zodiac-nfc.git
cd zodiac-nfc
pip install -r requirements.txt
python server.py
```

### Build Your Own Standalone `.exe`
Run `build.bat` (or run PyInstaller manually):
```bash
pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm --onefile --noconsole --name "ZodiacNFC" --add-data "static;static" --hidden-import serial.tools.list_ports_windows server.py
```

## Project Structure

- `server.py` - Localhost HTTP API (`127.0.0.1:8765`), auto-read engine, copy wizard, and card wallet
- `pn532.py` - Pure-Python PN532 HSU protocol driver (ISO14443-A/B, FeliCa, MIFARE Classic, NTAG, DESFire, diagnostics)
- `ndef.py` - Pure-Python Type 2 NDEF TLV parser and encoder (URI, Text, Wi-Fi WSC, vCard)
- `flipper_nfc.py` - Flipper Zero v4 `.nfc` file importer and exporter
- `driver_manager.py` - Windows PL2303HXA driver status detector and UAC installer helper
- `static/` - Modern Dark/Light desktop web UI (`index.html`, `style.css`, `app.js`)

## Responsible Use

Use this software only with cards, tags, and access systems that you own or have explicit permission to read, back up, or test.

## License

MIT License. See [LICENSE](LICENSE).
