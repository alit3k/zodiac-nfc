"""
Built-in Offline PL2303HXA Driver Manager for Zodiac NFC
Detects missing or blocked ("PHASED OUT SINCE 2012") Prolific drivers on Windows
and installs the embedded Microsoft WHQL-signed v3.3.11.152 driver via UAC.
"""

from __future__ import annotations

import ctypes
import json
import shutil
import sys
import time
import winreg
from pathlib import Path
from typing import Any

import serial.tools.list_ports


def get_driver_source_dir() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    else:
        base = Path(__file__).resolve().parent
    return base / "driver" / "pl2303hxa_x64"


def has_bundled_driver() -> bool:
    src = get_driver_source_dir()
    return (src / "ser2pl.inf").is_file() and (src / "ser2pl.cat").is_file() and (src / "ser2pl64.sys").is_file()


def check_pl2303_driver_status() -> dict[str, Any]:
    """Inspect connected COM ports & Windows registry to detect PL2303HXA driver state."""
    bundled = has_bundled_driver()

    # Check active serial ports first (fast, zero subprocesses)
    ports = list(serial.tools.list_ports.comports())
    for p in ports:
        hwid = (p.hwid or "").upper()
        desc = (p.description or "")
        if "067B" in hwid and "2303" in hwid:
            if "PHASED OUT" in desc.upper() or "CONTACT YOUR SUPPLIER" in desc.upper():
                return {
                    "state": "phased_out",
                    "needs_fix": True,
                    "bundled": bundled,
                    "port": p.device,
                    "message": "Windows loaded a newer Prolific driver that blocks PL2303HXA. Click 'Install USB Driver' to switch to the working v3.3.11.152 driver.",
                }
            return {
                "state": "ok",
                "needs_fix": False,
                "bundled": bundled,
                "port": p.device,
                "message": f"PL2303HXA driver is working on {p.device}.",
            }

    # Not showing as a COM port — check Enum\USB\VID_067B&PID_2303 in Registry
    try:
        key_path = r"SYSTEM\CurrentControlSet\Enum\USB\VID_067B&PID_2303"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
            sub_count = winreg.QueryInfoKey(k)[0]
            for i in range(sub_count):
                sub_name = winreg.EnumKey(k, i)
                with winreg.OpenKey(k, sub_name) as sk:
                    try:
                        fname, _ = winreg.QueryValueEx(sk, "FriendlyName")
                    except OSError:
                        fname = ""
                    try:
                        svc, _ = winreg.QueryValueEx(sk, "Service")
                    except OSError:
                        svc = ""
                    if "PHASED OUT" in str(fname).upper() or str(svc).lower() == "ser2pl_1":
                        return {
                            "state": "phased_out",
                            "needs_fix": True,
                            "bundled": bundled,
                            "port": None,
                            "message": "Blocked Prolific driver detected. Click 'Install USB Driver' to apply the built-in v3.3.11.152 driver.",
                        }
            if sub_count > 0:
                return {
                    "state": "missing",
                    "needs_fix": True,
                    "bundled": bundled,
                    "port": None,
                    "message": "Zodiac PL2303HXA reader seen in Windows, but no working COM driver is active. Click 'Install USB Driver'.",
                }
    except OSError:
        pass

    return {
        "state": "not_detected",
        "needs_fix": False,
        "bundled": bundled,
        "port": None,
        "message": "Built-in offline USB driver (PL2303HXA v3.3.11.152) is ready whenever you need it.",
    }


def extract_bundled_driver(target_dir: Path) -> Path:
    """Copy embedded Microsoft WHQL-signed PL2303HXA driver files into a persistent folder."""
    src = get_driver_source_dir()
    if not has_bundled_driver():
        raise FileNotFoundError("Bundled PL2303HXA driver files were not found inside the application.")
    target_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("ser2pl.inf", "ser2pl.cat", "ser2pl64.sys"):
        shutil.copy2(src / fname, target_dir / fname)
    return target_dir / "ser2pl.inf"


def launch_elevated_driver_install(data_dir: Path) -> dict[str, Any]:
    """
    Extract the bundled Microsoft WHQL-signed v3.3.11.152 driver and launch an
    elevated PowerShell installer (triggers standard Windows UAC prompt).
    """
    drv_dir = data_dir / "driver_pl2303hxa"
    inf_path = extract_bundled_driver(drv_dir)
    result_file = drv_dir / "install_result.json"
    if result_file.exists():
        result_file.unlink()

    ps_script = drv_dir / "install_pl2303hxa.ps1"
    # Clean script: stages WHQL INF with pnputil, then binds USB\VID_067B&PID_2303 via newdev.dll
    ps_code = f'''
$ErrorActionPreference = 'Continue'
$inf = '{str(inf_path).replace("'", "''")}'
$outFile = '{str(result_file).replace("'", "''")}'
$result = @{{ ok = $false; step = 'init'; detail = ''; pnputil = '' }}

try {{
    $pnp = & pnputil.exe /add-driver $inf /install 2>&1 | Out-String
    $result.pnputil = $pnp.Trim()
    $result.step = 'staged'

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ZodiacNewDev {{
    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool UpdateDriverForPlugAndPlayDevices(
        IntPtr hwndParent,
        string HardwareId,
        string FullInfPath,
        uint InstallFlags,
        out bool bRebootRequired
    );
}}
"@
    [bool]$reboot = $false
    # INSTALLFLAG_FORCE (1) | INSTALLFLAG_NONINTERACTIVE (4) = 5
    $bound = [ZodiacNewDev]::UpdateDriverForPlugAndPlayDevices([IntPtr]::Zero, 'USB\\VID_067B&PID_2303', $inf, 5, [ref]$reboot)
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()

    if ($bound) {{
        $result.ok = $true
        $result.detail = 'PL2303HXA driver (v3.3.11.152) installed and bound to your Zodiac reader!'
    }} elseif ($err -eq -536870389 -or $err -eq 3758096907 -or $err -eq 259) {{
        # Device not currently plugged in — driver is staged in DriverStore ready for plug-in
        $result.ok = $true
        $result.detail = 'PL2303HXA driver (v3.3.11.152) pre-installed! Plug in your Zodiac reader now.'
    }} else {{
        $result.ok = ($LASTEXITCODE -eq 0)
        $result.detail = if ($result.ok) {{ 'Driver added to Windows Driver Store.' }} else {{ "UpdateDriver returned code $err" }}
    }}
}} catch {{
    $result.ok = $false
    $result.detail = $_.Exception.Message
}}

$result | ConvertTo-Json | Set-Content -Path $outFile -Encoding UTF8
'''
    ps_script.write_text(ps_code.strip(), encoding="utf-8")

    # Launch elevated via standard ShellExecuteW("runas") -> shows normal Windows UAC prompt
    args = f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{ps_script}"'
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", args, str(drv_dir), 0)
    if ret <= 32:
        raise RuntimeError(f"Driver install cancelled or could not start UAC prompt (code {ret}).")

    # Wait up to 25 seconds for the user to approve UAC and the installer to finish
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if result_file.exists():
            try:
                data = json.loads(result_file.read_text(encoding="utf-8-sig"))
                return data
            except Exception:
                pass
        time.sleep(0.35)

    return {
        "ok": True,
        "detail": "Driver installer launched — approve the Windows permission prompt, then click Connect.",
        "pending": True,
    }
