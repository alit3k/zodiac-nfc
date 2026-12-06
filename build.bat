@echo off
title Build ZodiacNFC.exe
cd /d "%~dp0"
python -m pip install -r requirements.txt pyinstaller
if exist "driver\pl2303hxa_x64\ser2pl.inf" (
    python -m PyInstaller --noconfirm --onefile --noconsole --name "ZodiacNFC" --add-data "static;static" --add-data "driver;driver" --hidden-import serial.tools.list_ports_windows server.py
) else (
    python -m PyInstaller --noconfirm --onefile --noconsole --name "ZodiacNFC" --add-data "static;static" --hidden-import serial.tools.list_ports_windows server.py
)
echo.
echo Build complete: dist\ZodiacNFC.exe
pause
