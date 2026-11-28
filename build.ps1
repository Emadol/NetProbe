# Builds dist\NetProbe.exe (single file, no console window).
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install --quiet customtkinter pillow psutil fpdf2 pyinstaller
python tools\merge_db.py
python -c "from app.ui.icons import app_icon_image; app_icon_image(256).save('app/data/netprobe.ico', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"

python -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name NetProbe `
  --icon app\data\netprobe.ico `
  --collect-data customtkinter `
  --add-data "app\data\ports.json;app\data" `
  --add-data "app\data\oui.json;app\data" `
  --add-data "app\data\malware_hints.json;app\data" `
  --add-data "app\data\netprobe.ico;app\data" `
  --exclude-module pytest `
  app\main.py

Write-Host "Creato: $PSScriptRoot\dist\NetProbe.exe"
