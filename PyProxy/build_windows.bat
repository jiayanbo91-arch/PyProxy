@echo off
chcp 65001 >nul
setlocal
py -m pip install --upgrade pip
py -m pip install -r requirements.txt pyinstaller
if not exist sing-box.exe (
  echo [错误] 未找到 sing-box.exe。
  echo 请从 https://github.com/SagerNet/sing-box/releases 下载 Windows amd64 核心，并放在本目录。
  pause
  exit /b 1
)
pyinstaller --noconfirm --clean --onefile --windowed --name PyProxy --collect-all customtkinter main.py
if errorlevel 1 (
  echo [错误] PyInstaller 构建失败。
  pause
  exit /b 1
)
if not exist dist mkdir dist
copy /Y sing-box.exe dist\sing-box.exe >nul
copy /Y README.md dist\使用说明-README.md >nul
echo.
echo 构建成功：dist\PyProxy.exe
echo 请将 dist 文件夹整体复制到目标电脑，不要单独移动 EXE。
pause
