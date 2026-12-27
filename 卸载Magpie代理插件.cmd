@echo off
chcp 65001 >nul
setlocal
set "PLUGIN_DIR=%~dp0"
if "%PLUGIN_DIR:~-1%"=="\" set "PLUGIN_DIR=%PLUGIN_DIR:~0,-1%"

echo 正在从 Magpie 移除 Magpie Proxy 插件...
magpie plugin rm "%PLUGIN_DIR%"
if errorlevel 1 (
  magpie plugin rm magpie-proxy
)
echo.
pause
