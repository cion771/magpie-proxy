@echo off
chcp 65001 >nul
setlocal
set "PLUGIN_DIR=%~dp0"
if "%PLUGIN_DIR:~-1%"=="\" set "PLUGIN_DIR=%PLUGIN_DIR:~0,-1%"

echo ==================================================
echo   正在将 Magpie Proxy 安装到 Magpie...
echo   插件目录: %PLUGIN_DIR%
echo ==================================================
echo.

where magpie >nul 2>nul
if errorlevel 1 (
  echo [错误] 未在 PATH 中找到 magpie 命令。
  echo 请确认已安装 Magpie，或手动在终端运行：
  echo   magpie plugin add "%PLUGIN_DIR%"
  echo.
  pause
  exit /b 1
)

magpie plugin add "%PLUGIN_DIR%"
if errorlevel 1 (
  echo.
  echo [失败] 安装未成功，请查看上方报错信息。
  pause
  exit /b 1
)

echo.
echo [成功] 已安装 Magpie Proxy！
echo 打开 Magpie 左侧边栏的「代理」页面即可使用。
echo （仅代理 Magpie 内部网络连接，不会修改系统代理）
echo.
pause
