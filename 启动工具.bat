@echo off
chcp 65001 >nul
cd /d "%~dp0"
title NemesIIS 应急检测台 v2.1 - NEMES-IIS
echo ============================================================
echo   NEMES-IIS . NemesIIS 应急检测台  v2.1
echo   CVE-2026-142748  IIS + ASP.NET 预认证 RCE 检测
echo ------------------------------------------------------------
echo   界面是本机 Web 渲染窗口，关闭本窗口即退出工具
echo ============================================================
echo.
py -3 server.py
if errorlevel 1 (
  echo.
  echo 启动失败，请确认已安装 Python 3.9 以上版本。
  pause
)
