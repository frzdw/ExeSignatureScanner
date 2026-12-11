@echo off
cd /d "%~dp0"
chcp 65001 >nul
call "%~dp0gradlew.bat" test --no-daemon --rerun-tasks
