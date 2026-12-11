@echo off
cd /d "%~dp0"
if not exist "dist\ExeSigScanner.jar" (
    call "%~dp0build.bat"
    if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
)
java -Dfile.encoding=UTF-8 -jar "dist\ExeSigScanner.jar" %*
