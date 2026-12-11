@echo off
cd /d "%~dp0"
call "%~dp0gradlew.bat" clean build javadoc --no-daemon
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Gradle build failed with exit code %ERRORLEVEL%.
    exit /b %ERRORLEVEL%
)
if not exist "dist" mkdir "dist"
copy /Y "build\libs\ExeSigScanner.jar" "dist\ExeSigScanner.jar" >nul
echo [OK] Build succeeded: dist\ExeSigScanner.jar and docs\javadoc\index.html
