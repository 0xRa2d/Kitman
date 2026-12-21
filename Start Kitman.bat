@echo off
cd /d "%~dp0"
rem first run: make a local venv with the optional extras (Office / PDF files, OCR, export)
if not exist "%~dp0venv\Scripts\pythonw.exe" (
    where py >nul 2>nul && ( py -3 -m venv venv ) || ( python -m venv venv )
    if not exist "%~dp0venv\Scripts\pythonw.exe" goto :nopython
    echo Installing the optional extras, this takes a minute the first time...
    "%~dp0venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
    "%~dp0venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
)
start "" "%~dp0venv\Scripts\pythonw.exe" "%~dp0Kitman.py"
exit /b

:nopython
echo.
echo  Kitman needs Python 3.10 or newer.
echo  Get it from https://www.python.org/downloads/  (tick "Add python.exe to PATH")
echo  then run this file again.
echo.
pause
