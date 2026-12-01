@echo off
rem Windows: double-click this file to set everything up and start the shop.
cd /d "%~dp0"
if not exist .venv\Scripts\activate.bat py -3 -m venv .venv 2>nul
if not exist .venv\Scripts\activate.bat python -m venv .venv 2>nul
if not exist .venv\Scripts\activate.bat goto nopython
call .venv\Scripts\activate.bat
pip install -q --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto nopip
python app.py
pause
exit /b
:nopython
echo Python 3 is needed. Install it from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH" during the install, then run this file again.
pause
exit /b
:nopip
echo Could not install Flask. Check your internet connection and try again.
pause
