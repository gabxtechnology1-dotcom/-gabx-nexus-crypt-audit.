@echo off
cd /d "%~dp0"
echo GABX NEXUS-CRYPT GNX-01 v0.11.6
python gnx_gui.py
if errorlevel 1 pause
