@echo off
rem Windows attacker part: challenges 1, 2, 3 and 5.  Usage: windows.cmd 192.168.56.101
if "%~1"=="" (echo Usage: windows.cmd METASPLOITABLE_IP & exit /b 1)
set T1=%~1
set OUT=%~dp0..\evidence\raw\C01_windows.txt
call :go > "%OUT%" 2>&1
type "%OUT%"
echo Saved to %OUT%
exit /b
:go
echo === Windows attacker: %COMPUTERNAME% %DATE% %TIME% ===
echo.
echo C:\^> nbtstat -a %T1%
nbtstat -a %T1%
echo.
echo C:\^> nbtstat -A %T1%
nbtstat -A %T1%
echo.
echo C:\^> ping -n 4 %T1%
ping -n 4 %T1%
echo.
echo C:\^> nslookup cloudflare.com
nslookup cloudflare.com
echo.
echo C:\^> nmap -F %T1%
nmap -F %T1%
exit /b
