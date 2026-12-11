@echo off
rem NemesIISGuard derleme betigi: Windows ile gelen C# derleyicisini kullanir, ek kurulum gerekmez.
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo HATA: csc.exe bulunamadi. .NET Framework 4.x kurulu olmali.
  exit /b 1
)
"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /optimize+ /warn:3 ^
  /out:"%~dp0NemesIISGuard.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Xml.dll /r:Microsoft.CSharp.dll ^
  "%~dp0src\*.cs"
if errorlevel 1 exit /b 1
echo Derlendi: %~dp0NemesIISGuard.exe
certutil -hashfile "%~dp0NemesIISGuard.exe" SHA256
