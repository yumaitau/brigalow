# escape=`
# Tries one PowerShell script on real Windows, then stops. Run it with no route out and no cloud identity attached.
# Windows Server 2022, because Azure Container Instances doesn't reliably have room for 2025. Rebuild monthly for updates.
FROM mcr.microsoft.com/windows/servercore:ltsc2022 AS sandbox
COPY Supervisor.cs C:/supervisor/
# The compiler comes with Windows, so nothing has to be downloaded.
RUN C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize /platform:x64 /out:C:\supervisor\supervisor.exe /r:System.Web.Extensions.dll /r:System.ServiceProcess.dll C:\supervisor\Supervisor.cs `
    && del C:\supervisor\Supervisor.cs `
    && icacls C:\supervisor /inheritance:r /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-18:(OI)(CI)F /q
# PowerShell says what it runs, with what each command was really given. The supervisor records it.
RUN reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging /v EnableModuleLogging /t REG_DWORD /d 1 /f `
    && reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames /v * /t REG_SZ /d * /f `
    && sc config seclogon start= demand
EXPOSE 8088
CMD ["C:\\supervisor\\supervisor.exe"]

# Every build runs these tests, so an image that fails them is never made.
FROM sandbox AS test
COPY test.ps1 C:/test/
RUN powershell -NoProfile -ExecutionPolicy Bypass -File C:\test\test.ps1

FROM sandbox
