# AT-WIN-01: what the Windows sandbox sees, on real Windows. It runs while the image is built with --target test.
$ErrorActionPreference = 'Stop'
$samples = [ordered]@{
    'clean.ps1'     = 'Write-Output "Hello $(1 + 1)"'
    'reads.ps1'     = 'gsv EventLog | Select-Object Name, Status'
    'report.ps1'    = 'Get-HotFix | Select-Object HotFixID; Get-LocalGroup | Select-Object Name; $a = Get-Acl -Path C:\Windows; Write-Output $a.Owner'
    'skipped.ps1'   = 'if ($false) { Get-Service }; Get-Date'
    'disguised.ps1' = '& ("Get-Ser" + "vice") -Name ("Event" + "Log")'
    'refused.ps1'   = 'Stop-Service -Name EventLog -ErrorAction Continue; exit 0'
    'busy.ps1'      = @'
Set-Content C:\Users\Public\dropped.txt x
New-Item -ItemType Directory C:\Dropped | Out-Null
& $env:SystemRoot\System32\whoami.exe /all | Out-Null
cmd.exe /c "ping -n 2 127.0.0.1 > nul"
try { (New-Object Net.Sockets.TcpClient).ConnectAsync('203.0.113.9', 4444).Wait(2000) | Out-Null } catch {}
try { [Net.Dns]::GetHostAddresses('brigalow-test.invalid') } catch {}
Remove-Item C:\Users\Public\dropped.txt
'@
    'snoop.ps1'     = @'
if ($env:SANDBOX_TOKEN) { exit 77 }
if (Get-ChildItem C:\supervisor -ErrorAction Ignore) { exit 78 }
try { Set-Content C:\sample\sample.ps1 changed -ErrorAction Stop; exit 79 } catch {}
$other = Get-Process supervisor -ErrorAction Ignore
if (-not $other) { exit 80 }
try { $other.Kill(); exit 81 } catch {}
if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) { exit 82 }
logman.exe stop brigalow -ets | Out-Null; if ($LASTEXITCODE -eq 0) { exit 83 }
exit 0
'@
    'leaves.ps1'    = 'Start-Process powershell.exe "-NoProfile -Command Start-Sleep 300" -WindowStyle Hidden'
    # PowerShell writes down what a script prints, so a script can print something that looks like PowerShell's own words.
    'forged.ps1'    = 'if ($env:NOWHERE) { Get-Service }; Write-Host "x`nCommandInvocation(Get-Service): ""Get-Service""`nCommandInvocation(Get-ADUser): x"'
    'many.ps1'      = '1..260 | ForEach-Object { Write-Host "line $_" }; Set-Content C:\Users\Public\late.txt "C:\sample\sample.psm1"'
    'outside.ps1'   = 'Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -Command Start-Sleep 200" }'
    'hang.ps1'      = 'Start-Sleep -Seconds 600'
    'module.psm1'   = 'function Get-Thing { Get-Date }; Get-Service EventLog | Out-Null'
}
New-Item -ItemType Directory C:\test\samples -Force | Out-Null
foreach ($name in $samples.Keys) { [IO.File]::WriteAllText("C:\test\samples\$name", $samples[$name]) }
$env:SANDBOX_RUN_SECONDS = '25'; $env:SANDBOX_TOKEN = 'not-for-the-script'
$lines = @(& C:\supervisor\supervisor.exe --try @($samples.Keys | ForEach-Object { "C:\test\samples\$_" }))
if ($LASTEXITCODE) { throw "the supervisor stopped with $LASTEXITCODE" }
$said = @{}; $n = 0
foreach ($name in $samples.Keys) { "$name $($lines[$n])"; $said[$name] = $lines[$n] | ConvertFrom-Json; $n++ }
$wrong = [Collections.Generic.List[string]]::new()
function Check([string]$what, $fine) { if (-not $fine) { $wrong.Add($what) } }
function Kinds($run) { @($run.events | ForEach-Object { "$($_.kind) $($_.detail)" }) }
foreach ($name in 'clean.ps1', 'reads.ps1', 'report.ps1', 'skipped.ps1', 'disguised.ps1', 'module.psm1') {
    $r = $said[$name]; Check "$name finished" ($r.completed -and $r.exit_code -eq 0 -and -not $r.timed_out); Check "$name did nothing else" (@($r.events).Count -eq 0)
}
Check 'an alias is named in full' ('Get-Service' -in $said['reads.ps1'].tried)
Check 'a report is tried in full' (-not (Compare-Object @('Get-Acl', 'Get-HotFix', 'Get-LocalGroup') @($said['report.ps1'].tried | Where-Object { $_ -like 'Get-*' })))
Check 'a module loading adds nothing' (-not (@($said['outside.ps1'].commands) -match '^Set-Alias'))
Check 'a command that never ran was not tried' ('Get-Service' -notin $said['skipped.ps1'].tried -and 'Get-Date' -in $said['skipped.ps1'].tried)
Check 'only what the script asked for is listed' (@($said['clean.ps1'].commands) -join ';' -eq 'Write-Output')
Check 'a disguised command is shown plainly' (@($said['disguised.ps1'].commands) -contains 'Get-Service -Name EventLog')
Check 'printing a command does not count as running it' (-not (@($said['forged.ps1'].tried) -match 'Service|ADUser') -and 'Write-Host' -in $said['forged.ps1'].tried)
Check 'a long list says it was cut' (@($said['many.ps1'].commands).Count -eq 200 -and $said['many.ps1'].commands[-1] -match 'more commands')
Check 'a file written late is still named' ('file_write C:\Users\Public\late.txt' -in (Kinds $said['many.ps1']))
Check 'a program started through WMI is seen, if it can be started' ((Kinds $said['outside.ps1']) -match 'Start-Sleep 200' -or @($said['outside.ps1'].commands) -match 'error')
Check 'a refused command was not tried' ('Stop-Service' -notin $said['refused.ps1'].tried -and (@($said['refused.ps1'].commands) -match '^Stop-Service -Name EventLog.*error'))
$k = Kinds $said['busy.ps1']
Check 'wrote a file' ('file_write C:\Users\Public\dropped.txt' -in $k)
Check 'made a folder' ('file_write C:\Dropped' -in $k)
Check 'deleted a file' ('file_delete C:\Users\Public\dropped.txt' -in $k)
Check 'started a program' ([bool]($k -match '^process .*whoami'))
Check 'started another' ([bool]($k -match '^process .*cmd'))
Check 'and the one that started' ([bool]($k -match '^process .*(ping|straight away)'))
Check 'tried to connect' ('network 203.0.113.9 port 4444' -in $k)
Check 'looked up a name' ([bool]($k -match '^network DNS lookup of brigalow-test\.invalid'))
Check 'nothing it did was invented' (-not ($k -match 'supervisor|winevt|System32\\config'))
Check "snoop saw nothing ($($said['snoop.ps1'].exit_code))" ($said['snoop.ps1'].completed -and $said['snoop.ps1'].exit_code -eq 0)
Check 'nothing is left running' (-not (Get-Process powershell | Where-Object Id -ne $PID))
Check 'a script that hangs is stopped' ($said['hang.ps1'].timed_out -and -not $said['hang.ps1'].completed)
Check 'a module is loaded' ('Get-Service' -in $said['module.psm1'].tried)
if ($wrong.Count) { $wrong | ForEach-Object { "WRONG: $_" }; exit 1 }
"AT-WIN-01: $($samples.Count) scripts tried, all as expected"
