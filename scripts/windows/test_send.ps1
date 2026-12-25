<#
Tests Send-ForSigning.ps1 against a stand-in for Brigalow. It changes nothing outside a temporary folder. Needs Python.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'Send-ForSigning.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ('send-' + [guid]::NewGuid())
$from = Join-Path $work 'To sign'
$to = Join-Path $work 'Signed'
foreach ($folder in 'Finance/Month end', 'Odd [names]', 'node_modules/thing', 'Old') { [void] [IO.Directory]::CreateDirectory((Join-Path $from $folder)) }
$org = [string] [guid]::NewGuid()
$project = [string] [guid]::NewGuid()
$fails = @()
function Check([string] $What, [bool] $Good) {
    if ($Good) { "ok    $What" } else { "FAIL  $What"; $script:fails += $What }
}
$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = @(Get-Command python3, python -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*WindowsApps*' })[0].Source
$start.Arguments = '"{0}" {1} {2}' -f (Join-Path $PSScriptRoot 'test_send_server.py'), $org, $project
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$server = [Diagnostics.Process]::Start($start)
$before = $env:BRIGALOW_TOKEN
$path = $env:PATH
try {
    $site = "http://127.0.0.1:$($server.StandardOutput.ReadLine())"
    $write = { param($Name, $Text) [IO.File]::WriteAllText((Join-Path $from $Name), $Text) }
    $control = { param($What) (Invoke-WebRequest -UseBasicParsing "$site/control/$What").Content }
    $log = { $all = & $control 'log' | ConvertFrom-Json; [void] (& $control 'clear'); $all | ForEach-Object { $_ } }
    $odd = 'caf' + [char] 0xe9 + ' & ' + [char] 0x65e5 + '.ps1'
    & $write 'Get-Total.ps1' "Get-Date`r`n"
    & $write 'Finance/Month end/Restart.ps1' "RISKY`r`n"
    & $write 'Finance/Virus.ps1' "VIRUS`r`n"
    & $write "Odd [names]/$odd" "Get-Host`r`n"
    & $write 'Odd [names]/=1+1.ps1' "1`r`n"
    & $write 'Odd [names]/Unlucky.ps1' "UNLUCKY`r`n"
    & $write 'Old/Start.bat' 'echo'
    & $write 'Old/Signed.ps1' "Get-Date`r`n# SIG # Begin signature block`r`n"
    & $write 'Old/notes.txt' 'nothing'
    & $write 'node_modules/thing/other.ps1' 'not ours'
    & $write '~$Budget.xlsm' 'left behind by Office'
    & $write 'Huge.ps1' ('#' * (20MB + 1))
    $originals = Get-ChildItem $from -Recurse -File -Force | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash + $_.LastWriteTimeUtc.Ticks }

    # Each run is a new process, like the real thing, so its exit code is what a scheduled task would see.
    $shell = (Get-Process -Id $PID).Path
    $run = {
        param([string[]] $More = @(), [string] $Out = $to, [string] $In = $from, [string] $At = $site)
        # Windows PowerShell stops at anything a program writes to its error output, even when it's being collected.
        $ErrorActionPreference = 'Continue'
        $said = & $shell -NoProfile -ExecutionPolicy Bypass -File $tool -Folder $In -SignedFolder $Out -Server $At -Organisation $org -Project $project -Every 1 @More 2>&1 | Out-String
        [pscustomobject] @{ Said = $said; Code = $LASTEXITCODE }
    }
    $results = { param($In = $to) $all = @{}; foreach ($row in Import-Csv -LiteralPath (Join-Path $In 'Signing results.csv')) { $all[$row.File] = $row }; $all }
    $copy = { param($Name, $In = $to) $file = Join-Path $In $Name; if ([IO.File]::Exists($file)) { [IO.File]::ReadAllText($file) } else { '' } }

    $env:BRIGALOW_TOKEN = 'something else'
    $bad = & $run
    Check 'something that isn''t a token is refused' ($bad.Code -eq 1 -and $bad.Said -like '*starts with brg_*' -and -not [IO.Directory]::Exists($to))
    $env:BRIGALOW_TOKEN = "brg_$org.expired"
    $bad = & $run
    Check 'an expired token says so' ($bad.Code -eq 1 -and $bad.Said -like '*Ask your administrator for a new one*')
    Check 'the token is never shown' ($bad.Said -notlike '*expired.*brg_*' -and $bad.Said -notlike "*brg_$org*")
    $env:BRIGALOW_TOKEN = "brg_$org.good"
    $bad = & $run -Out (Join-Path $from 'Signed')
    Check 'signed copies can''t go inside the folder being sent' ($bad.Code -eq 1 -and $bad.Said -like '*isn''t inside*')
    $bad = & $run -At 'http://brigalow.example'
    Check 'the token never goes over plain http' ($bad.Code -eq 1 -and $bad.Said -like '*https://*')
    $bad = & $run -In (Join-Path $work 'Not here')
    Check 'a folder that isn''t there says so, in plain words' ($bad.Code -eq 1 -and $bad.Said -like '*isn''t a folder*' -and $bad.Said -notlike '*Exception*' -and $bad.Said -notlike '*At line*')
    [void] (& $log)

    # Busy for a moment, and then not answering for a moment.
    [void] (& $control '429/2')
    [void] (& $control '503/1')
    $first = & $run '-Ticket', 'CHG0031338'
    $did = & $log
    $all = & $results
    Check 'the first run ends with files waiting' ($first.Code -eq 2 -and $first.Said -like '*1 need a reviewer*')
    Check 'one folder, with its name, number of files and ticket' (@($did | Where-Object { $_.What -eq 'folder' }).Count -eq 1 -and $did[0].Name -eq 'To sign' -and $did[0].More -eq '9 CHG0031338')
    Check 'harmless files come back signed, in the same folders' ((& $copy 'Get-Total.ps1') -like "Get-Date*# SIG # Begin*" -and (& $copy "Odd [names]/$odd") -like 'Get-Host*# SIG*')
    Check 'risky, blocked and unlucky files don''t' (-not (& $copy 'Finance/Month end/Restart.ps1') -and -not (& $copy 'Finance/Virus.ps1') -and -not (& $copy 'Odd [names]/Unlucky.ps1'))
    Check 'the report says why' ($all['Finance/Month end/Restart.ps1'].Result -eq 'Needs review' -and $all['Finance/Virus.ps1'].Result -eq 'Blocked' -and $all['Odd [names]/Unlucky.ps1'].Result -eq 'Couldn''t finish')
    Check 'files that can''t be signed are listed' ($all['Old/Start.bat'].Result -eq 'Can''t be signed' -and $all['Old/Signed.ps1'].Details -like '*already*' -and $all['Huge.ps1'].Details -like '*big*')
    Check 'a name can''t become a formula' ($all.ContainsKey('Odd [names]/=1+1.ps1'))
    Check 'other people''s code and Office leftovers aren''t sent' (-not ($did | Where-Object { $_.Name -like '*node_modules*' -or $_.Name -like '*~$*' }) -and $all.Count -eq 9)
    Check 'an answer can''t choose where a file goes' (-not [IO.File]::Exists((Join-Path $work 'escaped.ps1')))

    [void] (& $control 'approve')
    & $write 'Added later.ps1' "Get-Date`r`n"
    & $write 'Get-Total.ps1' "Get-Culture`r`n"
    $second = & $run
    $did = & $log
    $all = & $results
    $sent = @($did | Where-Object { $_.What -eq 'file' -and -not $_.More } | ForEach-Object { $_.Name } | Sort-Object)
    Check 'the next run collects what was approved' ((& $copy 'Finance/Month end/Restart.ps1') -like 'RISKY*# SIG*' -and $all['Finance/Month end/Restart.ps1'].Result -eq 'Signed')
    Check 'it sends what''s new, changed or didn''t finish, and nothing else' (($sent -join '|') -eq 'Added later.ps1|Get-Total.ps1|Odd [names]/Unlucky.ps1|Old/Signed.ps1')
    Check 'the changed file''s new copy replaces the old one' ((& $copy 'Get-Total.ps1') -like 'Get-Culture*# SIG*')
    Check 'nothing already saved is downloaded again' (@($did | Where-Object { $_.What -eq 'download' }).Count -eq 3)
    Check 'files that couldn''t be signed change the exit code' ($second.Code -eq 3)

    # Stopped part way: the rest goes next time.
    & $write 'Zz one.ps1' "1`r`n"
    & $write 'Zz two.ps1' "2`r`n"
    & $write 'Odd [names]/Unlucky.ps1' "Get-Date`r`n"
    & $write 'Finance/Virus.ps1' "Get-Date`r`n"
    [void] (& $control '401/1')
    $stopped = & $run
    Check 'stopping part way loses nothing' ($stopped.Code -eq 1 -and $stopped.Said -like '*Nothing you sent is lost*')
    $third = & $run
    Check 'running it again finishes the rest' ($third.Code -eq 0 -and (& $copy 'Zz one.ps1') -and (& $copy 'Zz two.ps1') -and (& $copy 'Finance/Virus.ps1') -like 'Get-Date*')
    [void] (& $log)

    # A new token can't see what the old one sent. What's already saved isn't sent again.
    $env:BRIGALOW_TOKEN = "brg_$org.newer"
    & $write 'Newest.ps1' "3`r`n"
    $fourth = & $run
    $sent = @(& $log | Where-Object { $_.What -eq 'file' -and -not $_.More } | ForEach-Object { $_.Name } | Sort-Object)
    Check 'a new token carries on' ($fourth.Code -eq 0 -and ($sent -join '|') -eq 'Newest.ps1|Old/Signed.ps1' -and (& $copy 'Newest.ps1'))

    $parts = Join-Path $work 'In parts'
    $split = & $run '-BatchSize', '5' $parts
    $names = @(& $log | Where-Object { $_.What -eq 'folder' } | ForEach-Object { "$($_.Name): $($_.More)" })
    Check 'a big folder goes in parts' ($split.Code -eq 2 -and ($names -join '|') -eq 'To sign, part 1 of 3: 5|To sign, part 2 of 3: 5|To sign, part 3 of 3: 3')
    Check 'every part comes back' ((& $copy 'Newest.ps1' $parts) -and (& $copy 'Get-Total.ps1' $parts) -and (& $copy 'Zz two.ps1' $parts))

    $other = & $run -In (Join-Path $from 'Old')
    Check 'signed copies of two folders never get mixed up' ($other.Code -eq 1 -and $other.Said -like '*Choose a new -SignedFolder*')
    # As a person, with a stand-in for the Azure CLI. The session ends part way, as a real one does after an hour.
    $env:BRIGALOW_TOKEN = $null
    $app = [string] [guid]::NewGuid()
    $tenant = [string] [guid]::NewGuid()
    $accounts = '[{"id":"not-this-one","tenantId":"' + [guid]::NewGuid() + '"},{"id":"this-one","tenantId":"' + $tenant + '"}]'
    $bin = Join-Path $work 'bin'
    [void] [IO.Directory]::CreateDirectory($bin)
    if ($env:OS -eq 'Windows_NT') {
        [IO.File]::WriteAllText((Join-Path $bin 'az.cmd'), "@echo %* > `"$bin\asked.txt`"`r`n@if exist `"$bin\out`" exit /b 1`r`n@if `"%2`"==`"list`" (echo $accounts) else echo proof-of-sam`r`n")
    } else {
        [IO.File]::WriteAllText((Join-Path $bin 'az'), "#!/bin/sh`necho `"`$@`" > '$bin/asked.txt'`n[ ! -e '$bin/out' ] || exit 1`nif [ `"`$2`" = list ]; then echo '$accounts'; else echo proof-of-sam; fi`n")
        chmod +x (Join-Path $bin 'az')
    }
    $env:PATH = $bin + [IO.Path]::PathSeparator + $env:PATH
    [void] (& $log)
    [void] (& $control '401/1')
    $mine = Join-Path $work 'Mine'
    $person = & $run '-Application', $app, '-Tenant', $tenant $mine
    $did = & $log
    Check 'a person can send files as themselves, without a token' ($person.Code -eq 2 -and (& $copy 'Get-Total.ps1' $mine) -like '*# SIG*' -and ([IO.File]::ReadAllText((Join-Path $bin 'asked.txt'))) -like "*get-access-token*api://$app/cli*--subscription this-one*")
    Check 'it signs in again when the session ends, and carries on' (@($did | Where-Object { $_.What -eq 'sign in' }).Count -eq 2 -and @($did | Where-Object { $_.What -eq 'folder' }).Count -eq 1)
    [IO.File]::WriteAllText((Join-Path $bin 'out'), '')
    $out = & $run '-Application', $app $mine
    Check 'someone who isn''t signed in is told what to run' ($out.Code -eq 1 -and $out.Said -like "*az login --scope api://$app/cli*")

    $now = Get-ChildItem $from -Recurse -File -Force | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash + $_.LastWriteTimeUtc.Ticks }
    Check 'the originals are never changed' (@($originals | Where-Object { $now -notcontains $_ }).Count -eq 3)
} finally {
    $env:BRIGALOW_TOKEN = $before
    $env:PATH = $path
    $server.Kill()
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
''
if ($fails.Count) { throw "$($fails.Count) failed: $($fails -join '; ')" }
"Everything passed in PowerShell $($PSVersionTable.PSVersion)."
# Otherwise it ends with the exit code of the last thing it ran.
exit 0
