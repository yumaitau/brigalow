<#
AT-FLD-08. Tests Send-ForSigning.ps1 against a stand-in for Brigalow. It changes nothing outside a temporary folder. Needs Python.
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
    & $write 'Old/Leave.accdb' 'a database'
    & $write 'Show.ppsm' 'slides'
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
    Check 'the first run ends with files waiting' ($first.Code -eq 2 -and $first.Said -like '*1 needs a reviewer*')
    Check 'one folder, with its name, number of files and ticket' (@($did | Where-Object { $_.What -eq 'folder' }).Count -eq 1 -and $did[0].Name -eq 'To sign' -and $did[0].More -eq '11 CHG0031338')
    $taken = @($did | Where-Object { $_.What -eq 'download' })
    Check 'each copy is collected with the ticket' ($taken.Count -gt 0 -and -not ($taken | Where-Object { $_.More -ne 'CHG0031338' }))
    Check 'harmless files come back signed, in the same folders' ((& $copy 'Get-Total.ps1') -like "Get-Date*# SIG # Begin*" -and (& $copy "Odd [names]/$odd") -like 'Get-Host*# SIG*')
    Check 'risky, blocked and unlucky files don''t' (-not (& $copy 'Finance/Month end/Restart.ps1') -and -not (& $copy 'Finance/Virus.ps1') -and -not (& $copy 'Odd [names]/Unlucky.ps1'))
    Check 'the report says why' ($all['Finance/Month end/Restart.ps1'].Result -eq 'Needs review' -and $all['Finance/Virus.ps1'].Result -eq 'Blocked' -and $all['Odd [names]/Unlucky.ps1'].Result -eq 'Couldn''t finish')
    Check 'files that can''t be signed are listed' ($all['Old/Start.bat'].Result -eq 'Can''t be signed' -and $all['Old/Signed.ps1'].Details -like '*already*' -and $all['Huge.ps1'].Details -like '*big*')
    Check 'a name can''t become a formula' ($all.ContainsKey('Odd [names]/=1+1.ps1'))
    Check 'other people''s code and Office leftovers aren''t sent' (-not ($did | Where-Object { $_.Name -like '*node_modules*' -or $_.Name -like '*~$*' }) -and $all.Count -eq 11)
    Check 'an answer can''t choose where a file goes' (-not [IO.File]::Exists((Join-Path $work 'escaped.ps1')))

    [void] (& $control 'approve')
    & $write 'Added later.ps1' "Get-Date`r`n"
    & $write 'Old/Later.mdb' 'another database'
    & $write 'Get-Total.ps1' "Get-Culture`r`n"
    $second = & $run
    $did = & $log
    $all = & $results
    $sent = @($did | Where-Object { $_.What -eq 'file' -and -not $_.More } | ForEach-Object { $_.Name } | Sort-Object)
    Check 'the next run collects what was approved' ((& $copy 'Finance/Month end/Restart.ps1') -like 'RISKY*# SIG*' -and $all['Finance/Month end/Restart.ps1'].Result -eq 'Signed')
    Check 'it sends what''s new, changed or didn''t finish, and nothing else' (($sent -join '|') -eq 'Added later.ps1|Get-Total.ps1|Odd [names]/Unlucky.ps1|Old/Signed.ps1')
    Check 'a file that''s only listed has a reason, also when it comes later' ($all['Old/Leave.accdb'].Details -and $all['Old/Later.mdb'].Result -eq 'Can''t be signed' -and $all['Old/Later.mdb'].Details -like '*Brigalow didn''t check it')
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

    # Something standing in for Brigalow, which sends back a different script.
    & $write 'Swapped.ps1' "4`r`n"
    [void] (& $control 'swap/1')
    $false1 = & $run
    [void] (& $control 'swap/0')
    Check 'a "signed copy" of some other script is never saved' ($false1.Code -eq 1 -and $false1.Said -like "*What came back for Swapped.ps1 isn't the script that was sent*" -and -not [IO.File]::Exists((Join-Path $to 'Swapped.ps1')))
    $true1 = & $run
    Check 'the real one is saved the next time' ($true1.Code -eq 0 -and (& $copy 'Swapped.ps1') -like '4*# SIG*')
    [void] (& $log)

    $parts = Join-Path $work 'In parts'
    $split = & $run '-BatchSize', '5' $parts
    $names = @(& $log | Where-Object { $_.What -eq 'folder' } | ForEach-Object { "$($_.Name): $($_.More)" })
    Check 'a big folder goes in parts' ($split.Code -eq 2 -and ($names -join '|') -eq 'To sign, part 1 of 4: 5|To sign, part 2 of 4: 5|To sign, part 3 of 4: 5|To sign, part 4 of 4: 2')
    Check 'every part comes back' ((& $copy 'Newest.ps1' $parts) -and (& $copy 'Get-Total.ps1' $parts) -and (& $copy 'Zz two.ps1' $parts))

    $other = & $run -In (Join-Path $from 'Old')
    Check 'signed copies of two folders never get mixed up' ($other.Code -eq 1 -and $other.Said -like '*Choose a new -SignedFolder*')
    # One file, the way Visual Studio Code sends it. Each finding is on a line of its own, with the place it's about.
    $one = {
        param([string] $Name, [string[]] $More = @())
        $ErrorActionPreference = 'Continue'
        $said = & $shell -NoProfile -ExecutionPolicy Bypass -File $tool -OneFile (Join-Path $work $Name) -Server $site -Organisation $org -Project $project -Every 1 @More 2>&1 | ForEach-Object { "$_" }
        [pscustomobject] @{ Said = @($said); Code = $LASTEXITCODE }
    }
    $code = Join-Path $work 'Code [1]'
    [void] [IO.Directory]::CreateDirectory($code)
    $put = { param($Name, $Text) [IO.File]::WriteAllText((Join-Path $code $Name), $Text) }
    $marks = { param($Run, $Name) @($Run.Said | ForEach-Object { if ($_ -match '^(.+?)\((\d+),(\d+)\): (error|warning|info): (.+)$' -and $Matches[1] -eq (Join-Path $code $Name)) { "$($Matches[2]) $($Matches[4]) $($Matches[5])" } }) }
    [void] (& $log)
    & $put 'Plain.ps1' "Get-Date`r`n"
    $plain = & $one 'Code [1]/Plain.ps1' '-Ticket', 'CHG0031338'
    $did = @(& $log)
    Check 'one file comes back signed, next to the original' ($plain.Code -eq 0 -and [IO.File]::ReadAllText((Join-Path $code 'Signed/Plain.ps1')) -like 'Get-Date*# SIG*' -and [IO.File]::ReadAllText((Join-Path $code 'Plain.ps1')) -eq "Get-Date`r`n")
    $ones = @($did | Where-Object { $_.What -eq 'one' })
    Check 'it''s sent by itself, with its ticket' ($ones.Count -eq 1 -and $ones[0].Name -eq 'Plain.ps1' -and $ones[0].More -eq 'CHG0031338' -and -not @($did | Where-Object { $_.What -eq 'folder' }).Count)
    Check 'a harmless file has nothing to mark' (-not @(& $marks $plain 'Plain.ps1').Count)
    & $put 'Swap.ps1' "Get-Date`r`n4`r`n"
    [void] (& $control 'swap/1')
    $false2 = & $one 'Code [1]/Swap.ps1'
    [void] (& $control 'swap/0')
    Check 'nor for one file' ($false2.Code -eq 1 -and ($false2.Said -join ' ') -like "*What came back for Swap.ps1 isn't the script that was sent*" -and -not [IO.File]::Exists((Join-Path $code 'Signed/Swap.ps1')))
    [void] (& $log)
    & $put 'Two.ps1' "Get-Date`r`nRISKY`r`nGet-Date`r`nRISKY`r`n"
    $two = & $one 'Code [1]/Two.ps1'
    Check 'each thing a reviewer should read is marked on its line' ($two.Code -eq 2 -and ((& $marks $two 'Two.ps1') -join '|') -eq ('2 warning This couldn~t be tested: Restart-Service|4 warning This couldn~t be tested: Restart-Service'.Replace('~', [string] [char] 0x2019)))
    Check 'it says a reviewer has to read it, and where' (($two.Said -join ' ') -like "*A reviewer has to read it first*$site/orgs/$org/scripts/*")
    $quiet = & $one 'Code [1]/Two.ps1' '-ForEditor'
    $lost = & $one 'Code [1]/Not here.ps1' '-ForEditor'
    Check 'an editor only hears about an error if there was one' ($quiet.Code -eq 0 -and ($quiet.Said -join ' ') -like '*A reviewer has to read it first*' -and $lost.Code -eq 1)
    [void] (& $log)
    $still = & $one 'Code [1]/Two.ps1'
    Check 'running it again doesn''t send it twice' ($still.Code -eq 2 -and -not @(& $log | Where-Object { $_.What -eq 'one' }).Count)
    [void] (& $control 'approve')
    $then = & $one 'Code [1]/Two.ps1'
    Check 'once it''s approved, running it again saves the signed copy' ($then.Code -eq 0 -and [IO.File]::Exists((Join-Path $code 'Signed/Two.ps1')) -and -not @(@(& $marks $then 'Two.ps1') -notlike '* info *').Count)
    & $put 'Two.ps1' "RISKY again`r`n"
    $changed = & $one 'Code [1]/Two.ps1'
    [void] (& $control 'reject')
    $no = & $one 'Code [1]/Two.ps1'
    Check 'a changed file is sent again' ($changed.Code -eq 2 -and @(& $log | Where-Object { $_.What -eq 'one' }).Count -eq 1)
    Check 'a reviewer''s reason is an error in the script' ($no.Code -eq 3 -and (& $marks $no 'Two.ps1') -contains '1 error A reviewer said no. Use the new server name')
    & $put 'Bad.ps1' "Get-Date`nVIRUS`n"
    $bad = & $one 'Code [1]/Bad.ps1'
    Check 'what blocks a file is an error on its line, however it was written' ($bad.Code -eq 3 -and ((& $marks $bad 'Bad.ps1') -join '|') -eq '1 info This script has Mac or Linux line endings.|2 error Downloads code and runs it. To fix it: Download that code yourself, read it, put it in your script and upload the result.' -and -not [IO.File]::Exists((Join-Path $code 'Signed/Bad.ps1')))
    # Visual Studio Code drops all but one of the marks in the same place.
    & $put 'Same.ps1' "Get-Date`r`n    RISKY VIRUS`r`n"
    $same = & $one 'Code [1]/Same.ps1'
    $places = @($same.Said | ForEach-Object { if ($_ -match '\((\d+,\d+)\): (error|warning): ') { $Matches[1] } })
    Check 'two things on one line are in two places, where the code starts' (($places -join '|') -eq '2,5|2,6')
    & $put 'Done.ps1' "Get-Date`r`n# SIG # Begin signature block`r`n"
    $done = & $one 'Code [1]/Done.ps1'
    Check 'a file Brigalow won''t take says why' ($done.Code -eq 3 -and ((& $marks $done 'Done.ps1') -join '|') -like '1 error *already has a signature block*')
    $over = & $one 'Code [1]/Plain.ps1' '-SignedFolder', $code
    Check 'a signed copy never replaces the original' ($over.Code -eq 1 -and ($over.Said -join ' ') -like '*would replace it*' -and [IO.File]::ReadAllText((Join-Path $code 'Plain.ps1')) -eq "Get-Date`r`n")
    [IO.File]::WriteAllText((Join-Path $work 'Plain.ps1'), "Get-Host`r`n")
    $mixed = & $one 'Plain.ps1' '-SignedFolder', (Join-Path $code 'Signed')
    Check 'two files with the same name never share a signed copy' ($mixed.Code -eq 1 -and ($mixed.Said -join ' ') -like '*already has a signed copy of*' -and [IO.File]::ReadAllText((Join-Path $code 'Signed/Plain.ps1')) -like 'Get-Date*')
    # Several at once, as when someone presses the keys in one script and then in another.
    $names = 1..4 | ForEach-Object { "At once $_.ps1" }
    foreach ($name in $names) { & $put $name "RISKY $name`r`n" }
    [void] (& $log)
    $all = foreach ($name in $names) {
        $go = New-Object Diagnostics.ProcessStartInfo
        $go.FileName = $shell
        $go.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -OneFile "{1}" -Server {2} -Organisation {3} -Project {4} -Every 1' -f $tool, (Join-Path $code $name), $site, $org, $project
        $go.UseShellExecute = $false
        $go.RedirectStandardOutput = $true
        [Diagnostics.Process]::Start($go)
    }
    foreach ($each in $all) { [void] $each.StandardOutput.ReadToEnd(); $each.WaitForExit() }
    $again = & $one "Code [1]/$($names[0])"
    foreach ($name in $names) { [void] (& $one "Code [1]/$name") }
    Check 'several at once are each sent once, and remembered' ($again.Code -eq 2 -and @(& $log | Where-Object { $_.What -eq 'one' }).Count -eq 4)
    # A record that's damaged, or that came with someone else's folder, is never believed.
    $kept = Join-Path $code 'Signed/.sent'
    [void] (& $log)
    [IO.File]::WriteAllText((Join-Path $kept 'Plain.ps1.json'), '{ "from": "..", "id":')
    $mended = & $one 'Code [1]/Plain.ps1'
    Check 'a damaged record only means it''s sent again' ($mended.Code -eq 0 -and @(& $log | Where-Object { $_.What -eq 'one' }).Count -eq 1)
    & $put 'Other.ps1' "Get-Culture`r`n"
    [void] (& $one 'Code [1]/Other.ps1')
    $swap = [IO.File]::ReadAllText((Join-Path $kept 'Plain.ps1.json')) | ConvertFrom-Json
    $swap.id = ([IO.File]::ReadAllText((Join-Path $kept 'Other.ps1.json')) | ConvertFrom-Json).id
    [IO.File]::WriteAllText((Join-Path $kept 'Plain.ps1.json'), (ConvertTo-Json $swap))
    $fooled = & $one 'Code [1]/Plain.ps1'
    Check 'nobody can pass off another script''s signed copy as this one''s' ($fooled.Code -eq 0 -and [IO.File]::ReadAllText((Join-Path $code 'Signed/Plain.ps1')) -like 'Get-Date*')
    $swap.to = 'https://elsewhere.example/1/2'
    [IO.File]::WriteAllText((Join-Path $kept 'Plain.ps1.json'), (ConvertTo-Json $swap))
    [void] (& $log)
    [void] (& $one 'Code [1]/Plain.ps1')
    Check 'a script sent to one project is sent again for another' (@(& $log | Where-Object { $_.What -eq 'one' }).Count -eq 1)
    & $put 'Theirs.ps1' "Get-Date`r`n"
    [IO.File]::WriteAllText((Join-Path $code 'Signed/Theirs.ps1'), 'somebody else''s')
    $theirs = & $one 'Code [1]/Theirs.ps1'
    Check 'a file that didn''t come from here is never replaced' ($theirs.Code -eq 1 -and ($theirs.Said -join ' ') -like '*didn''t come from here*' -and [IO.File]::ReadAllText((Join-Path $code 'Signed/Theirs.ps1')) -eq 'somebody else''s')
    $moved = Join-Path $work ('Moved ' + [char] 0x441 + [char] 0x43a)
    Move-Item -LiteralPath $code $moved
    [void] (& $log)
    $here = & $one (Join-Path (Split-Path -Leaf $moved) 'Two.ps1')
    Check 'moving the folder changes nothing' ($here.Code -eq 3 -and -not @(& $log | Where-Object { $_.What -eq 'one' }).Count)
    Move-Item -LiteralPath $moved $code
    $wrong = & $one 'Code [1]/Nothing.ps1'
    Check 'a file that hasn''t been saved says so' ($wrong.Code -eq 1 -and ($wrong.Said -join ' ') -like '*Save it first*')

    # Dead-key loop recovery, failed status diagnostics, and blocked_since_signed safety in -OneFile.
    & $put 'KeySwap.ps1' "Get-Date`r`n"
    $swapFirst = & $one 'Code [1]/KeySwap.ps1'
    $oldId = ([IO.File]::ReadAllText((Join-Path $kept 'KeySwap.ps1.json')) | ConvertFrom-Json).id
    [void] (& $control 'replace-key')
    [void] (& $log)
    $swapNext = & $one 'Code [1]/KeySwap.ps1'
    $swapLog = @(& $log)
    $newId = ([IO.File]::ReadAllText((Join-Path $kept 'KeySwap.ps1.json')) | ConvertFrom-Json).id
    Check 'a cached upload whose key was replaced re-uploads once and signs' ($swapFirst.Code -eq 0 -and $swapNext.Code -eq 0 -and $newId -ne $oldId -and @($swapLog | Where-Object { $_.What -eq 'one' }).Count -eq 1 -and [IO.File]::ReadAllText((Join-Path $code 'Signed/KeySwap.ps1')) -like 'Get-Date*# SIG*')
    [void] (& $control 'disable-key')
    [void] (& $log)
    $stillOff = & $one 'Code [1]/KeySwap.ps1'
    $offLog = @(& $log)
    Check 'a re-upload that still can''t be downloaded fails cleanly without looping' ($stillOff.Code -eq 1 -and ($stillOff.Said -join ' ') -like "*can't be downloaded*" -and @($offLog | Where-Object { $_.What -eq 'one' }).Count -eq 1)
    [void] (& $control 'replace-key')

    & $put 'Later.ps1' "Get-Date`r`nBLOCK_LATER`r`n"
    $laterFirst = & $one 'Code [1]/Later.ps1'
    [void] (& $control 'block-signed')
    [void] (& $log)
    $laterBlocked = & $one 'Code [1]/Later.ps1'
    $laterEditor = & $one 'Code [1]/Later.ps1' '-ForEditor'
    $laterLog = @(& $log)
    Check 'a file blocked after signing is never re-uploaded and shows an error' ($laterFirst.Code -eq 0 -and $laterBlocked.Code -eq 3 -and $laterEditor.Code -eq 0 -and -not @($laterLog | Where-Object { $_.What -eq 'one' }).Count -and (& $marks $laterBlocked 'Later.ps1') -contains "1 error This file was blocked after it was signed. Don't use it." -and (& $marks $laterEditor 'Later.ps1') -contains "1 error This file was blocked after it was signed. Don't use it.")

    & $put 'Race.ps1' "Get-Date`r`nBLOCK_RACE`r`n"
    $raceFirst = & $one 'Code [1]/Race.ps1'
    [void] (& $control 'block-on-download')
    [void] (& $log)
    $raceBlocked = & $one 'Code [1]/Race.ps1'
    $raceLog = @(& $log)
    Check 'a file blocked right before download is never re-uploaded' ($raceFirst.Code -eq 0 -and $raceBlocked.Code -eq 3 -and -not @($raceLog | Where-Object { $_.What -eq 'one' }).Count -and (& $marks $raceBlocked 'Race.ps1') -contains "1 error This file was blocked after it was signed. Don't use it.")

    & $put 'KeyOff.ps1' "KEY_OFF`r`n"
    $keyOffOne = & $one 'Code [1]/KeyOff.ps1'
    $keyOffEditor = & $one 'Code [1]/KeyOff.ps1' '-ForEditor'
    Check 'key_off failure is reported as an error in -OneFile and -ForEditor' ($keyOffOne.Code -eq 3 -and $keyOffEditor.Code -eq 0 -and (& $marks $keyOffOne 'KeyOff.ps1') -contains '1 error Your organisation has turned off the signing key.' -and (& $marks $keyOffEditor 'KeyOff.ps1') -contains '1 error Your organisation has turned off the signing key.')

    & $put 'Back.ps1' "TAKEN_BACK`r`n"
    $backOne = & $one 'Code [1]/Back.ps1'
    Check 'a file its author withdrew says so, and isn''t called a fault' ($backOne.Code -eq 3 -and (& $marks $backOne 'Back.ps1') -contains "1 error Whoever sent it withdrew it in Brigalow, so it wasn't signed.")
    & $put 'TsaDown.ps1' "TSA_DOWN`r`n"
    $tsaOne = & $one 'Code [1]/TsaDown.ps1'
    Check 'timestamp failure code is reported in plain English in -OneFile' ($tsaOne.Code -eq 3 -and (& $marks $tsaOne 'TsaDown.ps1') -contains "1 error The timestamp service isn't available.")

    # Approved, but the timestamp service is away. It says so and stops, and doesn't wait for hours or send it again.
    & $put 'Hold.ps1' "TSA_AWAY`r`n"
    $held1 = & $one 'Code [1]/Hold.ps1'
    Check 'an approved file that has to wait for a service says so' ($held1.Code -eq 2 -and ($held1.Said -join ' ') -like "*The timestamp service isn$([char] 0x2019)t available. Brigalow keeps trying by itself for 24 hours, and nobody has to approve it again.*" -and ($held1.Said -join ' ') -notlike '*reviewer has to read*')
    [void] (& $control 'services-back')
    [void] (& $log)
    $held2 = & $one 'Code [1]/Hold.ps1'
    Check 'once the service is back, running it again collects the copy' ($held2.Code -eq 0 -and -not @(& $log | Where-Object { $_.What -eq 'one' }).Count)
    [void] (& $control 'services-away')

    # An answer can be lost after the file arrived. It's never sent twice, in this run or the next.
    $sends = { @(& $log | Where-Object { $_.What -eq 'one' }).Count }
    & $put 'Away.ps1' "Get-Date`r`n1`r`n"
    & $put 'Lost.ps1' "Get-Date`r`n2`r`n"
    & $put 'Gave up.ps1' "Get-Date`r`n3`r`n"
    & $put 'Twice.ps1' "Get-Date`r`n4`r`n"
    [void] (& $log)
    [void] (& $control 'away/1')
    $awayRun = & $one 'Code [1]/Away.ps1'
    Check 'a file that never arrived is sent again' ($awayRun.Code -eq 0 -and (& $sends) -eq 1 -and ($awayRun.Said -join ' ') -like '*Still trying*')
    [void] (& $control 'lost/1')
    $lostRun = & $one 'Code [1]/Lost.ps1'
    Check 'a file that arrived isn''t sent again because the answer was lost' ($lostRun.Code -eq 0 -and (& $sends) -eq 1 -and [IO.File]::Exists((Join-Path $code 'Signed/Lost.ps1')))
    [void] (& $control 'lost/1')
    $gaveUp = & $one 'Code [1]/Gave up.ps1' '-Patience', '1'
    $firstSends = & $sends
    $nextTime = & $one 'Code [1]/Gave up.ps1'
    Check 'nor by the next run, if this one gave up' ($gaveUp.Code -eq 1 -and ($gaveUp.Said -join ' ') -like '*Try again in a few minutes*' -and $firstSends -eq 1 -and $nextTime.Code -eq 0 -and (& $sends) -eq 0)

    # Someone sends the same file from another place, and it doesn't arrive. The older one isn't it.
    $theirs = & $one 'Code [1]/Twice.ps1' '-SignedFolder', (Join-Path $work 'Elsewhere')
    [void] (& $control 'replace-key')
    [void] (& $control 'away/1')
    $ours = & $one 'Code [1]/Twice.ps1'
    Check 'an older upload never passes for one that didn''t arrive' ($theirs.Code -eq 0 -and $ours.Code -eq 0 -and (& $sends) -eq 2 -and [IO.File]::Exists((Join-Path $code 'Signed/Twice.ps1')))

    # CSV formula guard hardening (leading spaces before formula chars, leading newline in details, and CSV resume).
    $csvIn = Join-Path $work 'CsvGuard'
    $csvOut = Join-Path $work 'CsvSigned'
    [void] [IO.Directory]::CreateDirectory($csvIn)
    [IO.File]::WriteAllText((Join-Path $csvIn '  =1+1.ps1'), "Get-Date`r`n")
    [IO.File]::WriteAllText((Join-Path $csvIn 'FormulaMsg.ps1'), "FORMULA_MSG`r`n")
    [void] (& $log)
    $csvRun1 = & $run @() $csvOut $csvIn
    $csvRaw = [IO.File]::ReadAllText((Join-Path $csvOut 'Signing results.csv'))
    $csvRows = & $results $csvOut
    [void] (& $log)
    $csvRun2 = & $run @() $csvOut $csvIn
    $csvDownloads2 = @(& $log | Where-Object { $_.What -eq 'download' }).Count
    Check 'CSV guards leading spaces before formula characters and leading newlines' ($csvRun1.Code -eq 0 -and $csvRows.ContainsKey("'  =1+1.ps1") -and $csvRows['FormulaMsg.ps1'].Details -eq "'`n+1+1" -and $csvRaw -like '*"''  =1+1.ps1"*')
    Check 'CSV resume still recognises guarded names with leading spaces' ($csvRun2.Code -eq 0 -and $csvDownloads2 -eq 0)

    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($tool, [ref] $tokens, [ref] $parseErrors)
    $protect = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Protect-Cell' }, $true)
    . ([scriptblock]::Create($protect.Extent.Text))
    Check 'Protect-Cell matches log.rs formula guard cases' (
        (Protect-Cell "=cmd|' /C calc'!A0") -eq """'=cmd|' /C calc'!A0""" -and
        (Protect-Cell '  =1+1') -eq """'  =1+1""" -and
        (Protect-Cell "`n+1+1") -eq """'`n+1+1""" -and
        (Protect-Cell "`tfoo") -eq """'`tfoo""" -and
        (Protect-Cell "`rfoo") -eq """'`rfoo""" -and
        (Protect-Cell ' -1') -eq """' -1""" -and
        (Protect-Cell ' @SUM(A1)') -eq """' @SUM(A1)""" -and
        (Protect-Cell 'say "hi", then go') -eq '"say ""hi"", then go"' -and
        (Protect-Cell '  plain.ps1') -eq '"  plain.ps1"' -and
        (Protect-Cell "a`n=1") -eq """a`n=1"""
    )

    foreach ($name in 'Get-Field', 'Get-Detail') { . ([scriptblock]::Create($ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true).Extent.Text)) }
    $said = [pscustomobject] @{ fixes = @([pscustomobject] @{ rule = 'x'; line = 2; fix = 'Take it out.' }) }
    $found = { param($Line) [pscustomobject] @{ rule = 'x'; line = $Line; detail = 'Clears event logs.' } }
    Check 'how to fix something goes with that thing only, and an older Brigalow doesn''t say' (
        (Get-Detail $said (& $found 2)) -eq 'Clears event logs. To fix it: Take it out.' -and
        (Get-Detail $said (& $found 3)) -eq 'Clears event logs.' -and
        (Get-Detail ([pscustomobject] @{ id = 1 }) (& $found 2)) -eq 'Clears event logs.'
    )

    # In a build. Each one starts with nothing but the files, as a clean agent does.
    $names = 'TF_BUILD', 'SYSTEM_OIDCREQUESTURI', 'SYSTEM_ACCESSTOKEN', 'BUILD_SOURCESDIRECTORY', 'BUILD_REPOSITORY_NAME', 'BUILD_BUILDNUMBER', 'AGENT_TEMPDIRECTORY', 'GITHUB_ACTIONS', 'ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'GITHUB_WORKSPACE', 'GITHUB_REPOSITORY', 'GITHUB_RUN_NUMBER', 'GITHUB_STEP_SUMMARY', 'GITLAB_CI', 'CI_PROJECT_PATH', 'CI_PIPELINE_ID', 'CI_PROJECT_DIR', 'BRIGALOW_TOKEN'
    $kept = @{}
    foreach ($name in $names) { $kept[$name] = [Environment]::GetEnvironmentVariable($name); [Environment]::SetEnvironmentVariable($name, $null) }
    $repo = Join-Path $work 'repo'
    $src = Join-Path $repo 'src'
    [void] [IO.Directory]::CreateDirectory($src)
    $add = { param($Name, $Text) [IO.File]::WriteAllText((Join-Path $src $Name), $Text) }
    & $add 'Plain.ps1' "Get-Date`r`n"
    & $add 'Two;[1].ps1' "Get-Date`r`nRISKY 100%`r`n"
    & $add '##vso[task.setvariable variable=x]y.ps1' "Get-Host`r`n"
    & $add 'Old.bat' 'echo'
    $build = {
        param([string] $Branch = 'main', [string[]] $More = @())
        $env:TF_BUILD = 'True'; $env:SYSTEM_OIDCREQUESTURI = "$site/oidc/$Branch"; $env:SYSTEM_ACCESSTOKEN = 'step-secret'
        $env:BUILD_SOURCESDIRECTORY = $repo; $env:BUILD_REPOSITORY_NAME = 'tools'; $env:BUILD_BUILDNUMBER = '20261226.1'; $env:AGENT_TEMPDIRECTORY = $work
        & $run (@('-Pipeline') + $More) (Join-Path $work ('built ' + [guid]::NewGuid())) $src
    }
    [void] (& $log)
    $stranger = & $build 'stranger'
    Check 'a pipeline nobody trusts is told exactly what to give an administrator' ($stranger.Code -eq 1 -and $stranger.Said -like '*doesn''t trust this pipeline*' -and $stranger.Said -like '*"def_id"*12*' -and $stranger.Said -like '*"rpo_ref"*refs/heads/stranger*' -and $stranger.Said -notlike '*never shown*' -and $stranger.Said -notlike '*step-secret*')
    [void] (& $log)
    $first = & $build
    $did = @(& $log)
    $issues = @($first.Said -split "`r?`n" | Where-Object { $_ -like '##vso*' })
    Check 'a build signs in as itself, and sends every file as one folder' (@($did | Where-Object { $_.What -eq 'folder' }).Count -eq 1 -and @($did | Where-Object { $_.What -eq 'folder' })[0].Name -eq 'tools, build 20261226.1' -and @($did | Where-Object { $_.What -eq 'file' }).Count -eq 3)
    Check 'a build fails while a file is waiting for a reviewer' ($first.Code -eq 2)
    Check 'what was found is in the build''s own list, on its line' (@($issues | Where-Object { $_ -like '##vso?task.logissue type=warning;sourcepath=src/Two%3B?1%5D.ps1;linenumber=2;*' }).Count -eq 1)
    Check 'an apostrophe in a reason still reads as one' (@($issues | Where-Object { $_ -like '*This couldn''t be tested: Restart-Service' }).Count -eq 1)
    Check 'a build says how many are signed, not how many are new' ($first.Said -like '*2 of 4 files signed. The signed copies are in *' -and $first.Said -like '*1 needs a reviewer*')
    Check 'a file''s name can''t give the build orders' (-not @($issues | Where-Object { $_ -like '*setvariable*' -and $_ -notlike '##vso?task.uploadsummary*' }).Count -and [IO.File]::ReadAllText((Join-Path $work 'Brigalow.md')) -like '*Needs review*')
    $second = & $build 'main' '-AllowWaiting'
    $did = @(& $log)
    Check 'the next build sends nothing that hasn''t changed' (-not @($did | Where-Object { $_.What -in 'folder', 'file' }).Count -and $second.Said -like '*not changed since: 2 of 3 files.*')
    Check 'it can pass with a warning instead' ($second.Code -eq 0 -and $second.Said -like '*##vso?task.complete result=SucceededWithIssues*')
    [void] (& $control 'swap/1')
    $false3 = & $build 'main' '-AllowWaiting'
    [void] (& $control 'swap/0')
    $other3 = @(Get-ChildItem $work -Directory -Filter 'built *' | Get-ChildItem -Recurse -File -Filter '*.ps1' | Where-Object { [IO.File]::ReadAllText($_.FullName) -like '*Backups*' })
    Check 'nor in a build, for a file it has sent before' ($false3.Code -eq 1 -and $false3.Said -like "*isn't the script that was sent*" -and -not $other3.Count)
    [void] (& $control 'approve')
    & $add 'Plain.ps1' "Get-Culture`r`n"
    [void] (& $log)
    $third = & $build 'short'
    $did = @(& $log)
    $built = @(Get-ChildItem $work -Directory -Filter 'built *' | Sort-Object LastWriteTimeUtc)[-1].FullName
    Check 'once it''s approved, a build passes, and only what changed was sent' ($third.Code -eq 0 -and (@($did | Where-Object { $_.What -eq 'file' } | ForEach-Object { $_.Name }) -join '|') -eq 'Plain.ps1')
    Check 'every signed copy is there, in its place' ([IO.File]::ReadAllText((Join-Path $built 'Plain.ps1')) -like 'Get-Culture*# SIG*' -and [IO.File]::ReadAllText([IO.Path]::Combine($built, 'Two;[1].ps1')) -like '*RISKY*# SIG*')
    Check 'an identity that''s about to end is replaced' (@($did | Where-Object { $_.What -eq 'identity' }).Count -gt 2)
    # The only commands a build may ever be given are the script's own. Names are the easiest way to try.
    $orders = { param($Run) @($Run.Said -split "`r?`n" | Where-Object { $_ -match '##(vso)?\[|^\s*::' -and $_ -notmatch '^##vso\[task\.(logissue type=(error|warning);sourcepath=[^;\]]*;linenumber=\d+;columnnumber=1;|uploadsummary|complete result=SucceededWithIssues;)\][^\r\n]*$' }) }
    $tricky = Join-Path $repo 'tricky'
    [void] [IO.Directory]::CreateDirectory($tricky)
    $names2 = @((([string] [char] 0xff03 * 2) + 'vso' + [char] 0xff3b + 'task.setvariable variable=a' + [char] 0xff3d + 'wide.ps1'), ([string] [char] 0x25d9 + '##vso[task.prependpath]evil.ps1'))
    if ($env:OS -ne 'Windows_NT') { $names2 += "line`n##vso[build.addbuildtag x=.ps1", "::add-mask::x.ps1", "a##[error]b.ps1" }
    foreach ($name in $names2) { [IO.File]::WriteAllText([IO.Path]::Combine($tricky, $name), "RISKY ##vso[task.setvariable variable=b]c`r`n") }
    $from2 = $src
    $src = $tricky
    $only = & $build
    Check 'a build with nothing signed yet still says what''s waiting' ($names2.Count -ge 2 -and $only.Code -eq 2 -and $only.Said -like '*need a reviewer*' -and @($only.Said -split "`r?`n" | Where-Object { $_ -like '##vso?task.logissue type=warning*' }).Count -eq $names2.Count)
    Check 'no name or line of a script can give the build an order' (-not @(& $orders $only).Count -and -not @(& $orders $first).Count -and -not @(& $orders $second).Count)
    $src = Join-Path $repo 'soon'
    [void] [IO.Directory]::CreateDirectory($src)
    & $add 'Soon.ps1' "RISKY APPROVED_SOON`r`n"
    $soon = & $build
    Check 'a file that''s approved while the build runs is collected by that build' ($soon.Code -eq 0 -and $soon.Said -like '*1 of 1 file signed*' -and $soon.Said -notlike '*couldn''t be downloaded*')
    $src = Join-Path $repo 'left out'
    [void] [IO.Directory]::CreateDirectory((Join-Path $src 'vendor'))
    & $add 'Fine.ps1' "Get-Date`r`n"
    & $add 'vendor/Theirs.ps1' "Get-Date`r`n# SIG # Begin signature block`r`n# x`r`n"
    $fake = & $build
    Check 'a script can''t skip the checks by looking signed already' ($fake.Code -eq 3 -and $fake.Said -like '*type=error;sourcepath=left out/vendor/Theirs.ps1*Not signed.*already has a signature*-Exclude*')
    $said = & $build 'main' '-Exclude', 'vendor/*,nothing/*'
    Check 'unless somebody leaves it out on purpose' ($said.Code -eq 0 -and $said.Said -notlike '*Theirs*')
    if ($env:OS -ne 'Windows_NT') {
        [void] (New-Item -ItemType SymbolicLink -Path (Join-Path $src 'Link.ps1') -Target (Join-Path $work 'Plain.ps1'))
        $linked = & $build 'main' '-Exclude', 'vendor/*'
        Check 'a link to a file somewhere else is never sent' ($linked.Code -eq 3 -and $linked.Said -like '*It''s a link to another file*')
        [IO.File]::Delete((Join-Path $src 'Link.ps1'))
        & $add 'fine.PS1' "Get-Culture`r`n"
        if ([IO.Directory]::GetFiles($src).Count -eq 2) {
            $twins = & $build 'main' '-Exclude', 'vendor/*'
            Check 'two names that Windows can''t tell apart stop the build' ($twins.Code -eq 1 -and $twins.Said -like '*can''t tell apart*')
            [IO.File]::Delete((Join-Path $src 'fine.PS1'))
        }
    }
    # A build system that can't prove which pipeline is running uses a token, and still sends nothing twice.
    $env:BRIGALOW_TOKEN = "brg_$org.good"
    [void] (& $log)
    [void] (& $build 'nobody' '-Exclude', 'vendor/*')
    $once = @(& $log | Where-Object { $_.What -eq 'file' }).Count
    $tokened = & $build 'nobody' '-Exclude', 'vendor/*'
    Check 'a build can use a token instead, and still sends nothing twice' ($once -eq 1 -and $tokened.Code -eq 0 -and -not @(& $log | Where-Object { $_.What -in 'file', 'identity' }).Count)
    $env:BRIGALOW_TOKEN = "brg_$org.ended"
    $ended = & $build 'nobody' '-Exclude', 'vendor/*'
    Check 'a build whose token has ended is told so' ($ended.Code -eq 1 -and $ended.Said -like '*didn''t accept the token in BRIGALOW_TOKEN*new one*' -and $ended.Said -notlike '*went wrong*')
    $env:BRIGALOW_TOKEN = $null
    $src = $from2

    $env:SYSTEM_ACCESSTOKEN = $null
    $env:TF_BUILD = 'True'; $env:SYSTEM_OIDCREQUESTURI = "$site/oidc/main"
    $unset = & $run @('-Pipeline') (Join-Path $work 'unset') $src
    Check 'a step that can''t say who it is explains how to fix that' ($unset.Code -eq 1 -and $unset.Said -like '*SYSTEM_ACCESSTOKEN: $(System.AccessToken)*')
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $null) }
    $env:GITHUB_ACTIONS = 'true'; $env:ACTIONS_ID_TOKEN_REQUEST_URL = "$site/oidc/main?x=1"; $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN = 'step-secret'; $env:GITHUB_WORKSPACE = $repo; $env:GITHUB_REPOSITORY = 'example-org/tools'; $env:GITHUB_RUN_NUMBER = '7'; $env:GITHUB_STEP_SUMMARY = Join-Path $work 'step.md'
    & $add 'Two;[1].ps1' "RISKY, twice`r`n"
    [void] (& $log)
    $github = & $run @('-Pipeline') (Join-Path $work 'github') $src
    Check 'it works the same way on GitHub' ($github.Code -eq 2 -and @(& $log | Where-Object { $_.What -eq 'folder' })[0].Name -eq 'example-org tools, run 7' -and $github.Said -like '*::warning file=src/Two;?1?.ps1,line=1::*' -and [IO.File]::ReadAllText((Join-Path $work 'step.md')) -like '*Needs review*')

    # Pipeline annotations for failed (key_off, timestamp_unavailable) and blocked_since_signed without re-uploading.
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $null) }
    $diagSrc = Join-Path $repo 'diag'
    [void] [IO.Directory]::CreateDirectory($diagSrc)
    [IO.File]::WriteAllText((Join-Path $diagSrc 'KeyOff.ps1'), "KEY_OFF`r`n")
    [IO.File]::WriteAllText((Join-Path $diagSrc 'TsaDown.ps1'), "TSA_DOWN`r`n")
    [IO.File]::WriteAllText((Join-Path $diagSrc 'Later.ps1'), "Get-Date`r`nBLOCK_LATER`r`n")
    $src = $diagSrc
    [void] (& $log)
    $diag1 = & $build
    $diagIssues1 = @($diag1.Said -split "`r?`n" | Where-Object { $_ -like '##vso*' })
    Check 'a build emits errors for failed uploads with plain-English failure text' (
        $diag1.Code -eq 3 -and
        @($diagIssues1 | Where-Object { $_ -like '##vso?task.logissue type=error;sourcepath=diag/KeyOff.ps1;linenumber=1;*Your organisation has turned off the signing key, or the key for its build record. Its page in Brigalow says which.' }).Count -eq 1 -and
        @($diagIssues1 | Where-Object { $_ -like "##vso?task.logissue type=error;sourcepath=diag/TsaDown.ps1;linenumber=1;*The timestamp service isn't available." }).Count -eq 1 -and
        -not @(& $orders $diag1).Count
    )
    [void] (& $control 'block-signed')
    [IO.File]::Delete((Join-Path $diagSrc 'KeyOff.ps1'))
    [IO.File]::Delete((Join-Path $diagSrc 'TsaDown.ps1'))
    [void] (& $log)
    $diag2 = & $build
    $diag2Log = @(& $log)
    $diagIssues2 = @($diag2.Said -split "`r?`n" | Where-Object { $_ -like '##vso*' })
    Check 'a build emits an error for blocked_since_signed and never re-uploads it' (
        $diag2.Code -eq 3 -and
        -not @($diag2Log | Where-Object { $_.What -eq 'file' }).Count -and
        @($diagIssues2 | Where-Object { $_ -like "##vso?task.logissue type=error;sourcepath=diag/Later.ps1;linenumber=1;*This file was blocked after it was signed. Don't use it." }).Count -eq 1 -and
        -not @(& $orders $diag2).Count
    )

    # The timestamp service is away while a build runs. The build ends with the reason, and the next one collects the file.
    $awaySrc = Join-Path $repo 'away-src'
    [void] [IO.Directory]::CreateDirectory($awaySrc)
    [IO.File]::WriteAllText((Join-Path $awaySrc 'Hold.ps1'), "TSA_AWAY`r`n# in a build`r`n")
    $src = $awaySrc
    [void] (& $log)
    $away1 = & $build
    Check 'a build doesn''t wait for hours while a service is away' ($away1.Code -eq 2 -and $away1.Said -like '*1  Waiting for a service*' -and $away1.Said -like '*type=warning;sourcepath=away-src/Hold.ps1;linenumber=1;*nobody has to approve it again*' -and $away1.Said -notlike '*needs a reviewer*')
    [void] (& $control 'services-back')
    [void] (& $log)
    $away2 = & $build
    Check 'and the next build collects it without sending it again' ($away2.Code -eq 0 -and $away2.Said -like '*1 of 1 file signed*' -and -not @(& $log | Where-Object { $_.What -eq 'file' }).Count)
    [void] (& $control 'services-away')

    # GitLab CI folder naming and plain-text diagnostics.
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $null) }
    $glSrc = Join-Path $repo 'gitlab-src'
    [void] [IO.Directory]::CreateDirectory($glSrc)
    [IO.File]::WriteAllText((Join-Path $glSrc 'Good.ps1'), "Get-Date`r`n")
    [IO.File]::WriteAllText((Join-Path $glSrc 'KeyOff.ps1'), "KEY_OFF`r`n")
    $glToken = (Invoke-RestMethod -Uri "$site/oidc/gitlab/main" -Headers @{ Authorization = 'Bearer step-secret' } -UseBasicParsing).oidcToken
    $env:GITLAB_CI = 'true'; $env:CI_PROJECT_PATH = 'example-org/tools'; $env:CI_PIPELINE_ID = '42'; $env:CI_PROJECT_DIR = $repo; $env:BRIGALOW_TOKEN = $glToken
    [void] (& $log)
    $env:BRIGALOW_TOKEN = (Invoke-RestMethod -Uri "$site/oidc/gitlab/stranger" -Headers @{ Authorization = 'Bearer step-secret' } -UseBasicParsing).oidcToken
    $open = & $run @('-Pipeline') (Join-Path $work 'open') $glSrc
    Check 'a pipeline on a branch that nothing protects is told so' ($open.Code -eq 1 -and $open.Said -like '*"ref_protected"*"false"*' -and $open.Said -like '*nothing protects this branch or tag*' -and $stranger.Said -notlike '*nothing protects*')
    $env:BRIGALOW_TOKEN = $glToken
    $gitlab = & $run @('-Pipeline') (Join-Path $work 'gitlab') $glSrc
    $glLog = @(& $log)
    Check 'GitLab CI names the folder with project path and pipeline ID and reports errors' (
        $gitlab.Code -eq 3 -and
        @($glLog | Where-Object { $_.What -eq 'folder' })[0].Name -eq 'example-org tools, pipeline 42' -and
        $gitlab.Said -like '*gitlab-src/KeyOff.ps1(1): error: Your organisation has turned off the signing key, or the key for its build record.*' -and
        -not @(& $orders $gitlab).Count -and
        $gitlab.Said -notlike "*$glToken*"
    )
    $src = $from2
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $kept[$name]) }

    # Scripts signed before Brigalow, with their old signatures taken off on the way.
    $env:BRIGALOW_TOKEN = "brg_$org.good"
    $old = Join-Path $work 'Old scripts'
    $oldOut = Join-Path $work 'Old scripts signed'
    [void] [IO.Directory]::CreateDirectory($old)
    $bom = { param($Encoding, $Text) [byte[]] ($Encoding.GetPreamble() + $Encoding.GetBytes($Text)) }
    $utf8 = New-Object Text.UTF8Encoding($true)
    $wide = New-Object Text.UnicodeEncoding($false, $true)
    $block = "`r`n# SIG # Begin signature block`r`n# MIIFuQYJKoZIhvcNAQcCoIIF`r`n# qjCCBaYCAQExDzANBgkqhk==`r`n# SIG # End signature block`r`n"
    $accent = "Get-Date # caf$([char] 0xe9) $([char] 0x65e5)`r`n"
    # What each one was before it was signed, and what's in the file now.
    $was = @{
        'Plain.ps1' = @((& $bom $utf8 "Get-Date`r`n"), (& $bom $utf8 "Get-Date`r`n$block"))
        'Accent.psm1' = @((& $bom $utf8 $accent), (& $bom $utf8 ($accent + $block)))
        'Wide.ps1' = @((& $bom $wide $accent), (& $bom $wide ($accent + $block)))
        'No end.ps1' = @((& $bom $utf8 'Get-Date'), (& $bom $utf8 "Get-Date$block"))
        'Linux.ps1' = @((& $bom $utf8 "Get-Date`n"), (& $bom $utf8 "Get-Date`n$($block.Replace("`r", ''))"))
        'Shapes.ps1xml' = @((& $bom $utf8 "<Types/>`r`n"), (& $bom $utf8 "<Types/>`r`n`r`n<!-- SIG # Begin signature block -->`r`n<!-- MIIFuQ== -->`r`n<!-- SIG # End signature block -->`r`n"))
        'Never signed.ps1' = @((& $bom $utf8 "Get-Host`r`n"), (& $bom $utf8 "Get-Host`r`n"))
    }
    if ($env:OS -eq 'Windows_NT') {
        # Real signatures, made by Windows.
        $made = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Send-ForSigning test' -CertStoreLocation Cert:\CurrentUser\My
        try {
            foreach ($name in 'Real.ps1', 'Real wide.ps1', 'Real.psd1') {
                $encoding = if ($name -like '*wide*') { $wide } else { $utf8 }
                $before2 = & $bom $encoding $accent
                [IO.File]::WriteAllBytes((Join-Path $old $name), $before2)
                [void] (Set-AuthenticodeSignature -LiteralPath (Join-Path $old $name) -Certificate $made)
                $was[$name] = @($before2, [IO.File]::ReadAllBytes((Join-Path $old $name)))
            }
        } finally { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($made.Thumbprint)" }
        Check 'Windows really signed the test scripts' (@('Real.ps1', 'Real wide.ps1', 'Real.psd1' | Where-Object { $was[$_][1].Length -gt $was[$_][0].Length + 500 }).Count -eq 3)
    }
    foreach ($name in $was.Keys) { [IO.File]::WriteAllBytes((Join-Path $old $name), $was[$name][1]) }
    # None of these is a whole signature at the end, so nothing may be taken out of them.
    $strange = @{
        'Code after.ps1' = "Get-Date`r`n${block}Remove-Item C:\`r`n"
        'Code inside.ps1' = "Get-Date`r`n$($block.Replace('# qj', "Remove-Item C:\`r`n# qj"))"
        'Words inside.ps1' = "Get-Date`r`n$($block.Replace('# qj', "# not a signature`r`n# qj"))"
        'Two.ps1' = "Get-Date`r`n$block$block"
        'Cut short.ps1' = "Get-Date`r`n`r`n# SIG # Begin signature block`r`n# MIIFuQ==`r`n"
    }
    foreach ($name in $strange.Keys) { [IO.File]::WriteAllBytes((Join-Path $old $name), (& $bom $utf8 $strange[$name])) }
    $hash = { param($Bytes) $sha = [Security.Cryptography.SHA256]::Create(); -join ($sha.ComputeHash([byte[]] $Bytes) | ForEach-Object { $_.ToString('x2') }) }
    $signedBefore = @($was.Keys | Where-Object { $_ -ne 'Never signed.ps1' -and $_ -notlike '*.ps1xml' })
    $files1 = @(Get-ChildItem $old -File | Sort-Object Name | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash })
    $kept1 = & $run @() $oldOut $old
    $all = & $results $oldOut
    Check 'signed scripts are left out unless you ask, and it says how' (@($signedBefore | Where-Object { $all[$_].Result -eq 'Can''t be signed' }).Count -eq $signedBefore.Count -and $kept1.Said -like "*couldn't be sent because of an old signature*-RemoveSignatures*")
    $taken = & $run @('-RemoveSignatures') $oldOut $old
    $all = & $results $oldOut
    Check 'what''s sent is exactly what was there before it was signed' (-not @($was.Keys | Where-Object { $all[$_].'SHA-256 of the original' -ne (& $hash $was[$_][0]) }).Count)
    Check 'they come back signed, and the report says what was done' (-not @($signedBefore | Where-Object { $all[$_].Result -ne 'Signed' -or $all[$_].Details -notlike 'Passed every check. Sent without its old signature*' }).Count -and $all['Never signed.ps1'].Result -eq 'Signed' -and $all['Never signed.ps1'].Details -eq 'Passed every check' -and $taken.Said -like '*went without their old signatures*')
    if ($env:OS -eq 'Windows_NT') { Check 'it says whose signature came off' ($all['Real.ps1'].Details -like '*from Send-ForSigning test' -and $taken.Said -like '*3  Send-ForSigning test*' -and $kept1.Said -like '*3  Send-ForSigning test*') }
    Check 'anything odd about a signature leaves the script alone' (-not @($strange.Keys | Where-Object { $all[$_].Result -ne 'Can''t be signed' -or [IO.File]::Exists((Join-Path $oldOut $_)) }).Count)
    [void] (& $log)
    $once = & $run @('-RemoveSignatures') $oldOut $old
    Check 'running it again sends none of them twice, or says it did' ($once.Code -eq 0 -and $once.Said -like '*12 files*'.Replace('12', [string] ($was.Count + $strange.Count)) -and $once.Said -notlike '*went without*' -and -not @(& $log | Where-Object { $_.What -eq 'file' -and $was.ContainsKey($_.Name) }).Count)
    [IO.File]::Delete((Join-Path $oldOut 'Plain.ps1'))
    $forgot = & $run @() $oldOut $old
    Check 'leaving it off the next time says so, and not that something broke' ((& $results $oldOut)['Plain.ps1'].Details -like '*Add -RemoveSignatures again*' -and $forgot.Said -like '*run this again with -RemoveSignatures*')
    Check 'the signed files on this computer don''t change' (-not (Compare-Object $files1 @(Get-ChildItem $old -File | Sort-Object Name | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash })))
    $ErrorActionPreference = 'Continue'
    $single = & $shell -NoProfile -ExecutionPolicy Bypass -File $tool -OneFile (Join-Path $old 'Accent.psm1') -Server $site -Organisation $org -Project $project -Every 1 -RemoveSignatures 2>&1 | Out-String
    $singleCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Check 'one script can go the same way' ($singleCode -eq 0 -and $single -like '*without its old signature*' -and [IO.File]::Exists((Join-Path $old 'Signed/Accent.psm1')))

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
    [void] (& $control 'signin/1')
    $slow = & $run '-Application', $app, '-Tenant', $tenant $mine
    Check 'signing in waits until Brigalow is back' ($slow.Code -eq 2 -and $slow.Said -like '*Still trying*')
    [void] (& $control 'signin/9')
    $shut = & $run '-Application', $app, '-Tenant', $tenant, '-Patience', '1' $mine
    [void] (& $control 'signin/0')
    Check 'if it doesn''t come back, nobody is told that their account is the problem' ($shut.Code -eq 1 -and $shut.Said -like '*Nothing is wrong with your account*' -and $shut.Said -notlike '*IDs are right*')
    [IO.File]::WriteAllText((Join-Path $bin 'out'), '')
    $out = & $run '-Application', $app $mine
    Check 'someone who isn''t signed in is told what to run' ($out.Code -eq 1 -and $out.Said -like "*az login --allow-no-subscriptions --scope api://$app/cli*")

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
