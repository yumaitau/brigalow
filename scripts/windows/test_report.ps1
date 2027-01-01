<#
Tests Get-SigningReport.ps1 on a real Windows computer. It adds two test certificates to this computer's stores and
takes them out again, so run it as an administrator on a computer you can throw away, such as a GitHub runner.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'Get-SigningReport.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ('report-' + [guid]::NewGuid())
$share = Join-Path $work 'scripts'
[void] (New-Item -ItemType Directory -Path "$share\Finance\Month end", "$share\Old", "$share\Locked", "$share\Odd [names]")
$fails = @()
function Check([string] $What, [bool] $Good) {
    if ($Good) { "ok    $What" } else { "FAIL  $What"; $script:fails += $What }
}
$old = @{ CertStoreLocation = 'Cert:\CurrentUser\My'; Type = 'CodeSigningCert'; NotAfter = (Get-Date).AddDays(3) }
$ours = New-SelfSignedCertificate @old -Subject 'CN=Example Department, O=Example'
$theirs = New-SelfSignedCertificate @old -Subject 'CN=Somebody Else, O=Elsewhere'
$public = Join-Path $work 'ours.cer'
[void] (Export-Certificate -Cert $ours -FilePath $public)
$trusted = foreach ($store in 'Root', 'TrustedPublisher') { Import-Certificate -FilePath $public -CertStoreLocation "Cert:\LocalMachine\$store" }
try {
    $script = "Get-Date`r`n"
    $write = { param($File, $Text = $script) [IO.File]::WriteAllText($File, $Text, (New-Object Text.UTF8Encoding($true))) }
    $zip = {
        param($File, [string[]] $Parts)
        Add-Type -AssemblyName System.IO.Compression
        $stream = [IO.File]::Create($File)
        $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
        foreach ($part in $Parts) { $entry = $archive.CreateEntry("xl/$part").Open(); $entry.WriteByte(1); $entry.Dispose() }
        $archive.Dispose()
    }
    $odd = 'caf' + [char] 0xe9 + ' ' + [char] 0x65e5 + '.ps1'
    & $write "$share\plain.ps1"
    & $write "$share\module.psm1"
    & $write "$share\signed.ps1"
    & $write "$share\changed.ps1"
    & $write "$share\theirs.ps1"
    & $write "$share\Finance\Month end\plain.ps1"
    & $write "$share\Odd [names]\[a] 'b', c.ps1"
    & $write "$share\Odd [names]\$odd"
    & $write "$share\Odd [names]\=1+1.ps1"
    & $write "$share\Odd [names]\  =1+1.ps1"
    & $write "$share\Old\start.bat"
    # One of each kind that Brigalow doesn't sign.
    [void] (New-Item -ItemType Directory "$share\Kinds")
    $advice = [ordered] @{
        'a.bat' = 'can''t check*App Control can''t stop it'; 'a.cmd' = 'can''t check*App Control can''t stop it'; 'a.hta' = 'can''t check*'; 'a.wsh' = 'can''t check*'
        'a.vbs' = 'can check*doesn''t sign*'; 'a.vbe' = 'can check*doesn''t sign*'; 'a.js' = 'can check*doesn''t sign*'; 'a.jse' = 'can check*doesn''t sign*'; 'a.wsf' = 'can check*doesn''t sign*'
        'a.xls' = 'newer format*'; 'a.pps' = 'newer format*'
    }
    $byHand = [ordered] @{
        'a.accdb' = 'Access'; 'a.mdb' = 'Access'; 'a.accda' = 'Access'; 'a.accde' = 'Access'; 'a.mde' = 'Access'; 'VbaProject.otm' = 'Outlook'
        'a.vsdm' = 'Visio'; 'a.vssm' = 'Visio'; 'a.vstm' = 'Visio'; 'a.mpp' = 'Project'; 'a.mpt' = 'Project'; 'a.py' = 'Python'; 'a.PYW' = 'Python'
    }
    foreach ($name in @($advice.Keys) + @($byHand.Keys)) { & $write "$share\Kinds\$name" }
    & $write "$share\Old\notes.txt"
    & $write "$share\Old\figures.xls"
    & $write "$share\Old\password.xlsm" 'not a zip file'
    & $write "$share\Locked\hidden.ps1"
    [IO.File]::WriteAllText("$share\wide.ps1", $script, [Text.Encoding]::Unicode)
    & $zip "$share\none.xlsm" 'workbook.xml'
    & $zip "$share\macros.xlsm" 'vbaProject.bin'
    & $zip "$share\show.ppsm" 'vbaProject.bin'
    & $zip "$share\older.xlsm" 'vbaProject.bin', 'vbaProjectSignature.bin', 'vbaProjectSignatureAgile.bin'
    & $zip "$share\newest.xlsm" 'vbaProject.bin', 'vbaProjectSignature.bin', 'vbaProjectSignatureV3.bin'
    [IO.File]::Copy("$env:SystemRoot\System32\whoami.exe", "$share\tool.exe")
    foreach ($name in 'signed', 'changed') { [void] (Set-AuthenticodeSignature "$share\$name.ps1" $ours -HashAlgorithm SHA256) }
    [void] (Set-AuthenticodeSignature "$share\theirs.ps1" $theirs -HashAlgorithm SHA256)
    # What Windows can sign and check, whoever signs it. The report and Brigalow both say so to people.
    $signable = [ordered] @{
        'ps1' = '# Hello'; 'ps1xml' = '<Configuration><!-- Hello --></Configuration>'; 'vbs' = "' Hello"; 'vbe' = "' Hello"; 'js' = '// Hello'; 'jse' = '// Hello'
        'wsf' = '<job><script language="VBScript">WScript.Echo "Hello"</script></job>'
    }
    [void] (New-Item -ItemType Directory "$share\Windows")
    foreach ($type in $signable.Keys) {
        foreach ($name in 'kept', 'edited') {
            $file = "$share\Windows\$name.$type"
            # Windows Script Host can't run a file that starts with a byte order mark.
            [IO.File]::WriteAllText($file, "$($signable[$type])`r`n", [Text.Encoding]::ASCII)
            [void] (Set-AuthenticodeSignature $file $ours -HashAlgorithm SHA256)
        }
        Check "Windows can sign a .$type file, and check it" ((Get-AuthenticodeSignature $file).Status -eq 'Valid')
        # One letter, and every other byte stays as it was.
        $plain = [Text.Encoding]::GetEncoding(28591)
        $text = $plain.GetString([IO.File]::ReadAllBytes($file))
        [IO.File]::WriteAllBytes($file, $plain.GetBytes($text.Remove($text.IndexOf('Hello') + 1, 1).Insert($text.IndexOf('Hello') + 1, 'u')))
        Check "and sees that a .$type file was changed" ((Get-AuthenticodeSignature $file).Status -eq 'HashMismatch')
    }
    # After a refusal, PowerShell keeps the file open until it ends. So other ones do this: one that signs, and one that looks.
    $powershell = (Get-Process -Id $PID).Path
    $types = 'bat', 'cmd', 'hta', 'wsh', 'reg', 'py'
    foreach ($type in $types) { & $write (Join-Path $work "refused.$type") }
    $each = "`$ErrorActionPreference = 'SilentlyContinue'; foreach (`$file in Get-ChildItem -LiteralPath '$work' -Filter 'refused.*')"
    [void] (& $powershell -NoProfile -Command "$each { try { Set-AuthenticodeSignature `$file.FullName (Get-Item 'Cert:\CurrentUser\My\$($ours.Thumbprint)') -HashAlgorithm SHA256 } catch { } }")
    $found = @(& $powershell -NoProfile -Command "$each { `$file.Extension + ' ' + (Get-AuthenticodeSignature `$file.FullName).Status }")
    foreach ($type in $types) {
        $said = @($found -like ".$type *")
        Check "Windows can't sign a .$type file" ($said.Count -eq 1 -and $said[0] -in ".$type UnknownError", ".$type NotSigned")
    }
    $text = [IO.File]::ReadAllText("$share\changed.ps1")
    [IO.File]::WriteAllText("$share\changed.ps1", $text.Replace('Get-Date', 'Get-Host'), (New-Object Text.UTF8Encoding($true)))
    # A link that leads back to where it started, which would never end if it were followed.
    [void] (cmd /c mklink /J "$share\Finance\back" "$share")
    # Somewhere even an administrator can't look.
    [void] (icacls "$share\Locked" /deny 'Everyone:(RD)')

    $before = Get-ChildItem $share -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notlike '*\back\*' } | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash + $_.LastWriteTimeUtc.Ticks }

    $report = Join-Path $work 'report.csv'
    # Somebody has this one open, so that nobody else can. The report only needs its name.
    $open = [IO.File]::Open("$share\Kinds\a.accdb", 'Open', 'ReadWrite', 'None')
    try { $said = & $tool -Path $share -Report $report -BatchFolder "$work\ToSign" -BatchSize 4 | Out-String } finally { $open.Dispose() }
    $rows = Import-Csv -LiteralPath $report
    $result = { param($Name, $Folder = $share) $rows | Where-Object { $_.File -eq $Name -and $_.Folder -eq $Folder } | ForEach-Object { $_.Result } }

    Check 'an unsigned script' ((& $result 'plain.ps1') -eq 'Not signed')
    Check 'an unsigned module' ((& $result 'module.psm1') -eq 'Not signed')
    Check 'an unsigned script saved as UTF-16' ((& $result 'wide.ps1') -eq 'Not signed')
    Check 'a script in a folder with a space' ((& $result 'plain.ps1' "$share\Finance\Month end") -eq 'Not signed')
    Check 'a script we signed' ((& $result 'signed.ps1') -eq 'Signed')
    Check 'who signed it' (($rows | Where-Object File -eq 'signed.ps1').'Signed by' -eq 'Example Department')
    Check 'a script changed after signing' ((& $result 'changed.ps1') -eq 'Changed after signing')
    Check 'a script signed by someone else' ((& $result 'theirs.ps1') -eq 'Signed, but not trusted here')
    Check 'brackets, quotes and commas in a name' ((& $result "[a] 'b', c.ps1" "$share\Odd [names]") -eq 'Not signed')
    Check 'letters from other languages' ((& $result $odd "$share\Odd [names]") -eq 'Not signed')
    Check 'a name Excel would run as a formula' ((& $result "'=1+1.ps1" "$share\Odd [names]") -eq 'Not signed')
    Check 'a name with leading spaces before a formula' ((& $result "'  =1+1.ps1" "$share\Odd [names]") -eq 'Not signed')
    Check 'a batch file' ((& $result 'start.bat' "$share\Old") -eq "Brigalow can't sign it")
    Check 'an old workbook' ((& $result 'figures.xls' "$share\Old") -eq "Brigalow can't sign it")
    $kinds = @{}
    foreach ($row in $rows | Where-Object Folder -eq "$share\Kinds") { $kinds[$row.File] = $row }
    foreach ($name in $advice.Keys) { Check "what to do about $name" ($kinds[$name].Result -eq "Brigalow can't sign it" -and $kinds[$name].Kind -eq 'Other' -and $kinds[$name].Note -like "*$($advice[$name])*") }
    foreach ($name in $byHand.Keys) { Check "$name has a group of its own" ($kinds[$name].Result -eq 'Not checked' -and $kinds[$name].Kind -eq $byHand[$name] -and $kinds[$name].Note) }
    foreach ($type in 'vbs', 'vbe', 'js', 'jse', 'wsf') {
        $row = $rows | Where-Object File -eq "kept.$type"
        Check "who signed a .$type file" ($row.Result -eq 'Signed' -and $row.'Signed by' -eq 'Example Department' -and $row.Note -like '*something else signed it')
        Check "a .$type file that was changed" (($rows | Where-Object File -eq "edited.$type").Result -eq 'Changed after signing')
    }
    Check 'it never says that one has macros' (-not ($kinds.Values | Where-Object { $_.Note -match '\bhas (macros|code)' -and $_.Note -notlike 'If it has*' }))
    Check 'the columns haven''t changed' (($rows[0].PSObject.Properties.Name -join '|') -eq 'Result|Kind|File|Folder|Signed by|Certificate ends|Last changed|Bytes|Note')
    Check 'the summary counts the ones it didn''t check' ($said -match '(?m)^\s+13\s+Not checked')
    Check 'unsigned macros in a slide show' ((& $result 'show.ppsm') -eq 'Not signed')
    Check 'a workbook with a password' ((& $result 'password.xlsm' "$share\Old") -eq "Couldn't be read")
    Check 'a workbook without macros' ((& $result 'none.xlsm') -eq 'No macros')
    Check 'unsigned macros' ((& $result 'macros.xlsm') -eq 'Not signed')
    Check 'an older macro signature' ((& $result 'older.xlsm') -eq 'Has an older macro signature')
    Check 'the newest macro signature' ((& $result 'newest.xlsm') -eq 'Has the newest macro signature')
    Check 'other files are left out' (-not (& $result 'notes.txt' "$share\Old"))
    Check 'programs are left out unless asked for' (-not (& $result 'tool.exe'))
    Check 'a link is listed and not followed' ((& $result 'back' "$share\Finance") -eq 'Not followed' -and -not ($rows | Where-Object { $_.Folder -like '*\back*' }))
    Check 'a folder it can''t open is listed' (@($rows | Where-Object { $_.Kind -eq 'Folder' -and $_.Folder -eq "$share\Locked" -and $_.Result -eq "Couldn't be read" }).Count -eq 1)
    Check 'the summary counts the unsigned files' ($said -match '(?m)^\s+10\s+Not signed')

    $copies = @(Get-ChildItem -LiteralPath "$work\ToSign" -Recurse -File)
    $batches = @(Get-ChildItem -LiteralPath "$work\ToSign" -Directory)
    Check 'unsigned files and older macros are copied, and nothing else' ($copies.Count -eq 11 -and -not ($copies | Where-Object { $_.Name -like 'a.*' -or $_.Name -in 'VbaProject.otm', 'signed.ps1', 'changed.ps1', 'theirs.ps1', 'none.xlsm', 'newest.xlsm', 'start.bat' }))
    Check 'in batches of the size asked for' ($batches.Count -eq 3 -and -not ($batches | Where-Object { @(Get-ChildItem -LiteralPath $_.FullName -Recurse -File).Count -gt 4 }))
    Check 'each keeps its folders' (@($copies | Where-Object { $_.FullName -match '\\Batch \d{3}\\scripts\\Finance\\Month end\\plain\.ps1$' }).Count -eq 1)

    $after = Get-ChildItem $share -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notlike '*\back\*' } | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash + $_.LastWriteTimeUtc.Ticks }
    Check 'no original was touched' (-not (Compare-Object $before $after))

    $refused = { param([hashtable] $With) try { [void] (& $tool @With); $false } catch { $true } }
    Check 'an existing report is never replaced' (& $refused @{ Path = $share; Report = $report })
    Check 'a batch folder inside the share is refused' (& $refused @{ Path = $share; Report = "$work\b.csv"; BatchFolder = "$share\ToSign" })
    Check 'a batch folder with files in it is refused' (& $refused @{ Path = $share; Report = "$work\c.csv"; BatchFolder = "$work\ToSign" })
    Check 'a folder that isn''t there is refused' (& $refused @{ Path = "$work\nothing"; Report = "$work\d.csv" })

    [void] (& $tool -Path $share -Programs -Report "$work\programs.csv")
    Check 'programs are checked when asked for' ((Import-Csv "$work\programs.csv" | Where-Object File -eq 'tool.exe').Result -in 'Signed', 'Not signed')

    # Which ones are the current version, by the spreadsheet from Brigalow. One was signed as something else and renamed since.
    [IO.File]::WriteAllText("$share\Door.ps1", "Get-Date # an old version`r`n")
    foreach ($copy in 'signed (2).ps1', 'signed(3).ps1') { Copy-Item -LiteralPath "$share\signed.ps1" -Destination "$share\$copy" }
    $renamedHash = (Get-FileHash -LiteralPath "$share\Door.ps1").Hash.ToLowerInvariant()
    $hash = { param($Name) (Get-FileHash -LiteralPath "$share\$Name").Hash.ToLowerInvariant() }
    $rows = @(
        @{ File = 'signed.ps1'; Now = ''; Copy = (& $hash 'signed.ps1'); Newer = '' }
        @{ File = 'Harmless.ps1'; Now = ''; Copy = "bb; $renamedHash"; Newer = '' }
        @{ File = 'theirs.ps1'; Now = ''; Copy = 'aa; ' + (& $hash 'theirs.ps1'); Newer = '2026-12-30 01:02' }
        @{ File = 'wide.ps1'; Now = ''; Copy = (& $hash 'wide.ps1'); Newer = '' }
        @{ File = 'wide.ps1'; Now = 'Now blocked'; Copy = (& $hash 'wide.ps1'); Newer = '2026-12-30 01:02' }
        @{ File = 'macros.xlsm'; Now = 'Needs a reviewer'; Copy = (& $hash 'macros.xlsm'); Newer = '' }
        @{ File = 'never-downloaded.ps1'; Now = ''; Copy = ''; Newer = '' }
        @{ File = 'older.xlsm'; Now = 'Key turned off'; Copy = (& $hash 'older.xlsm'); Newer = '2026-12-30 01:02' }
    ) | ForEach-Object { [pscustomobject] [ordered] @{ File = $_.File; 'Signed (UTC)' = '2026-03-01 09:00'; Now = $_.Now; 'Found since' = 'Deletes backups'; 'SHA-256 of the signed copy' = $_.Copy; 'A newer file with this name was signed (UTC)' = $_.Newer; 'Uploaded by' = 'Sam Riley'; 'Approved by' = "Alex Chen for $($_.File)"; 'Ticket or change number' = 'CHG-7'; Link = 'https://brigalow.example/1' } }
    $rows | Export-Csv -LiteralPath "$work\brigalow.csv" -NoTypeInformation -Encoding UTF8
    $said = & $tool -Path $share -Report "$work\current.csv" -SignedFiles "$work\brigalow.csv" | Out-String
    $rows = Import-Csv -LiteralPath "$work\current.csv"
    $here = { param($Name) $rows | Where-Object { $_.File -eq $Name -and $_.Folder -eq $share } | ForEach-Object { $_.'In Brigalow' } }
    Check 'the current version' ((& $here 'signed.ps1') -eq 'Current')
    Check 'a second download isn''t another name' ((& $here 'signed (2).ps1') -eq 'Current' -and (& $here 'signed(3).ps1') -eq 'Current')
    Check 'one that was signed under another name' ((& $here 'Door.ps1') -eq 'Signed under another name' -and ($rows | Where-Object File -eq 'Door.ps1').'About that' -like '*as Harmless.ps1*')
    Check 'one that a newer one replaced, and when' ((& $here 'theirs.ps1') -eq 'Replaced by a newer one' -and ($rows | Where-Object File -eq 'theirs.ps1').'About that' -like '*2026-12-30 01:02*')
    Check 'one that was blocked, whatever else is said about it' ((& $here 'wide.ps1') -eq 'Blocked since it was signed' -and ($rows | Where-Object File -eq 'wide.ps1').'About that' -eq 'Deletes backups')
    Check 'one that nobody read, and now a reviewer should' ((& $here 'macros.xlsm') -eq 'Needs a reviewer')
    Check 'one that Brigalow didn''t sign like this' ((& $here 'plain.ps1') -eq 'Not a signed copy from Brigalow' -and (& $here 'changed.ps1') -eq 'Not a signed copy from Brigalow')
    Check 'one whose key was turned off' ((& $here 'older.xlsm') -eq 'Signed with a key that was turned off')
    $one = $rows | Where-Object { $_.File -eq 'signed.ps1' -and $_.Folder -eq $share }
    Check 'who was behind each one' ($one.'Uploaded by' -eq 'Sam Riley' -and $one.'Approved by' -eq 'Alex Chen for signed.ps1' -and $one.'Ticket or change number' -eq 'CHG-7' -and $one.Link -eq 'https://brigalow.example/1')
    Check 'files of a kind that Brigalow doesn''t sign aren''t compared' (-not ($rows | Where-Object { $_.Kind -notin 'Script', 'Office file', 'Program' -and ($_.'In Brigalow' -or $_.'About that') }))
    Check 'nobody is behind one that Brigalow didn''t sign' (-not ($rows | Where-Object File -eq 'plain.ps1' | Select-Object -First 1).'Approved by')
    Check 'the summary counts them' ($said -match '(?m)^\s+3\s+Current' -and $said -match '(?m)^\s+1\s+Signed under another name' -and $said -match '(?m)^\s+1\s+Blocked since')
    Check 'any other spreadsheet is refused' (& $refused @{ Path = $share; Report = "$work\e.csv"; SignedFiles = $report })

    # A whole share, and two folders with one name.
    $name = 'report-' + (Get-Random)
    [void] (New-SmbShare -Name $name -Path "$share\Finance" -ReadAccess Everyone)
    try {
        [void] (New-Item -ItemType Directory "$work\again\$name")
        & $write "$work\again\$name\plain.ps1"
        $said = & $tool -Path "\\localhost\$name", "$work\again\$name" -Report "$work\shares.csv" -BatchFolder "$work\Shares" | Out-String
        $copies = @(Get-ChildItem -LiteralPath "$work\Shares" -Recurse -File | ForEach-Object { $_.FullName -replace '^.*\\Shares\\' })
        Check 'a link inside a share isn''t followed' (@(Import-Csv "$work\shares.csv" | Where-Object { $_.Result -eq 'Not followed' -and $_.File -eq 'back' }).Count -eq 1)
        Check 'a whole share, and two folders with one name' ($copies.Count -eq 2 -and $copies -contains "Batch 001\$name 2\plain.ps1" -and $copies -contains "Batch 001\$name\Month end\plain.ps1")
    } finally {
        Remove-SmbShare -Name $name -Force
    }

    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($tool, [ref] $tokens, [ref] $parseErrors)
    $protect = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Protect-Cell' }, $true)
    . ([scriptblock]::Create($protect.Extent.Text))
    Check 'formula guard covers leading whitespace and control characters' (
        (Protect-Cell '=1+1') -eq "'=1+1" -and
        (Protect-Cell '  =1+1') -eq "'  =1+1" -and
        (Protect-Cell "`n+1+1") -eq "'`n+1+1" -and
        (Protect-Cell "`tfoo") -eq "'`tfoo" -and
        (Protect-Cell "`rfoo") -eq "'`rfoo" -and
        (Protect-Cell ' -1') -eq "' -1" -and
        (Protect-Cell ' @SUM(A1)') -eq "' @SUM(A1)" -and
        (Protect-Cell '  plain.ps1') -eq '  plain.ps1' -and
        (Protect-Cell "a`n=1") -eq "a`n=1"
    )

    # Enough files to show that it keeps going, and roughly how fast.
    $many = Join-Path $work 'many'
    foreach ($n in 0..39) { [void] (New-Item -ItemType Directory "$many\$n"); foreach ($m in 0..49) { [IO.File]::WriteAllText("$many\$n\s$m.ps1", "Get-Date # $n $m`r`n") } }
    $time = Measure-Command { $said = & $tool -Path $many -Report "$work\many.csv" | Out-String }
    Check '2,000 files' (@(Import-Csv "$work\many.csv").Count -eq 2000 -and $said -match '2,000  Not signed')
    '      2,000 files took {0:N1} seconds in PowerShell {1}' -f $time.TotalSeconds, $PSVersionTable.PSVersion
} finally {
    [void] (icacls "$share\Locked" /remove:d Everyone)
    cmd /c rmdir "$share\Finance\back"
    foreach ($one in $trusted) { Remove-Item -LiteralPath $one.PSPath }
    foreach ($one in $ours, $theirs) { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($one.Thumbprint)" }
    Remove-Item -LiteralPath $work -Recurse -Force
}
if ($fails) { throw "$($fails.Count) of the checks failed" }
'Every check passed.'
