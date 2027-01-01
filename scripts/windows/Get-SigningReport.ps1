<#
.SYNOPSIS
Reports which scripts, Office macros and programs in a folder or file share are signed.

.DESCRIPTION
Goes through every folder under -Path and writes one line for each file it finds to a spreadsheet (CSV).
It only reads files, and never runs, changes, moves or uploads one. It uses what Windows on this computer
trusts, so run it on a computer that already has your signing certificates.

It also lists files that can run things but that Brigalow doesn't sign, such as .bat and .vbs. If Windows can check a signature on
one, the report says whether it has one and who made it. Access, Outlook, Visio, Project
and Python files are listed as Not checked, with what to do about each. It goes by their names, and never opens them.

With -BatchFolder, it also copies the unsigned scripts and Office files into folders of up to 1,000, ready to
send to Brigalow one folder at a time. The originals stay where they are.

.PARAMETER Path
The folders to look in, such as \\files\scripts.

.PARAMETER Report
Where to save the report. The usual place is a new file in the current folder.

.PARAMETER Programs
Also looks at programs and installers (.exe, .dll, .ocx and .msi). This takes much longer.

.PARAMETER SignedFiles
The spreadsheet from Download for Excel on Brigalow's Signed files page. The report then says which files are the
current signed version, which have been replaced or blocked, which were signed under another name, and which didn't come
from Brigalow as they are now. It also
says who uploaded and approved each one, with its ticket and a link to its page.

.PARAMETER BatchFolder
An empty or new folder for copies of the unsigned files.

.PARAMETER BatchSize
How many files go in each batch. Brigalow takes up to 1,000 at a time.

.EXAMPLE
.\Get-SigningReport.ps1 -Path \\files\scripts

.EXAMPLE
.\Get-SigningReport.ps1 -Path \\files\scripts, D:\Tools -BatchFolder D:\ToSign

.EXAMPLE
.\Get-SigningReport.ps1 -Path \\files\scripts -SignedFiles .\brigalow-signed-files.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string[]] $Path,

    [string] $Report = ('Signing report {0:yyyy-MM-dd HHmm}.csv' -f (Get-Date)),

    [switch] $Programs,

    [string] $SignedFiles,

    [string] $BatchFolder,

    [ValidateRange(1, 1000)]
    [int] $BatchSize = 1000
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$scriptTypes = '.ps1', '.psm1', '.psd1', '.ps1xml'
$officeTypes = '.docm', '.dotm', '.xlsm', '.xltm', '.xlam', '.pptm', '.potm', '.ppam', '.ppsm'
$programTypes = '.exe', '.dll', '.ocx', '.msi'
# These can run things too, but Brigalow doesn't sign them. Better to know they're there.
$otherTypes = '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta'
$oldOfficeTypes = '.doc', '.dot', '.xls', '.xlt', '.xla', '.xlsb', '.ppt', '.pot', '.pps', '.ppa'
# Windows can check a signature on these, if something else puts one there. The test for this script proves that, and that it
# can't on the rest of $otherTypes.
$windowsChecks = '.vbs', '.vbe', '.js', '.jse', '.wsf'
# These can have macros or code too. Some are very big, so this never opens one, and never says that it has any.
$accessTypes = '.accdb', '.mdb', '.accda'
$lockedAccessTypes = '.accde', '.mde'
$outlookTypes = '.otm'
$visioTypes = '.vsdm', '.vssm', '.vstm'
$projectTypes = '.mpp', '.mpt'
$pythonTypes = '.py', '.pyw'

$signed = 'Signed'
$unsigned = 'Not signed'
$changed = 'Changed after signing'
$untrusted = 'Signed, but not trusted here'
$outdated = 'Has an older macro signature'
$macroSigned = 'Has the newest macro signature'
$noMacros = 'No macros'
$cannotSign = 'Brigalow can''t sign it'
$notChecked = 'Not checked'
$unreadable = 'Couldn''t be read'
# And what Brigalow says about it, with -SignedFiles.
$current = 'Current'
$replaced = 'Replaced by a newer one'
$renamed = 'Signed under another name'
$blocked = 'Blocked since it was signed'
$keyOff = 'Signed with a key that was turned off'
$questioned = 'Needs a reviewer'
$unknown = 'Not a signed copy from Brigalow'
# Copied from Brigalow's spreadsheet, for whoever has to account for the file.
$behind = 'Uploaded by', 'Approved by', 'Ticket or change number', 'Link'

function Get-SignatureState {
    # What Windows says about a script or program.
    param([string] $File)
    $found = Get-AuthenticodeSignature -LiteralPath $File
    $signer = ''
    $ends = ''
    if ($found.SignerCertificate) {
        $signer = $found.SignerCertificate.GetNameInfo('SimpleName', $false)
        $ends = $found.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')
    }
    $state = switch ([string] $found.Status) {
        'Valid' { $signed }
        'NotSigned' { $unsigned }
        'HashMismatch' { $changed }
        # Windows gives this for a file with no signature that it can't put one on, such as an empty script.
        'UnknownError' { if ($signer) { $untrusted } else { $unsigned } }
        default { if ($signer) { $untrusted } else { $unreadable } }
    }
    [pscustomobject] @{ State = $state; Signer = $signer; Ends = $ends; Note = '' }
}

function Get-MacroState {
    # Which kinds of macro signature an Office file has. Only Office can say whether one is good.
    param([string] $File)
    $stream = [IO.File]::Open($File, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read)
        $names = @($zip.Entries | ForEach-Object { $_.Name })
    } catch [IO.InvalidDataException] {
        throw 'It isn''t a normal Office file. It may have a password'
    } finally {
        $stream.Dispose()
    }
    $note = ''
    if ($names -notcontains 'vbaProject.bin') {
        $state = $noMacros
    } elseif ($names -contains 'vbaProjectSignatureV3.bin') {
        $state = $macroSigned
        $note = 'Open it in Office to check who signed it'
    } elseif ($names -contains 'vbaProjectSignatureAgile.bin' -or $names -contains 'vbaProjectSignature.bin') {
        $state = $outdated
        $note = 'Sign it again. Attackers can change macros without breaking an older signature'
    } else {
        $state = $unsigned
    }
    [pscustomobject] @{ State = $state; Signer = ''; Ends = ''; Note = $note }
}

function Get-Advice {
    # What to do about a file that Brigalow doesn't sign.
    param([string] $Type)
    if ($Type -in $oldOfficeTypes) { return 'If it has macros, save it in a newer format first, such as .xlsm' }
    if ($Type -in $accessTypes) { return 'It may have macros or code. Ask its owner. If people need it, keep it in a trusted location that only a few people can change' }
    if ($Type -in $lockedAccessTypes) { return 'Nobody can read any code in this kind. Ask its owner for the original. If people need it, keep it in a trusted location that only a few people can change' }
    if ($Type -in $outlookTypes) { return 'Outlook keeps one person''s macros in a file called VbaProject.otm. Ask whose it is. If they need the macros, they can sign them in Outlook''s macro editor with a certificate of their own. If not, close Outlook and delete the file' }
    if ($Type -in $visioTypes) { return "It may have macros. Ask its owner. If it doesn't need any, save it as $($Type.Substring(0, 4))x in Visio" }
    if ($Type -in $projectTypes) { return 'It may have macros. Ask its owner. If it has some that nobody needs, delete them in Project' }
    if ($Type -in $pythonTypes) { return 'Windows can''t check a signature on this kind. Rewrite it in PowerShell, or keep it where only a few people can change it. Where nobody needs Python, App Control can stop Python itself' }
    $windows = if ($Type -in $windowsChecks) { 'It has no signature. Windows can check one on this kind, but Brigalow doesn''t sign it. ' } else { 'Windows can''t check a signature on this kind. ' }
    # App Control leaves batch files to the programs that they start.
    $windows + $(if ($Type -in '.bat', '.cmd') { 'Rewrite it in PowerShell. App Control can''t stop it, only the programs it starts' } else { 'Rewrite it in PowerShell, or stop it with App Control' })
}

function Protect-Cell {
    # Excel runs text that starts like a formula, and a file's name can be anything.
    param([string] $Text)
    if ($Text -match '\A(\s*[=+\-@]|[\t\r\n])') { "'" + $Text } else { $Text }
}

function Read-SignedFiles {
    # What Brigalow says about each signed copy, by the copy's fingerprint: how bad it is, what to call it, why, and who was
    # behind it. If the same file was signed more than once, the worst news counts. Last come the names it was signed under.
    param([string] $File)
    $rows = @(Import-Csv -LiteralPath $File)
    $print = 'SHA-256 of the signed copy'
    $newer = 'A newer file with this name was signed (UTC)'
    if (-not $rows.Count -or $rows[0].PSObject.Properties.Name -notcontains $print -or $rows[0].PSObject.Properties.Name -notcontains $newer) {
        throw "$File isn't the spreadsheet from Brigalow's Signed files page, or it's from a version before 1.87. Download it again."
    }
    $known = @{}
    $names = @{}
    foreach ($row in $rows) {
        $said = if ($row.Now -eq 'Now blocked') { @(5, $blocked, $row.'Found since') }
            elseif ($row.Now -eq 'Key turned off') { @(4, $keyOff, $row.'Found since') }
            elseif ($row.Now) { @(3, $questioned, $row.'Found since') }
            elseif ($row.$newer) { @(2, $replaced, "Signed $($row.'Signed (UTC)'). A newer one was signed $($row.$newer) (UTC)") }
            else { @(1, $current, "Signed $($row.'Signed (UTC)') (UTC)") }
        foreach ($column in $behind) { $said += if ($row.PSObject.Properties.Name -contains $column) { $row.$column } else { '' } }
        $signedAs = if ($row.PSObject.Properties.Name -contains 'File') { ([string] $row.File).TrimStart("'") } else { '' }
        foreach ($hash in $row.$print -split '; ') {
            if (-not $hash) { continue }
            if (-not $names.ContainsKey($hash)) { $names[$hash] = @() }
            $names[$hash] += $signedAs
            if (-not $known.ContainsKey($hash) -or $known[$hash][0] -lt $said[0]) { $known[$hash] = $said }
        }
    }
    foreach ($hash in @($known.Keys)) { $known[$hash] += , $names[$hash] }
    $known
}
function Get-Print {
    param([string] $File)
    $stream = [IO.File]::Open($File, 'Open', 'Read', 'ReadWrite, Delete')
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '') } finally { $hasher.Dispose(); $stream.Dispose() }
}

Add-Type -AssemblyName System.IO.Compression

$roots = @(foreach ($item in $Path) {
    $folder = Get-Item -LiteralPath $item -Force
    if (-not $folder.PSIsContainer) { throw "$item is a file. Give the folder it's in." }
    if ($folder.FullName.StartsWith('\\')) { $folder.FullName.TrimEnd('\') } else { $folder.FullName }
})
$reportFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
if (Test-Path -LiteralPath $reportFile) { throw "$reportFile is already there. Choose another name with -Report." }
$batches = $null
if ($BatchFolder) {
    $batches = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BatchFolder)
    if ((Test-Path -LiteralPath $batches) -and @(Get-ChildItem -LiteralPath $batches -Force).Count) {
        throw "$batches isn't empty. Choose a new folder with -BatchFolder."
    }
    foreach ($root in $roots) {
        if (($batches.TrimEnd('\') + '\').StartsWith($root.TrimEnd('\') + '\', 'OrdinalIgnoreCase')) {
            throw 'Choose a -BatchFolder that isn''t inside a folder you''re looking in.'
        }
    }
}

# What each starting folder is called inside a batch. Two with the same name get a number.
$called = @{}
foreach ($root in $roots) {
    # Windows' own ways of doing this give nothing for a whole share, in one version of PowerShell or the other.
    $name = ($root.TrimEnd('\') -split '\\')[-1].Replace(':', '')
    $number = 1
    while ($called.Values -contains $(if ($number -eq 1) { $name } else { "$name $number" })) { $number++ }
    $called[$root] = if ($number -eq 1) { $name } else { "$name $number" }
}

$wanted = @{}
foreach ($type in $scriptTypes) { $wanted[$type] = 'Script' }
foreach ($type in $officeTypes) { $wanted[$type] = 'Office file' }
foreach ($type in $otherTypes + $oldOfficeTypes) { $wanted[$type] = 'Other' }
foreach ($type in $accessTypes + $lockedAccessTypes) { $wanted[$type] = 'Access' }
foreach ($type in $outlookTypes) { $wanted[$type] = 'Outlook' }
foreach ($type in $visioTypes) { $wanted[$type] = 'Visio' }
foreach ($type in $projectTypes) { $wanted[$type] = 'Project' }
foreach ($type in $pythonTypes) { $wanted[$type] = 'Python' }
if ($Programs) { foreach ($type in $programTypes) { $wanted[$type] = 'Program' } }

$known = if ($SignedFiles) { Read-SignedFiles $SignedFiles }
$inBrigalow = [ordered] @{}
foreach ($state in $blocked, $keyOff, $questioned, $replaced, $renamed, $current, $unknown) { $inBrigalow[$state] = 0 }
$counts = [ordered] @{}
foreach ($state in $unsigned, $changed, $untrusted, $outdated, $signed, $macroSigned, $noMacros, $cannotSign, $notChecked, $unreadable) { $counts[$state] = 0 }
$perFolder = @{}
$seen = 0
$folders = 0
$copied = 0
$clock = [Diagnostics.Stopwatch]::StartNew()
$shown = -1

$writer = New-Object IO.StreamWriter($reportFile, $false, (New-Object Text.UTF8Encoding($true)))
try {
    $writer.WriteLine('"Result","Kind","File","Folder","Signed by","Certificate ends","Last changed","Bytes","Note"' + $(if ($known) { ',"In Brigalow","About that","' + ($behind -join '","') + '"' }))
    $write = {
        param($State, $Kind, $Name, $Folder, $Signer, $Ends, $LastChanged, $Bytes, $Note, $Here, $Why, $Who)
        $all = @($State, $Kind, $Name, $Folder, $Signer, $Ends, $LastChanged, $Bytes, $Note)
        if ($known) { $all += @($Here, $Why) + $(if ($Who) { $Who } else { @('') * $behind.Count }) }
        $cells = foreach ($cell in $all) {
            '"' + (Protect-Cell ([string] $cell)).Replace('"', '""') + '"'
        }
        $writer.WriteLine($cells -join ',')
    }

    foreach ($root in $roots) {
        # Each folder, and where it is under the one we started from.
        $waiting = New-Object Collections.Generic.Stack[object]
        $waiting.Push(@($root, ''))
        while ($waiting.Count) {
            $folder, $under = $waiting.Pop()
            $folders++
            $now = [int] $clock.Elapsed.TotalSeconds
            if ($now -ne $shown) {
                $shown = $now
                Write-Progress -Activity 'Looking for scripts, macros and programs' -Status "$seen files in $folders folders" -CurrentOperation $folder
            }
            $problems = @()
            $inside = @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue -ErrorVariable problems)
            foreach ($problem in $problems) {
                # Never leave a gap without saying so.
                $counts[$unreadable]++
                & $write $unreadable 'Folder' '' $folder '' '' '' '' $problem.Exception.Message
            }
            foreach ($item in $inside | Sort-Object Name -Descending) {
                if ($item.PSIsContainer) {
                    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        # A link can lead back to where it started, and whatever it points to may not be yours. Over a
                        # network, PowerShell 7 can't say what kind of link it is, so this doesn't depend on that.
                        & $write 'Not followed' 'Link to a folder' $item.Name $folder '' '' '' '' 'Add the folder it points to if you want it checked'
                    } else {
                        $waiting.Push(@($item.FullName, [IO.Path]::Combine($under, $item.Name)))
                    }
                    continue
                }
                $type = $item.Extension.ToLowerInvariant()
                if (-not $wanted.ContainsKey($type)) { continue }
                $kind = $wanted[$type]
                try {
                    if ($kind -eq 'Office file') {
                        $result = Get-MacroState $item.FullName
                    } elseif ($kind -notin 'Script', 'Program') {
                        $result = if ($type -in $windowsChecks) { Get-SignatureState $item.FullName }
                        if ($result -and $result.State -notin $unsigned, $unreadable) {
                            $result.Note = 'Brigalow doesn''t sign this kind, so something else signed it'
                        } elseif (-not $result -or $result.State -eq $unsigned) {
                            $result = [pscustomobject] @{ State = $(if ($kind -eq 'Other') { $cannotSign } else { $notChecked }); Signer = ''; Ends = ''; Note = (Get-Advice $type) }
                        }
                    } else {
                        $result = Get-SignatureState $item.FullName
                    }
                } catch {
                    $result = [pscustomobject] @{ State = $unreadable; Signer = ''; Ends = ''; Note = $_.Exception.Message }
                }
                $seen++
                $counts[$result.State]++
                $here = ''
                $why = ''
                $who = $null
                if ($known -and $kind -in 'Script', 'Office file', 'Program' -and $result.State -ne $unreadable) {
                    try {
                        $said = $known[(Get-Print $item.FullName)]
                        $here = if ($said) { $said[1] } else { $unknown }
                        $why = if ($said) { $said[2] } else { '' }
                        if ($said) { $who = $said[3..(2 + $behind.Count)] }
                        # An old version can be signed again as a new file, and then given the name of the current one. A
                        # browser adds a number to a second download, so that isn't another name.
                        if ($here -eq $current) {
                            $signedAs = @($said[3 + $behind.Count] | Where-Object { $_ })
                            $plain = $item.Name -replace ' ?\(\d+\)(?=\.[^.]+$)'
                            if ($signedAs -and $signedAs -notcontains $item.Name -and $signedAs -notcontains $plain) {
                                $here = $renamed
                                $why = "Brigalow signed it as $($signedAs[0]). Check that it is what its name says"
                            }
                        }
                        $inBrigalow[$here]++
                    } catch { $why = $_.Exception.Message }
                }
                & $write $result.State $kind $item.Name $folder $result.Signer $result.Ends $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm') $item.Length $result.Note $here $why $who
                if ($kind -ne 'Other' -and $result.State -in $unsigned, $changed, $outdated) {
                    $perFolder[$folder] = 1 + $perFolder[$folder]
                }
                # Programs each need a note about where they came from, so they're sent one at a time.
                if ($batches -and $result.State -in $unsigned, $outdated -and $kind -in 'Script', 'Office file') {
                    $batch = 'Batch {0:000}' -f ([int] [Math]::Floor($copied / $BatchSize) + 1)
                    $place = [IO.Path]::Combine($batches, $batch, $called[$root], $under)
                    try {
                        [void] [IO.Directory]::CreateDirectory($place)
                        [IO.File]::Copy($item.FullName, [IO.Path]::Combine($place, $item.Name))
                        $copied++
                    } catch {
                        & $write $unreadable $kind $item.Name $folder '' '' '' '' ('Not copied to a batch. ' + $_.Exception.Message)
                    }
                }
            }
        }
    }
} finally {
    $writer.Dispose()
    Write-Progress -Activity 'Looking for scripts, macros and programs' -Completed
}

''
"Looked at $seen files in $folders folders, in $([int] $clock.Elapsed.TotalSeconds) seconds."
''
foreach ($state in $counts.Keys) {
    if ($counts[$state]) { '{0,9:N0}  {1}' -f $counts[$state], $state }
}
if ($known) {
    ''
    'What Brigalow says about them:'
    foreach ($state in $inBrigalow.Keys) {
        if ($inBrigalow[$state]) { '{0,9:N0}  {1}' -f $inBrigalow[$state], $state }
    }
}
$worst = @($perFolder.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5)
if ($worst) {
    ''
    'Folders with the most to sign:'
    foreach ($one in $worst) { '{0,9:N0}  {1}' -f $one.Value, $one.Key }
}
''
"Full report: $reportFile"
if ($copied) {
    $many = [int] [Math]::Ceiling($copied / $BatchSize)
    "Ready to send: $copied files in $many $(if ($many -eq 1) { 'folder' } else { 'folders' }) under $batches"
}
