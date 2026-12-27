<#
.SYNOPSIS
Reports which scripts, Office macros and programs in a folder or file share are signed.

.DESCRIPTION
Goes through every folder under -Path and writes one line for each file it finds to a spreadsheet (CSV).
It only reads files, and never runs, changes, moves or uploads one. It uses what Windows on this computer
trusts, so run it on a computer that already has your signing certificates.

With -BatchFolder, it also copies the unsigned scripts and Office files into folders of up to 1,000, ready to
send to Brigalow one folder at a time. The originals stay where they are.

.PARAMETER Path
The folders to look in, such as \\files\scripts.

.PARAMETER Report
Where to save the report. The usual place is a new file in the current folder.

.PARAMETER Programs
Also looks at programs and installers (.exe, .dll, .ocx and .msi). This takes much longer.

.PARAMETER BatchFolder
An empty or new folder for copies of the unsigned files.

.PARAMETER BatchSize
How many files go in each batch. Brigalow takes up to 1,000 at a time.

.EXAMPLE
.\Get-SigningReport.ps1 -Path \\files\scripts

.EXAMPLE
.\Get-SigningReport.ps1 -Path \\files\scripts, D:\Tools -BatchFolder D:\ToSign
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string[]] $Path,

    [string] $Report = ('Signing report {0:yyyy-MM-dd HHmm}.csv' -f (Get-Date)),

    [switch] $Programs,

    [string] $BatchFolder,

    [ValidateRange(1, 1000)]
    [int] $BatchSize = 1000
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$scriptTypes = '.ps1', '.psm1', '.psd1', '.ps1xml'
$officeTypes = '.docm', '.dotm', '.xlsm', '.xltm', '.xlam', '.pptm', '.potm', '.ppam', '.ppsm'
$programTypes = '.exe', '.dll', '.ocx', '.msi'
# These can run things too, but nobody can put a signature Windows checks on them. Better to know they're there.
$otherTypes = '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta'
$oldOfficeTypes = '.doc', '.dot', '.xls', '.xlt', '.xla', '.xlsb', '.ppt', '.pot', '.pps', '.ppa'

$signed = 'Signed'
$unsigned = 'Not signed'
$changed = 'Changed after signing'
$untrusted = 'Signed, but not trusted here'
$outdated = 'Has an older macro signature'
$macroSigned = 'Has the newest macro signature'
$noMacros = 'No macros'
$cannotSign = 'Can''t be signed'
$unreadable = 'Couldn''t be read'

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

function Protect-Cell {
    # Excel runs text that starts like a formula, and a file's name can be anything.
    param([string] $Text)
    if ($Text -match '\A(\s*[=+\-@]|[\t\r\n])') { "'" + $Text } else { $Text }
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
if ($Programs) { foreach ($type in $programTypes) { $wanted[$type] = 'Program' } }

$counts = [ordered] @{}
foreach ($state in $unsigned, $changed, $untrusted, $outdated, $signed, $macroSigned, $noMacros, $cannotSign, $unreadable) { $counts[$state] = 0 }
$perFolder = @{}
$seen = 0
$folders = 0
$copied = 0
$clock = [Diagnostics.Stopwatch]::StartNew()
$shown = -1

$writer = New-Object IO.StreamWriter($reportFile, $false, (New-Object Text.UTF8Encoding($true)))
try {
    $writer.WriteLine('"Result","Kind","File","Folder","Signed by","Certificate ends","Last changed","Bytes","Note"')
    $write = {
        param($State, $Kind, $Name, $Folder, $Signer, $Ends, $LastChanged, $Bytes, $Note)
        $cells = foreach ($cell in $State, $Kind, $Name, $Folder, $Signer, $Ends, $LastChanged, $Bytes, $Note) {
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
                    } elseif ($kind -eq 'Other') {
                        $note = if ($type -in $oldOfficeTypes) { 'If it has macros, save it in a newer format first, such as .xlsm' } else { 'Rewrite it in PowerShell, or stop it with App Control' }
                        $result = [pscustomobject] @{ State = $cannotSign; Signer = ''; Ends = ''; Note = $note }
                    } else {
                        $result = Get-SignatureState $item.FullName
                    }
                } catch {
                    $result = [pscustomobject] @{ State = $unreadable; Signer = ''; Ends = ''; Note = $_.Exception.Message }
                }
                $seen++
                $counts[$result.State]++
                & $write $result.State $kind $item.Name $folder $result.Signer $result.Ends $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm') $item.Length $result.Note
                if ($result.State -in $unsigned, $changed, $outdated) {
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
