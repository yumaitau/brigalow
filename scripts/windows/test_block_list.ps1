<#
Tests Brigalow's App Control block list on a real Windows computer: that it stops exactly the files it names, and says
what else it changes. It adds a test certificate and an App Control policy to this computer and takes them out again, so
run it as an administrator, in Windows PowerShell 5.1, on a computer you can throw away, such as a GitHub runner. It
doesn't cover installers.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$work = Join-Path $env:SystemDrive ('block-' + [guid]::NewGuid())
[void] (New-Item -ItemType Directory $work)
$fails = @()
function Check([string] $What, $Got, $Wanted) {
    if ($Got -eq $Wanted) { "ok    $What" } else { "FAIL  $What. Wanted: $Wanted. Got: $Got"; $script:fails += $What }
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Example Department, O=Example' -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(3)
[void] (Export-Certificate -Cert $cert -FilePath "$work\ours.cer")
foreach ($store in 'Root', 'TrustedPublisher') { [void] (Import-Certificate -FilePath "$work\ours.cer" -CertStoreLocation "Cert:\LocalMachine\$store") }
# What was signed, from inside the signature. Brigalow keeps this for every file it signs.
function Get-SignedDigest([string] $File) {
    $bytes = [IO.File]::ReadAllBytes($File)
    if ($File -like '*.ps1') {
        $block = [regex]::Match([IO.File]::ReadAllText($File), '(?s)# SIG # Begin signature block\r?\n(.*?)# SIG # End').Groups[1].Value
        $bytes = [Convert]::FromBase64String(($block -replace '(?m)^# ', '' -replace '\s', ''))
    }
    $all = [BitConverter]::ToString($bytes) -replace '-', ''
    $type = $all.IndexOf('060A2B060104018237020104')
    $start = '3031300D060960864801650304020105000420'
    $at = $all.IndexOf($start, $type) + $start.Length
    if ($type -lt 0 -or $at -lt $start.Length) { throw "No digest found in $File" }
    $all.Substring($at, 64)
}
function Sign([string] $File) {
    $done = Set-AuthenticodeSignature $File $cert -HashAlgorithm SHA256
    if ($done.Status -ne 'Valid') { throw "$File wasn't signed: $($done.StatusMessage)" }
}
foreach ($name in 'good', 'bad') {
    [IO.File]::WriteAllText("$work\$name.ps1", "# $name`r`n[string] `$ExecutionContext.SessionState.LanguageMode`r`n", (New-Object Text.UTF8Encoding($true)))
    Add-Type -OutputAssembly "$work\$name.exe" -OutputType ConsoleApplication -TypeDefinition "class $name { static void Main() { System.Console.WriteLine(`"$name ran`"); } }"
    Sign "$work\$name.ps1"; Sign "$work\$name.exe"
}
function Get-Mode([string] $Shell, [string] $Name) { (& cmd.exe /c "$Shell -NoProfile -ExecutionPolicy AllSigned -File $work\$Name.ps1 2>&1") -join ' ' }
function Get-Typed([string] $Shell) { (& cmd.exe /c "$Shell -NoProfile -Command `$ExecutionContext.SessionState.LanguageMode") -join ' ' }
function Test-Program([string] $Name) {
    # A new copy each time, because Windows remembers what it's already approved.
    $copy = "$work\$Name-$([guid]::NewGuid()).exe"; Copy-Item "$work\$Name.exe" $copy
    ((& cmd.exe /c "$copy 2>&1") -join ' ') -eq "$Name ran"
}
function Test-All([string] $When, [string] $BadScript, [string] $Typed, [bool] $BadRuns) {
    foreach ($shell in 'powershell', 'pwsh') {
        Check "$When, a script that isn't on the list, in $shell" (Get-Mode $shell 'good') 'FullLanguage'
        Check "$When, the script, in $shell" (Get-Mode $shell 'bad') $BadScript
        Check "$When, what's typed into $shell" (Get-Typed $shell) $Typed
    }
    Check "$When, a program that isn't on the list runs" (Test-Program 'good') $true
    Check "$When, the program runs" (Test-Program 'bad') $BadRuns
}
# Uses the list Brigalow makes, with these files' fingerprints in place of the sample's.
$version = 0
function Use-List([string] $Sample, [string[]] $Files) {
    $text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "samples\$Sample")); $n = 0
    foreach ($file in $Files) { $n++; $text = $text.Replace(('{0:X2}' -f $n) * 32, (Get-SignedDigest $file)) }
    # A computer only takes a newer version than the one it has.
    $script:version++
    $text = $text -replace '(<VersionEx>\d+\.\d+\.\d+\.)\d+', ('${1}' + $script:version)
    [IO.File]::WriteAllText("$work\list.xml", $text)
    $id = ([xml] $text).SiPolicy.PolicyID
    [void] (ConvertFrom-CIPolicy "$work\list.xml" "$work\$id.cip")
    $said = & CiTool.exe --update-policy "$work\$id.cip" -json
    if (($said | ConvertFrom-Json).OperationResult -ne 0) { throw "CiTool said $said" }
    Start-Sleep 2
    $id
}
$id = $null
try {
    Test-All 'Before' 'FullLanguage' 'FullLanguage' $true
    $id = Use-List 'block-list-programs.xml' @("$work\bad.exe")
    Test-All 'With only programs on the list' 'FullLanguage' 'FullLanguage' $false
    # Windows restricts a script it's told to refuse. It also restricts what's typed into PowerShell, and the guides say so.
    $id = Use-List 'block-list.xml' @("$work\bad.ps1", "$work\bad.exe")
    Test-All 'With a script on the list too' 'ConstrainedLanguage' 'ConstrainedLanguage' $false
    [void] (& CiTool.exe --remove-policy $id -json); $id = $null
    Start-Sleep 2
    Test-All 'After taking it away' 'FullLanguage' 'FullLanguage' $true
} finally {
    if ($id) { [void] (& CiTool.exe --remove-policy $id -json) }
    foreach ($store in 'Root', 'TrustedPublisher') { Remove-Item "Cert:\LocalMachine\$store\$($cert.Thumbprint)" -ErrorAction SilentlyContinue }
    Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -ErrorAction SilentlyContinue
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($fails) { throw "$($fails.Count) failed" }
'Every check passed.'
