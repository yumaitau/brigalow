<#
Tests Brigalow's App Control block list on a real Windows computer: that it stops exactly the files it names, and says
what else it changes. It adds a test certificate and an App Control policy to this computer and takes them out again, so
run it as an administrator, in Windows PowerShell 5.1, on a computer you can throw away, such as a GitHub runner. It
makes its installers with WiX 3, which GitHub's runners have.

The fingerprints on the list come from Brigalow's own code, working only from the unsigned files, as it does for real. To
build the program that prints them, run: cargo build -p brigalow-crypto --example fingerprint
#>
param([string] $Fingerprint)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if (-not $Fingerprint) { $Fingerprint = Join-Path $PSScriptRoot '..\..\target\debug\examples\fingerprint.exe' }
$work = Join-Path $env:SystemDrive ('block-' + [guid]::NewGuid())
[void] (New-Item -ItemType Directory $work)
$fails = @()
function Check([string] $What, $Got, $Wanted) {
    if ($Got -eq $Wanted) { "ok    $What" } else { "FAIL  $What. Wanted: $Wanted. Got: $Got"; $script:fails += $What }
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Example Department, O=Example' -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(3)
[void] (Export-Certificate -Cert $cert -FilePath "$work\ours.cer")
foreach ($store in 'Root', 'TrustedPublisher') { [void] (Import-Certificate -FilePath "$work\ours.cer" -CertStoreLocation "Cert:\LocalMachine\$store") }
# What the list names each file by, worked out before anything's signed.
$known = @{}
function Get-Known([string] $File) {
    $said = & $Fingerprint $File
    if ($LASTEXITCODE -ne 0 -or $said -notmatch '^[0-9A-F]{64}$') { throw "Brigalow said $said about $File" }
    $script:known[$File] = $said
}
function Sign([string] $File) {
    $done = Set-AuthenticodeSignature $File $cert -HashAlgorithm SHA256
    if ($done.Status -ne 'Valid') { throw "$File wasn't signed: $($done.StatusMessage)" }
}
# An installer that puts one text file under Program Files.
function New-Installer([string] $Name) {
    [IO.File]::WriteAllText("$work\$Name.txt", "Installed by $Name.msi")
    [IO.File]::WriteAllText("$work\$Name.wxs", @"
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" UpgradeCode="$([guid]::NewGuid())" Name="Block list test $Name" Version="1.0.0" Manufacturer="Example Department" Language="1033">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" />
    <MediaTemplate EmbedCab="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder"><Directory Id="PLACE" Name="block-list-test">
      <Component Id="Only" Guid="$([guid]::NewGuid())"><File Id="Text" Source="$work\$Name.txt" KeyPath="yes" /></Component>
    </Directory></Directory></Directory>
    <Feature Id="All"><ComponentRef Id="Only" /></Feature>
  </Product>
</Wix>
"@)
    & "${env:WIX}bin\candle.exe" -nologo -out "$work\$Name.wixobj" "$work\$Name.wxs" | Out-Null
    if ($LASTEXITCODE) { throw "WiX couldn't read $Name.wxs" }
    & "${env:WIX}bin\light.exe" -nologo -sval -spdb -out "$work\$Name.msi" "$work\$Name.wixobj" | Out-Null
    if ($LASTEXITCODE) { throw "WiX couldn't make $Name.msi" }
}
foreach ($name in 'good', 'bad') {
    [IO.File]::WriteAllText("$work\$name.ps1", "# $name`r`n[string] `$ExecutionContext.SessionState.LanguageMode`r`n", (New-Object Text.UTF8Encoding($true)))
    Add-Type -OutputAssembly "$work\$name.exe" -OutputType ConsoleApplication -TypeDefinition "class $name { static void Main() { System.Console.WriteLine(`"$name ran`"); } }"
    New-Installer $name
    foreach ($kind in 'ps1', 'exe', 'msi') { Get-Known "$work\$name.$kind"; Sign "$work\$name.$kind" }
}
function Get-Mode([string] $Shell, [string] $Name) { (& cmd.exe /c "$Shell -NoProfile -ExecutionPolicy AllSigned -File $work\$Name.ps1 2>&1") -join ' ' }
function Get-Typed([string] $Shell) { (& cmd.exe /c "$Shell -NoProfile -Command `$ExecutionContext.SessionState.LanguageMode") -join ' ' }
function Test-Program([string] $Name) {
    # A new copy each time, because Windows remembers what it's already approved.
    $copy = "$work\$Name-$([guid]::NewGuid()).exe"; Copy-Item "$work\$Name.exe" $copy
    ((& cmd.exe /c "$copy 2>&1") -join ' ') -eq "$Name ran"
}
# Installs it, says how that ended, and takes it off again. 1625 means that policy forbids it.
function Test-Installer([string] $Name) {
    $copy = "$work\$Name-$([guid]::NewGuid()).msi"; Copy-Item "$work\$Name.msi" $copy
    $code = (Start-Process msiexec.exe "/i `"$copy`" /qn /norestart" -Wait -PassThru).ExitCode
    $there = Test-Path "${env:ProgramFiles(x86)}\block-list-test\$Name.txt"
    if ($there) { [void] (Start-Process msiexec.exe "/x `"$copy`" /qn /norestart" -Wait -PassThru) }
    "$code $there"
}
function Test-All([string] $When, [string] $BadScript, [string] $Typed, [bool] $BadRuns) {
    foreach ($shell in 'powershell', 'pwsh') {
        Check "$When, a script that isn't on the list, in $shell" (Get-Mode $shell 'good') 'FullLanguage'
        Check "$When, the script, in $shell" (Get-Mode $shell 'bad') $BadScript
        Check "$When, what's typed into $shell" (Get-Typed $shell) $Typed
    }
    Check "$When, a program that isn't on the list runs" (Test-Program 'good') $true
    Check "$When, the program runs" (Test-Program 'bad') $BadRuns
    Check "$When, an installer that isn't on the list" (Test-Installer 'good') '0 True'
    Check "$When, the installer" (Test-Installer 'bad') $(if ($BadRuns) { '0 True' } else { '1625 False' })
}
# Uses the list Brigalow makes, with these files' fingerprints in place of the sample's.
$version = 0
function Use-List([string] $Sample, [string[]] $Files) {
    $text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "samples\$Sample")); $n = 0
    foreach ($file in $Files) { $n++; $text = $text.Replace(('{0:X2}' -f $n) * 32, $known[$file]) }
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
    $id = Use-List 'block-list-programs.xml' @("$work\bad.exe", "$work\bad.msi")
    Test-All 'With only programs on the list' 'FullLanguage' 'FullLanguage' $false
    # Windows restricts a script it's told to refuse. It also restricts what's typed into PowerShell, and the guides say so.
    $id = Use-List 'block-list.xml' @("$work\bad.ps1", "$work\bad.exe", "$work\bad.msi")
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
