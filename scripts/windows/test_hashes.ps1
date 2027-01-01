<#
Asks a real Windows computer about files that Brigalow signed with SHA-256, SHA-384 and SHA-512: a script, a program and an
installer. It adds a test authority to this computer and takes it out again, so run it as an administrator, in Windows
PowerShell 5.1, on a computer you can throw away, such as a GitHub runner. It makes its installer with WiX 3, which
GitHub's runners have.

To build the program that signs them, run: cargo build -p brigalow-crypto --example sign_samples
#>
param([string] $Signer)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if (-not $Signer) { $Signer = Join-Path $PSScriptRoot '..\..\target\debug\examples\sign_samples.exe' }
$work = Join-Path $env:SystemDrive ('hashes-' + [guid]::NewGuid())
[void] (New-Item -ItemType Directory $work)
$fails = @()
function Check([string] $What, $Got, $Wanted) {
    if ($Got -eq $Wanted) { "ok    $What" } else { "FAIL  $What. Wanted: $Wanted. Got: $Got"; $script:fails += $What }
}
[IO.File]::WriteAllText("$work\tool.ps1", "'the script ran'`r`n", (New-Object Text.UTF8Encoding($true)))
Add-Type -OutputAssembly "$work\tool.exe" -OutputType ConsoleApplication -TypeDefinition 'class Tool { static void Main() { System.Console.WriteLine("the program ran"); } }'
[IO.File]::WriteAllText("$work\tool.txt", 'Installed')
[IO.File]::WriteAllText("$work\tool.wxs", @"
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" UpgradeCode="$([guid]::NewGuid())" Name="Hash test" Version="1.0.0" Manufacturer="Example Department" Language="1033">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" />
    <MediaTemplate EmbedCab="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder"><Directory Id="PLACE" Name="hash-test">
      <Component Id="Only" Guid="$([guid]::NewGuid())"><File Id="Text" Source="$work\tool.txt" KeyPath="yes" /></Component>
    </Directory></Directory></Directory>
    <Feature Id="All"><ComponentRef Id="Only" /></Feature>
  </Product>
</Wix>
"@)
& "${env:WIX}bin\candle.exe" -nologo -out "$work\tool.wixobj" "$work\tool.wxs" | Out-Null
if ($LASTEXITCODE) { throw "WiX couldn't read tool.wxs" }
& "${env:WIX}bin\light.exe" -nologo -sval -spdb -out "$work\tool.msi" "$work\tool.wixobj" | Out-Null
if ($LASTEXITCODE) { throw "WiX couldn't make tool.msi" }
& $Signer $work
if ($LASTEXITCODE) { throw "Brigalow didn't sign the files." }
$tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction Ignore | Sort-Object FullName | Select-Object -Last 1
function Get-Status([string] $File) { [string] (Get-AuthenticodeSignature -LiteralPath $File).Status }
function Invoke-Script([string] $Shell, [string] $File) { (& cmd.exe /c "$Shell -NoProfile -ExecutionPolicy AllSigned -File $File 2>&1") -join ' ' }
$root = Import-Certificate -FilePath "$work\root.cer" -CertStoreLocation Cert:\LocalMachine\Root
$publisher = Import-Certificate -FilePath "$work\publisher.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
try {
    foreach ($hash in 'sha256', 'sha384', 'sha512') {
        foreach ($file in 'tool.ps1', 'tool.exe', 'tool.msi') {
            $signed = "$work\$hash\$file"
            Check "$hash $file is signed, says Windows" (Get-Status $signed) 'Valid'
            if ($tool) {
                $said = (& $tool.FullName verify /pa /v $signed 2>&1) -join "`n"
                Check "$hash $file, says signtool" $LASTEXITCODE 0
                Check "$hash $file uses that hash" ($said -match "\($hash\)") $true
            }
            # One byte in the middle of what the file holds.
            $bytes = [IO.File]::ReadAllBytes($signed)
            $at = switch ($file) { 'tool.ps1' { 8 } 'tool.exe' { 0x402 } default { [Text.Encoding]::GetEncoding(28591).GetString($bytes).IndexOf('Example Department') } }
            if ($at -lt 1) { throw "Nothing to change in $file" }
            $bytes[$at] = $bytes[$at] -bxor 1
            $changed = "$work\$hash\changed-$file"
            [IO.File]::WriteAllBytes($changed, $bytes)
            Check "$hash $file, changed, isn't" ((Get-Status $changed) -ne 'Valid') $true
        }
        foreach ($shell in 'powershell', 'pwsh') {
            Check "$hash script runs in $shell when only signed ones may" (Invoke-Script $shell "$work\$hash\tool.ps1") 'the script ran'
            Check "$hash changed script doesn't in $shell" ((Invoke-Script $shell "$work\$hash\changed-tool.ps1") -match 'ran$') $false
        }
    }
    if (-not $tool) { 'note  there is no signtool here, so that was left out' }
} finally {
    Remove-Item "Cert:\LocalMachine\Root\$($root.Thumbprint)", "Cert:\LocalMachine\TrustedPublisher\$($publisher.Thumbprint)" -ErrorAction Continue
    Remove-Item -Recurse -Force $work -ErrorAction Continue
}
if ($fails) { throw "$($fails.Count) checks failed: $($fails -join '; ')" }
'Every check passed.'
# The last program to run was a script that Windows refused, and its exit code isn't this one's.
exit 0
