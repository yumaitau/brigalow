<#
.SYNOPSIS
Says which computers trust your signing certificate and run only signed scripts, and what's missing on the others.

.DESCRIPTION
It reads certificate stores and policies, and changes nothing. Use it while you roll signing out, to find the computers a
policy hasn't reached. Use it again when you take signing away, to see that the policy has gone before the certificate does.

Without -ComputerName, it looks at this computer. With it, it asks each one through PowerShell remoting, so that has to be on
there, and you need to be an administrator on them. A computer that's off or can't be reached is listed as such.

If your own computer only runs signed scripts, get this one signed in Brigalow first.

.PARAMETER Thumbprint
The signing certificate's thumbprint. Windows shows it on the certificate's Details tab.

.PARAMETER ComputerName
The computers to look at, such as (Get-Content .\computers.txt).

.PARAMETER Csv
Where to save the list for Excel, as well as showing it.

.EXAMPLE
.\Get-SigningReadiness.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -ComputerName (Get-Content .\computers.txt) -Csv .\readiness.csv

.NOTES
Exit code 0 means every computer is ready, and 1 means at least one isn't, or didn't answer.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Thumbprint,
    [string[]] $ComputerName,
    [string] $Csv
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Copied from Windows, a thumbprint can have spaces, and a character nobody can see in front.
$wanted = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
if ($wanted.Length -ne 40) { throw 'The thumbprint has to be 40 letters and digits, from 0 to 9 and A to F.' }

# What one computer says about itself. It runs there, in Windows PowerShell 5.1 or later. Where App Control is on, Windows
# restricts it, so it only uses what still works then.
$read = {
    param([string] $Wanted)
    function Get-Setting([string] $Key, [string] $Name) {
        $item = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
        if ($item -and $item.PSObject.Properties[$Name]) { $item.$Name }
    }
    $publisher = Get-Item -LiteralPath "Cert:\LocalMachine\TrustedPublisher\$Wanted" -ErrorAction SilentlyContinue
    $rooted = $null
    if ($publisher) {
        if ("$($ExecutionContext.SessionState.LanguageMode)" -eq 'FullLanguage') {
            # The computer's own stores, not those of whoever is asking. An expired certificate still leads to its root.
            # Not New-Object, which doesn't trust even $true once something restricted has run in the same window.
            $chain = [Security.Cryptography.X509Certificates.X509Chain]::new($true)
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
            $rooted = $chain.Build($publisher)
        } else {
            # Follows the names from one certificate to the next, up to the root.
            $rooted = $false
            $next = $publisher
            foreach ($step in 1..8) {
                $issuer = $next.Issuer
                if (Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root' | Where-Object { $_.Subject -eq $issuer }) { $rooted = $true; break }
                $next = Get-ChildItem -LiteralPath 'Cert:\LocalMachine\CA' | Where-Object { $_.Subject -eq $issuer -and $_.Issuer -ne $issuer } | Select-Object -First 1
                if (-not $next) { break }
            }
        }
    }
    $windows = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $core = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore'
    $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction SilentlyContinue
    $places = @($env:ProgramFiles, ${env:ProgramFiles(x86)} | Where-Object { $_ } | ForEach-Object { Join-Path $_ 'PowerShell\*\pwsh.exe' })
    New-Object PSObject -Property @{
        Name = $env:COMPUTERNAME
        Publisher = [bool] $publisher
        Rooted = $rooted
        Distrusted = Test-Path -LiteralPath "Cert:\LocalMachine\Disallowed\$Wanted"
        Windows = if ((Get-Setting $windows 'EnableScripts') -eq 1) { [string] (Get-Setting $windows 'ExecutionPolicy') } else { '' }
        HasCore = [bool] ($places -and (Test-Path -Path $places) -contains $true)
        CoreFollows = (Get-Setting $core 'UseWindowsPowerShellPolicySetting') -eq 1
        Core = if ((Get-Setting $core 'EnableScripts') -eq 1) { [string] (Get-Setting $core 'ExecutionPolicy') } else { '' }
        Control = if ($guard) { [int] $guard.UsermodeCodeIntegrityPolicyEnforcementStatus } else { -1 }
    }
}

# What that means, and what to do about it.
function Get-Readiness {
    param([string] $Computer, $Facts)
    if (-not $Facts) {
        return [pscustomobject]@{
            Computer = $Computer; Ready = 'Unknown'; Certificate = ''; WindowsPowerShell = ''; PowerShell7 = ''; AppControl = ''
            WhatToDo = 'It didn''t answer. It may be off, away from your network, or have PowerShell remoting turned off. Ask it again later'
        }
    }
    $todo = @()
    $certificate = if ($Facts.Distrusted) {
        $todo += 'Take the certificate out of Untrusted Certificates, unless that''s meant: nothing signed with it runs'
        'Distrusted'
    } elseif (-not $Facts.Publisher) {
        $todo += 'Add the signing certificate to Trusted Publishers'
        'Missing'
    } elseif (-not $Facts.Rooted) {
        $todo += 'Add your certificate authority''s root, and any authority between the two'
        'Root missing'
    } else { 'Trusted' }
    $says = { param($Policy) if ($Policy) { $Policy } else { 'No policy' } }
    $windows = & $says $Facts.Windows
    if ($windows -ne 'AllSigned') { $todo += 'Set Turn on Script Execution to Allow only signed scripts' }
    $core = if (-not $Facts.HasCore) { 'Not found' } elseif ($Facts.CoreFollows) { $windows } else { & $says $Facts.Core }
    # When it follows the other setting, that one has been mentioned already.
    if ($Facts.HasCore -and -not $Facts.CoreFollows -and $core -ne 'AllSigned') { $todo += 'Set PowerShell 7''s own policy as well' }
    $control = switch ($Facts.Control) { 0 { 'Off' } 1 { 'Watching only' } 2 { 'On' } default { 'Can''t tell' } }
    [pscustomobject]@{
        Computer = $Computer; Ready = if ($todo) { 'No' } else { 'Yes' }; Certificate = $certificate; WindowsPowerShell = $windows
        PowerShell7 = $core; AppControl = $control; WhatToDo = $todo -join '. '
    }
}

$names = @($ComputerName | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
# An empty file of names must not turn into an answer about this computer.
if ($PSBoundParameters.ContainsKey('ComputerName') -and -not $names.Count) { throw 'There are no computer names in what you gave to -ComputerName.' }
$found = @(if ($names.Count) {
    # One that can't be reached is an answer too, so it doesn't stop the others.
    $answers = @(Invoke-Command -ComputerName $names -ScriptBlock $read -ArgumentList $wanted -ErrorAction SilentlyContinue)
    foreach ($name in $names) {
        Get-Readiness $name ($answers | Where-Object { $_.PSComputerName -eq $name } | Select-Object -First 1)
    }
} else {
    $facts = & $read $wanted
    Get-Readiness $facts.Name $facts
})
if ($Csv) { $found | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8 }
$found
$count = { param($What) @($found | Where-Object { $_.Ready -eq $What }).Count }
Write-Host "$(& $count 'Yes') ready, $(& $count 'No') not ready, $(& $count 'Unknown') didn't answer."
exit [int] ((& $count 'Yes') -ne $found.Count)
