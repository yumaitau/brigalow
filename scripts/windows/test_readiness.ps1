<#
AT-WIN-01. Tests Get-SigningReadiness.ps1. On Windows it needs an administrator: it adds a throwaway certificate and two
policies, and puts everything back. Anywhere else, it tests what the script makes of the answers, but not how it gets them.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'Get-SigningReadiness.ps1'
$fails = @()
function Check([string] $What, $Right) {
    if ($Right) { Write-Output "ok    $What" } else { $script:fails += $What; Write-Output "FAIL  $What" }
}
$shell = (Get-Process -Id $PID).Path
$none = '0' * 40

# What it makes of the answers.
$tree = [Management.Automation.Language.Parser]::ParseFile($tool, [ref] $null, [ref] $null)
. ([scriptblock]::Create($tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Readiness' }, $true).Extent.Text))
$read = $tree.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -eq '$read' }, $true)
$read = [scriptblock]::Create($read.Right.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))
function Get-Case([hashtable] $Change) {
    $facts = @{ Name = 'PC-1'; Publisher = $true; Rooted = $true; Distrusted = $false; Windows = 'AllSigned'; HasCore = $true; CoreFollows = $true; Core = ''; Control = 2 }
    foreach ($key in $Change.Keys) { $facts[$key] = $Change[$key] }
    Get-Readiness 'PC-1' ([pscustomobject] $facts)
}
$good = Get-Case @{}
Check 'one with everything is ready' ($good.Ready -eq 'Yes' -and $good.WhatToDo -eq '' -and $good.PowerShell7 -eq 'AllSigned' -and $good.AppControl -eq 'On')
foreach ($case in @(
        @(@{ Publisher = $false; Rooted = $null }, 'Trusted Publishers'), @(@{ Rooted = $false }, 'root'), @(@{ Distrusted = $true }, 'Untrusted Certificates'),
        @(@{ Windows = '' }, 'Turn on Script Execution'), @(@{ Windows = 'RemoteSigned' }, 'Turn on Script Execution'),
        @(@{ CoreFollows = $false }, 'PowerShell 7'), @(@{ CoreFollows = $false; Core = 'Unrestricted' }, 'PowerShell 7'))) {
    $said = Get-Case $case[0]
    Check "it says what's missing: $($case[1])" ($said.Ready -eq 'No' -and $said.WhatToDo -like "*$($case[1])*" -and $said.WhatToDo -notlike '*. *')
}
Check 'PowerShell 7 doesn''t matter where it isn''t installed' ((Get-Case @{ HasCore = $false; CoreFollows = $false }).Ready -eq 'Yes')
Check 'App Control is only reported' ((Get-Case @{ Control = 0 }).Ready -eq 'Yes' -and (Get-Case @{ Control = 1 }).AppControl -eq 'Watching only')
$silent = Get-Readiness 'PC-2' $null
Check 'one that didn''t answer isn''t called ready' ($silent.Ready -eq 'Unknown' -and $silent.Computer -eq 'PC-2')
& $shell -NoProfile -Command "try { & '$tool' -Thumbprint 'abc' } catch { exit 7 }" | Out-Null
Check 'a thumbprint that''s too short is refused' ($LASTEXITCODE -eq 7)
& $shell -NoProfile -Command "try { & '$tool' -Thumbprint $none -ComputerName @() } catch { exit 7 }" | Out-Null
Check 'an empty list of computers isn''t taken for this one' ($LASTEXITCODE -eq 7)
$bare = [powershell]::Create()
$bare.Runspace.SessionStateProxy.LanguageMode = 'ConstrainedLanguage'
$facts = @($bare.AddScript("$read").AddArgument($none).Invoke())
Check 'it can still read under App Control''s restrictions' ($facts.Count -eq 1 -and -not $facts[0].Publisher)
$bare.Dispose()

if ($env:OS -eq 'Windows_NT') {
    $csv = Join-Path ([IO.Path]::GetTempPath()) "readiness-$PID.csv"
    function Get-Answer([string[]] $More) {
        Remove-Item -LiteralPath $csv -ErrorAction SilentlyContinue
        & $shell -NoProfile -ExecutionPolicy Bypass -File $tool -Csv $csv @More | Out-Null
        [pscustomobject]@{ Code = $LASTEXITCODE; Rows = @(Import-Csv -LiteralPath $csv) }
    }
    $gone = Get-Answer @('-Thumbprint', $none, '-ComputerName', 'no-such-computer.invalid')
    Check 'a computer that can''t be reached is listed' ($gone.Code -eq 1 -and $gone.Rows.Count -eq 1 -and $gone.Rows[0].Ready -eq 'Unknown')

    $keys = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell', 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore'
    $was = @{}
    foreach ($key in $keys) { $was[$key] = Test-Path -LiteralPath $key }
    if ($was.Values -contains $true) { throw 'This computer already has a PowerShell policy, so the test leaves it alone.' }
    $made = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Readiness test' -CertStoreLocation Cert:\LocalMachine\My
    function Edit-Store([string] $Store, [string] $Do) {
        $open = New-Object Security.Cryptography.X509Certificates.X509Store($Store, 'LocalMachine')
        $open.Open('ReadWrite')
        try { $open.$Do((New-Object Security.Cryptography.X509Certificates.X509Certificate2(, $made.RawData))) } finally { $open.Close() }
    }
    try {
        $ask = @('-Thumbprint', $made.Thumbprint)
        $first = Get-Answer $ask
        Check 'a computer nothing has reached' ($first.Code -eq 1 -and $first.Rows[0].Certificate -eq 'Missing' -and $first.Rows[0].WindowsPowerShell -eq 'No policy' -and $first.Rows[0].Computer -eq $env:COMPUTERNAME)
        # As it's copied from the certificate's window: small letters, spaces, and a mark that can't be seen.
        $spaced = [string] [char] 0x200E + ($made.Thumbprint.ToLowerInvariant() -replace '(..)', '$1 ').Trim()
        Edit-Store 'TrustedPublisher' 'Add'
        Check 'the certificate without its root' ((Get-Answer @('-Thumbprint', $spaced)).Rows[0].Certificate -eq 'Root missing')
        # From here on, Windows wouldn't start this script, because it isn't signed. So its two parts run in here.
        $here = { Get-Readiness $env:COMPUTERNAME (& $read $made.Thumbprint) }
        # Where App Control is on, Windows restricts what a script like this may use.
        $strict = {
            $shell = [powershell]::Create()
            try {
                $shell.Runspace.SessionStateProxy.LanguageMode = 'ConstrainedLanguage'
                $facts = @($shell.AddScript("$read").AddArgument($made.Thumbprint).Invoke())
                Get-Readiness $env:COMPUTERNAME ($facts | Select-Object -First 1)
            } finally { $shell.Dispose() }
        }
        Check 'the same with App Control''s restrictions' ((& $strict).Certificate -eq 'Root missing')
        Edit-Store 'Root' 'Add'
        Check 'and once the root is there' ((& $strict).Certificate -eq 'Trusted')
        New-Item -Path $keys[0] -Force | Out-Null
        Set-ItemProperty -LiteralPath $keys[0] -Name EnableScripts -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath $keys[0] -Name ExecutionPolicy -Value AllSigned
        $half = & $here
        Check 'trusted, with the Windows policy' ($half.Certificate -eq 'Trusted' -and $half.WindowsPowerShell -eq 'AllSigned')
        Check 'PowerShell 7 without a policy of its own' (-not (Test-Path "$env:ProgramFiles\PowerShell\*\pwsh.exe") -or ($half.Ready -eq 'No' -and $half.PowerShell7 -eq 'No policy'))
        New-Item -Path $keys[1] -Force | Out-Null
        Set-ItemProperty -LiteralPath $keys[1] -Name UseWindowsPowerShellPolicySetting -Value 1 -Type DWord
        Check 'everything has arrived' ((& $here).Ready -eq 'Yes')
        Edit-Store 'Disallowed' 'Add'
        Check 'a certificate that''s been distrusted' ((& $here).Certificate -eq 'Distrusted')
    } finally {
        foreach ($store in 'TrustedPublisher', 'Root', 'Disallowed') { Edit-Store $store 'Remove' }
        foreach ($key in $keys) { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($made.Thumbprint)" -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $csv -ErrorAction SilentlyContinue
    }
}
if ($fails.Count) { throw "$($fails.Count) failed: $($fails -join '; ')" }
Write-Output 'Everything passed.'
# GitHub goes by the last program that ran, and one of these was meant to say that a computer isn't ready.
exit 0
