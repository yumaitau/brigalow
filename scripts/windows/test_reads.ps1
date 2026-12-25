<#
Checks the list of read-only Windows commands in deploy/sandbox/analyse.ps1 against the commands on a real Windows
computer. A parameter that's been renamed, or a command that isn't what we think, would show here. It runs none of them.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../deploy/sandbox/analyse.ps1'))
$tokens = $null; $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseInput($source, [ref] $tokens, [ref] $errors)
$isList = { param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$windowsReads' }
$list = $tree.Find($isList, $true).Right.Expression.SafeGetValue()
if ($list.Count -lt 40) { throw "Only found $($list.Count) commands in the list." }
$found = 0; $wrong = @()
foreach ($name in $list.Keys | Sort-Object) {
    $command = Get-Command $name -CommandType Cmdlet, Function -ErrorAction SilentlyContinue
    if (-not $command) { "not on this computer: $name"; continue }
    $found++
    if ($command.Source -notmatch '^(ActiveDirectory|Defender|ConfigDefender|DnsClient|Microsoft\.PowerShell\.\w+|NetAdapter|NetSecurity|NetTCPIP|PnpDevice|PrintManagement|ScheduledTasks|ServerManager|SmbShare|Storage)$') { $wrong += "$name comes from $($command.Source)" }
    foreach ($parameter in $list[$name] -split ' ' | Where-Object { $_ }) {
        if (-not $command.Parameters.ContainsKey($parameter)) { $wrong += "$name has no -$parameter" }
        elseif ($parameter -match '^(ComputerName|Server|CimSession|GPOSession|PolicyStore|Credential|AuthType|LogPath|OutFile|Vhd|AsJob)$') { $wrong += "$name -$parameter looks as if it does more than read" }
    }
}
"Checked $found of $($list.Count) commands in PowerShell $($PSVersionTable.PSVersion)."
if ($found -lt $list.Count) { $wrong += 'some of the commands are missing. This needs Windows Server with the Active Directory tools' }
if ($wrong) { throw ($wrong -join '; ') }
