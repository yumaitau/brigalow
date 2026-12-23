# Static review using PowerShell's own parser. The sample is parsed, never executed, here.
# The sandbox is Linux, so a Windows-only effect can look harmless when run. Automatic signing is
# therefore an allowlist: anything not known to only read, calculate or print goes to a person.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$tokens = $null; $problems = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$problems)
$findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding($Rule, $Severity, $Detail, $Line) {
    $findings.Add([ordered]@{ rule = $Rule; severity = $Severity; detail = $Detail; line = $Line })
}
foreach ($p in $problems | Select-Object -First 5) {
    Add-Finding 'syntax-error' 'high' "PowerShell can't read this line: $($p.Message)" $p.Extent.StartLineNumber
}
$aliases = @{}
Get-Alias | ForEach-Object { $aliases[$_.Name] = $_.Definition }
# Aliases that exist in Windows PowerShell but not on Linux.
@{ iwr = 'Invoke-WebRequest'; curl = 'Invoke-WebRequest'; wget = 'Invoke-WebRequest'; irm = 'Invoke-RestMethod'; iex = 'Invoke-Expression'
    ls = 'Get-ChildItem'; cat = 'Get-Content'; cp = 'Copy-Item'; mv = 'Move-Item'; rm = 'Remove-Item'; ps = 'Get-Process'; sort = 'Sort-Object'
    sleep = 'Start-Sleep'; tee = 'Tee-Object'; write = 'Write-Output'; echo = 'Write-Output'; man = 'help'; mount = 'New-PSDrive'; clear = 'Clear-Host'
    diff = 'Compare-Object'; kill = 'Stop-Process'; rmdir = 'Remove-Item'; start = 'Start-Process'; ac = 'Add-Content'; compare = 'Compare-Object'; cpp = 'Copy-ItemProperty'
}.GetEnumerator() | ForEach-Object { $aliases[$_.Key] = $_.Value }
$defined = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object Name)
$unknown = [System.Collections.Generic.List[string]]::new()
$download = $null; $execute = $null
$tame = '^((Get|Select|Where|Sort|Group|Measure|Format|Write|ConvertTo|ConvertFrom|Compare|Join|Split|Test|Resolve)-[A-Za-z]+|ForEach-Object|Out-(String|Null|Host|Default)|New-TimeSpan|Start-Sleep|Import-Csv|Set-StrictMode|Set-Variable|New-Variable|Export-ModuleMember)$'
# Allowlisted verbs, but these reach other computers or read secrets.
$notTame = '^(Get-Credential|Test-(Connection|NetConnection|WSMan)|Get-(WmiObject|CimInstance|Clipboard|WinEvent|EventLog)|Write-EventLog|ConvertFrom-SecureString)$'
$safeTypes = '^(System\.)?(math|string|char|int|int32|int64|long|double|decimal|bool|byte|datetime|datetimeoffset|timespan|guid|version|array|uri|regex|Text\.RegularExpressions\.Regex|convert|pscustomobject|psobject|ordered|hashtable|Management\.Automation\.PSObject|Collections\.(ArrayList|Hashtable)|Collections\.Generic\.[A-Za-z]+(`\d)?(\[.*\])?|Text\.StringBuilder|IO\.Path)$'
$riskyMembers = '^(Delete|Kill|Invoke.*|Start|Create.*|Write.*|Save.*|Copy.*|Move.*|Set.*|Open.*|Load.*|Connect.*|Download.*|Upload.*|Send.*|Run.*|Exec.*|Change.*|Put|Terminate|Shutdown|Reboot|Encrypt|Decrypt|GetMethod.*|GetType|GetField.*|GetProperty.*|NewScriptBlock)$'

foreach ($c in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
    $line = $c.Extent.StartLineNumber; $text = $c.Extent.Text
    $raw = $c.GetCommandName()
    if (-not $raw) {
        $first = $c.CommandElements[0]
        if ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
            Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is worked out at run time' $line
        }
        continue
    }
    $name = if ($aliases.ContainsKey($raw)) { $aliases[$raw] } else { ($raw -split '\\')[-1] }
    if ($raw -notin $defined -and $name -notin $defined -and -not (Get-Command -Name $name -ErrorAction Ignore)) { $unknown.Add($name) }
    if ($raw -notin $defined -and ($name -notmatch $tame -or $name -match $notTame)) {
        if ($name -eq 'New-Object') {
            $type = @($c.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] })[0]
            if ($type -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $type.Value -match $safeTypes) { continue }
            Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $($type.Extent.Text)" $line
        } else { Add-Finding 'can-change-things' 'medium' "Runs $name, which isn't on the list of commands known to be harmless" $line }
    }
    if ($name -eq 'ForEach-Object' -and @($c.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] }).Count) {
        Add-Finding 'method-by-name' 'medium' 'Calls a method by name on every item' $line
    }
    switch -Regex ($name) {
        '^Invoke-Expression$' { $execute = $line; Add-Finding 'dynamic-code' 'medium' 'Runs text as code with Invoke-Expression' $line }
        '^(Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)$' { $download = $line; Add-Finding 'network-command' 'medium' "Uses the network with $name" $line }
        '^(powershell|pwsh)(\.exe)?$' {
            if ($text -match '(?i)\s-(e|ec|en|enc|enco[a-z]*)\s') { Add-Finding 'encoded-command' 'high' 'Starts PowerShell with a hidden, encoded command' $line }
            else { Add-Finding 'child-powershell' 'medium' 'Starts another copy of PowerShell' $line }
        }
        '^(Set|Add)-MpPreference$' { Add-Finding 'defender-tamper' 'high' 'Changes Microsoft Defender settings' $line }
        '^(certutil|bitsadmin|mshta|regsvr32|rundll32|wmic|cscript|wscript)(\.exe)?$' { Add-Finding 'system-tool-abuse' 'high' "Runs $name, which is often misused to load malware" $line }
        '^Set-ExecutionPolicy$' { Add-Finding 'execution-policy' 'medium' 'Changes the script execution policy' $line }
        '^(Invoke-Command|Enter-PSSession|New-PSSession)$' { Add-Finding 'remote-command' 'medium' "Runs commands on other computers with $name" $line }
        '^(Register-ScheduledTask|New-Service|Set-Service|New-LocalUser|Add-LocalGroupMember)$' { Add-Finding 'system-change' 'medium' "Changes the system with $name" $line }
        '^Add-Type$' { Add-Finding 'compiled-code' 'medium' 'Compiles or loads .NET code' $line }
        '^ConvertTo-SecureString$' {
            if ($text -match '(?i)-AsPlainText' -and $text -match '[''"]') { Add-Finding 'stored-password' 'medium' 'Contains a password written in the script' $line }
        }
    }
}
foreach ($m in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
    $line = $m.Extent.StartLineNumber
    if ($m.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
        Add-Finding 'dynamic-method' 'medium' 'Calls a method whose name is worked out at run time' $line
    } elseif ($m.Static) {
        $type = if ($m.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) { $m.Expression.TypeName.FullName } else { '' }
        if ($type -notmatch $safeTypes) { Add-Finding 'dotnet-call' 'medium' "Calls .NET directly: $($m.Expression.Extent.Text)::$($m.Member.Value)" $line }
    } elseif ($m.Member.Value -match $riskyMembers) {
        Add-Finding 'dotnet-call' 'medium' "Calls the method $($m.Member.Value)" $line
    }
}
foreach ($r in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)) {
    if ($r.Location.Extent.Text -ne '$null') { Add-Finding 'writes-file' 'medium' "Writes output to a file: $($r.Location.Extent.Text)" $r.Extent.StartLineNumber }
}
foreach ($v in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
    # ${C:\file} reads or writes a file through variable syntax.
    if ($v.VariablePath.IsDriveQualified -and $v.VariablePath.DriveName -ne 'env') { Add-Finding 'drive-variable' 'medium' "Uses $($v.Extent.Text) to reach a file or function" $v.Extent.StartLineNumber }
}
foreach ($u in $ast.UsingStatements) {
    if ($u.UsingStatementKind -ne 'Namespace') { Add-Finding 'loads-code' 'medium' "Loads other code: $($u.Extent.Text)" $u.Extent.StartLineNumber }
}
$body = $ast.Extent.Text
$patterns = @(
    @('amsi-bypass', 'high', '(?i)amsi(Utils|InitFailed|Context|ScanBuffer)', 'Tries to switch off antivirus script scanning'),
    @('native-injection', 'high', '(?i)\b(VirtualAlloc(Ex)?|WriteProcessMemory|CreateRemoteThread|QueueUserAPC|NtMapViewOfSection)\b', 'Uses Windows functions for injecting code into memory'),
    @('credential-theft', 'high', '(?i)(sekurlsa|mimikatz|lsass|comsvcs\.dll.*MiniDump)', 'Refers to password-stealing tools'),
    @('reflective-load', 'high', '(?i)\[(System\.)?Reflection\.Assembly\]::Load\(', 'Loads a program straight from memory'),
    @('log-tamper', 'high', '(?i)(wevtutil(\.exe)?\s+cl|Clear-EventLog|Remove-EventLog)', 'Clears or removes event logs')
)
foreach ($p in $patterns) {
    $m = [regex]::Match($body, $p[2])
    if ($m.Success) { Add-Finding $p[0] $p[1] $p[3] ($body.Substring(0, $m.Index).Split("`n").Count) }
}
$web = [regex]::Match($body, '(?i)(Net\.WebClient|Net\.Http\.HttpClient|DownloadString|DownloadFile|DownloadData)')
if ($web.Success) {
    $at = $body.Substring(0, $web.Index).Split("`n").Count
    if (-not $download) { Add-Finding 'network-command' 'medium' 'Downloads from the network' $at }
    $download = $at
}
if ($download -and ($execute -or $body -match '(?i)\[scriptblock\]::Create')) {
    Add-Finding 'download-and-run' 'high' 'Downloads code and runs it, so the signed script would not control what executes' $download
}
if ($body -match '(?i)FromBase64String' -and $execute) { Add-Finding 'hidden-code' 'high' 'Decodes hidden text and runs it' $execute }
[ordered]@{ findings = @($findings); unknown = @($unknown | Sort-Object -Unique) } | ConvertTo-Json -Depth 5 -Compress
