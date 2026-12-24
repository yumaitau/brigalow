# Static review using PowerShell's own parser. The sample is parsed, never executed, here.
# The sandbox is Linux, so a Windows-only effect can look harmless when run. Automatic signing is
# therefore an allowlist: anything not known to only read, calculate or print goes to a person.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$tokens = $null; $problems = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$problems)
# One pass over the script collects everything the rules look at. Scripts can be 20 MB.
# AstVisitor2 (not v1 AstVisitor) is required so PowerShell class definitions and methods are visited.
class Collector : System.Management.Automation.Language.AstVisitor2 {
    $Commands = [System.Collections.Generic.List[object]]::new()
    $Calls = [System.Collections.Generic.List[object]]::new()
    $Converts = [System.Collections.Generic.List[object]]::new()
    $Constraints = [System.Collections.Generic.List[object]]::new()
    $Types = [System.Collections.Generic.List[object]]::new()
    $Attributes = [System.Collections.Generic.List[object]]::new()
    $StaticWrites = [System.Collections.Generic.List[object]]::new()
    $DriveWrites = [System.Collections.Generic.List[object]]::new()
    $SpecialMembers = [System.Collections.Generic.List[object]]::new()
    $SpecialVars = [System.Collections.Generic.List[object]]::new()
    $Redirections = [System.Collections.Generic.List[object]]::new()
    $Drives = [System.Collections.Generic.List[object]]::new()
    [void] CheckAssignTarget([System.Management.Automation.Language.Ast]$node) {
        if ($null -eq $node) { return }
        if ($node -is [System.Management.Automation.Language.AttributedExpressionAst]) {
            $this.CheckAssignTarget($node.Child)
            return
        }
        if ($node -is [System.Management.Automation.Language.ParenExpressionAst]) {
            $pipe = $node.Pipeline
            if ($pipe -is [System.Management.Automation.Language.PipelineAst] -and $pipe.PipelineElements.Count -eq 1 -and $pipe.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                $this.CheckAssignTarget($pipe.PipelineElements[0].Expression)
            }
            return
        }
        if ($node -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            foreach ($el in $node.Elements) { $this.CheckAssignTarget($el) }
            return
        }
        if ($node -is [System.Management.Automation.Language.IndexExpressionAst]) {
            $this.CheckAssignTarget($node.Target)
            return
        }
        if ($node -is [System.Management.Automation.Language.MemberExpressionAst] -and $node.Static) {
            $this.StaticWrites.Add($node)
            return
        }
        if ($node -is [System.Management.Automation.Language.VariableExpressionAst]) {
            if ($node.VariablePath.IsDriveQualified) { $this.DriveWrites.Add($node) }
            elseif (($node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', '') -eq 'PSDefaultParameterValues') { $this.SpecialVars.Add($node) }
        }
    }
    [System.Management.Automation.Language.AstVisitAction] VisitCommand([System.Management.Automation.Language.CommandAst]$a) { $this.Commands.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitInvokeMemberExpression([System.Management.Automation.Language.InvokeMemberExpressionAst]$a) { $this.Calls.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitConvertExpression([System.Management.Automation.Language.ConvertExpressionAst]$a) { $this.Converts.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTypeConstraint([System.Management.Automation.Language.TypeConstraintAst]$a) { $this.Constraints.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTypeExpression([System.Management.Automation.Language.TypeExpressionAst]$a) { $this.Types.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitAttribute([System.Management.Automation.Language.AttributeAst]$a) { $this.Attributes.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitAssignmentStatement([System.Management.Automation.Language.AssignmentStatementAst]$a) {
        $this.CheckAssignTarget($a.Left)
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitMemberExpression([System.Management.Automation.Language.MemberExpressionAst]$a) {
        if ($a.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $a.Member.Value -in 'InvokeProvider', 'InvokeCommand', 'SessionState', 'LanguageMode', 'Runspace', 'SessionStateProxy') {
            $this.SpecialMembers.Add($a)
        }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitFileRedirection([System.Management.Automation.Language.FileRedirectionAst]$a) { $this.Redirections.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitVariableExpression([System.Management.Automation.Language.VariableExpressionAst]$a) {
        if ($a.VariablePath.IsDriveQualified) { $this.Drives.Add($a) }
        elseif (($a.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', '') -in 'ExecutionContext', 'PSDefaultParameterValues') { $this.SpecialVars.Add($a) }
        return 'Continue'
    }
}
$seen = [Collector]::new()
$ast.Visit($seen)
# Only unconditional top-level functions (not inside an if/try/nested block) count as script-defined.
$defined = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
if ($null -ne $ast.EndBlock) {
    foreach ($stmt in $ast.EndBlock.Statements) {
        if ($stmt -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $stmt.Name -notmatch ':') {
            if (-not $defined.ContainsKey($stmt.Name)) { $defined[$stmt.Name] = $stmt.Extent.EndOffset }
        }
    }
}
# Each finding is kept once, with a count. See the end of this file for why.
$findings = [ordered]@{}
function Add-Finding($Rule, $Severity, $Detail, $Line) {
    if ($Detail.Length -gt 300) { $Detail = $Detail.Substring(0, 300) + '...' }
    $key = "$Rule|$Detail"
    if ($findings.Contains($key)) { $findings[$key].times++ }
    else { $findings[$key] = @{ rule = $Rule; severity = $Severity; detail = $Detail; line = $Line; times = 1 } }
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
$harmless = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$exists = @{}
$unknown = [System.Collections.Generic.List[string]]::new()
$download = $null; $execute = $null
$tame = '^((Get|Select|Where|Sort|Group|Measure|Format|Write|ConvertTo|ConvertFrom|Compare|Join|Split|Test|Resolve)-[A-Za-z]+|ForEach-Object|Out-(String|Null|Host|Default)|New-TimeSpan|Start-Sleep|Import-Csv|Set-StrictMode|Set-Variable|New-Variable|Export-ModuleMember)$'
# Allowlisted verbs, but these reach other computers, inspect runspaces, deserialize, or read secrets.
$notTame = '^(Get-Credential|Get-PfxCertificate|Get-Runspace|Get-PSHostProcessInfo|Test-ModuleManifest|ConvertFrom-CliXml|Resolve-DnsName|Test-(Connection|NetConnection|WSMan)|Get-(WmiObject|CimInstance|Clipboard|WinEvent|EventLog)|Write-EventLog|ConvertFrom-SecureString)$'
$safeLeafTypes = '^(System\.)?(void|object|switch|math|string|char|int|int32|int64|long|double|decimal|bool|byte|datetime|datetimeoffset|timespan|guid|version|array|uri|regex|Text\.RegularExpressions\.Regex|convert|pscustomobject|psobject|ordered|hashtable|Management\.Automation\.PSObject|Collections\.(ArrayList|Hashtable)|Text\.StringBuilder|IO\.Path)$'
$safeGenericPattern = '^(System\.)?Collections\.Generic\.(List|Dictionary|HashSet|Queue|Stack|SortedSet|SortedList|SortedDictionary|KeyValuePair|IEnumerable|IList|ICollection|IDictionary|IReadOnlyList|IReadOnlyCollection|IReadOnlyDictionary)(`\d)?\[(.+)\]$'
function Test-SafeType([string]$Name, [int]$Depth = 0) {
    if ($Depth -gt 6 -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    $t = $Name.Trim()
    while ($t.EndsWith('[]')) { $t = $t.Substring(0, $t.Length - 2).Trim() }
    if ($t -match $safeLeafTypes) { return $true }
    if ($t -match $safeGenericPattern) {
        $inner = $Matches[4]
        $args = [System.Collections.Generic.List[string]]::new()
        $level = 0; $start = 0
        for ($i = 0; $i -lt $inner.Length; $i++) {
            $ch = $inner[$i]
            if ($ch -eq '[') { $level++ }
            elseif ($ch -eq ']') { $level--; if ($level -lt 0) { return $false } }
            elseif ($ch -eq ',' -and $level -eq 0) {
                $args.Add($inner.Substring($start, $i - $start).Trim())
                $start = $i + 1
            }
        }
        if ($level -ne 0) { return $false }
        $args.Add($inner.Substring($start).Trim())
        if ($args.Count -eq 0) { return $false }
        foreach ($arg in $args) {
            if (-not (Test-SafeType $arg ($Depth + 1))) { return $false }
        }
        return $true
    }
    return $false
}
$safeAttributes = '^(System\.Management\.Automation\.)?(CmdletBinding|OutputType|Parameter|Alias|AllowNull|AllowEmptyString|AllowEmptyCollection|ValidateNotNull|ValidateNotNullOrEmpty|ValidateSet|ValidateRange|ValidateLength|ValidateCount|ValidatePattern|ValidateScript|ValidateDrive|SupportsWildcards|PSTypeName|ArgumentCompleter|Hidden|NoRunspaceAffinity)(Attribute)?$'
$riskyMembers = '^(Delete|Kill|Invoke.*|DynamicInvoke|BeginInvoke|EndInvoke|Start|Create.*|Write.*|Save.*|Copy.*|Move.*|Set.*|Open.*|Load.*|Connect.*|Download.*|Upload.*|Send.*|Run.*|Exec.*|Change.*|Put|Terminate|Shutdown|Reboot|Encrypt|Decrypt|GetMethod.*|GetType|GetField.*|GetProperty.*|NewScriptBlock|ExpandString|AddScript|AddCommand|AppendText|AppendAll.*)$'

foreach ($c in $seen.Commands) {
    $raw = $c.GetCommandName()
    $isDot = $c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot
    if ($raw -and -not $isDot -and $harmless.Contains($raw)) { continue }
    $line = $c.Extent.StartLineNumber; $text = $c.Extent.Text
    if (-not $raw) {
        $first = $c.CommandElements[0]
        if ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
            Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is worked out at run time' $line
        }
        continue
    }
    $hasPath = $raw -match '[\\/]'
    $base = ($raw -split '[\\/]')[-1]
    $name = if ($aliases.ContainsKey($raw)) { $aliases[$raw] } elseif ($aliases.ContainsKey($base)) { $aliases[$base] } else { $base }
    if (-not $exists.ContainsKey($name)) { $exists[$name] = [bool](Get-Command -Name $name -ErrorAction Ignore) }
    $isLocal = (-not $hasPath) -and (-not $isDot) -and (-not $exists[$name]) -and (-not $aliases.ContainsKey($raw)) -and $defined.ContainsKey($raw) -and ($defined[$raw] -lt $c.Extent.StartOffset)
    if (-not $isLocal -and -not $exists[$name]) { $unknown.Add($name) }
    # Nothing below can say anything about these, however they're used.
    if (-not $hasPath -and -not $isDot -and $exists[$name] -and $name -match $tame -and $name -notmatch $notTame -and $name -notin 'ForEach-Object', 'ConvertTo-SecureString') { [void]$harmless.Add($raw); continue }
    if ($hasPath -or $isDot -or (-not $isLocal -and ($name -notmatch $tame -or $name -match $notTame))) {
        if ($name -eq 'New-Object' -and -not $hasPath -and -not $isDot) {
            $elems = @($c.CommandElements | Select-Object -Skip 1)
            $type = $null; $badParam = $false
            for ($i = 0; $i -lt $elems.Count; $i++) {
                $el = $elems[$i]
                if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) { $badParam = $true; break }
                if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                    if ($el.ParameterName -match '^(?i)t(y(p(e(n(a(m(e)?)?)?)?)?)?)?$') {
                        if ($null -ne $el.Argument) { $type = $el.Argument }
                        elseif ($i + 1 -lt $elems.Count) { $i++; $type = $elems[$i] }
                        else { $badParam = $true; break }
                    } elseif ($el.ParameterName -match '^(?i)a(r(g(u(m(e(n(t(l(i(s(t)?)?)?)?)?)?)?)?)?)?)?$') {
                        if ($null -eq $el.Argument -and $i + 1 -lt $elems.Count) { $i++ }
                    } else { $badParam = $true; break }
                } elseif ($null -eq $type -and $i -eq 0) {
                    $type = $el
                }
            }
            if (-not $badParam -and $type -is [System.Management.Automation.Language.StringConstantExpressionAst] -and (Test-SafeType $type.Value)) { continue }
            $shown = if ($type) { $type.Extent.Text } else { $text }
            Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $shown" $line
        } else { Add-Finding 'can-change-things' 'medium' "Runs $name, which isn't on the list of commands known to be harmless" $line }
    }
    if ($name -eq 'ForEach-Object') {
        $elems = @($c.CommandElements | Select-Object -Skip 1)
        $callsByName = $false
        for ($i = 0; $i -lt $elems.Count; $i++) {
            $el = $elems[$i]
            if ($el -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
            if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                if ($el.ParameterName -match '^(?i)(Begin|Process|End|Parallel|RemainingScripts)$') {
                    if ($null -ne $el.Argument) {
                        if ($el.Argument -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $callsByName = $true; break }
                    } elseif ($i + 1 -lt $elems.Count -and $elems[$i + 1] -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
                        $i++
                    } else { $callsByName = $true; break }
                    continue
                }
                if ($el.ParameterName -match '^(?i)UseNewRunspace$' -and $null -eq $el.Argument) { continue }
                if ($el.ParameterName -match '^(?i)(ThrottleLimit|InputObject)$') {
                    if ($null -eq $el.Argument -and $i + 1 -lt $elems.Count) { $i++ }
                    continue
                }
            }
            $callsByName = $true; break
        }
        if ($callsByName) {
            Add-Finding 'method-by-name' 'medium' 'Calls a method by name on every item' $line
        }
    }
    switch -Regex ($name) {
        '^Invoke-Expression$' { $execute = $line; Add-Finding 'dynamic-code' 'medium' 'Runs text as code with Invoke-Expression' $line }
        '^(Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)$' { $download = $line; Add-Finding 'network-command' 'medium' "Uses the network with $name" $line }
        '^(powershell|pwsh)(\.exe)?$' {
            $encPattern = '^(?i)[-/\u2013\u2014\u2015](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$'
            $isEncoded = $false
            foreach ($el in $c.CommandElements | Select-Object -Skip 1) {
                $arg = if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                    '-' + $el.ParameterName
                } elseif ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $el.Value
                } else {
                    $el.Extent.Text
                }
                $flag = ($arg -split ':', 2)[0].Trim('"', "'")
                if ($flag -match $encPattern) { $isEncoded = $true; break }
            }
            if ($isEncoded -or $text -match '(?i)(?:^|[\s''"])[-/\u2013\u2014\u2015](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[\s:''"]|$)') {
                Add-Finding 'encoded-command' 'high' 'Starts PowerShell with a hidden, encoded command' $line
            } else { Add-Finding 'child-powershell' 'medium' 'Starts another copy of PowerShell' $line }
        }
        '^(Set|Add)-MpPreference$' { Add-Finding 'defender-tamper' 'high' 'Changes Microsoft Defender settings' $line }
        '^(certutil|bitsadmin|mshta|regsvr32|rundll32|wmic|cscript|wscript|installutil|msbuild|cmstp)(\.exe)?$' { Add-Finding 'system-tool-abuse' 'high' "Runs $name, which is often misused to load malware" $line }
        '^Set-ExecutionPolicy$' { Add-Finding 'execution-policy' 'medium' 'Changes the script execution policy' $line }
        '^(Invoke-Command|Enter-PSSession|New-PSSession)$' { Add-Finding 'remote-command' 'medium' "Runs commands on other computers with $name" $line }
        '^(Register-ScheduledTask|New-Service|Set-Service|New-LocalUser|Add-LocalGroupMember)$' { Add-Finding 'system-change' 'medium' "Changes the system with $name" $line }
        '^Add-Type$' { Add-Finding 'compiled-code' 'medium' 'Compiles or loads .NET code' $line }
        '^ConvertTo-SecureString$' {
            if ($text -match '(?i)-AsPlainText' -and $text -match '[''"]') { Add-Finding 'stored-password' 'medium' 'Contains a password written in the script' $line }
        }
    }
}
foreach ($m in $seen.Calls) {
    $line = $m.Extent.StartLineNumber
    if ($m.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
        Add-Finding 'dynamic-method' 'medium' 'Calls a method whose name is worked out at run time' $line
    } elseif ($m.Static) {
        $type = if ($m.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) { $m.Expression.TypeName.FullName } else { '' }
        if ($type -match '^(System\.)?IO\.Path$' -and $m.Member.Value -eq 'GetTempFileName') {
            Add-Finding 'writes-file' 'medium' 'Creates a temporary file with [IO.Path]::GetTempFileName' $line
        } elseif (-not (Test-SafeType $type)) {
            Add-Finding 'dotnet-call' 'medium' "Calls .NET directly: $($m.Expression.Extent.Text)::$($m.Member.Value)" $line
        }
    } elseif ($m.Member.Value -match $riskyMembers) {
        Add-Finding 'dotnet-call' 'medium' "Calls the method $($m.Member.Value)" $line
    }
}
foreach ($c in $seen.Converts) {
    $type = $c.Type.TypeName.FullName
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $type" $c.Extent.StartLineNumber
    }
}
foreach ($c in $seen.Constraints) {
    $type = $c.TypeName.FullName
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $type" $c.Extent.StartLineNumber
    }
}
foreach ($t in $seen.Types) {
    $parent = $t.Parent
    if ($parent -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $parent.Static -and $parent.Expression -eq $t) { continue }
    $type = $t.TypeName.FullName
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET type: $type" $t.Extent.StartLineNumber
    }
}
foreach ($a in $seen.Attributes) {
    $type = $a.TypeName.FullName
    if ($type -notmatch $safeAttributes) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET attribute: $type" $a.Extent.StartLineNumber
    }
}
foreach ($w in $seen.StaticWrites) {
    $type = if ($w.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) { $w.Expression.TypeName.FullName } else { '' }
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-call' 'medium' "Changes .NET state: $($w.Extent.Text)" $w.Extent.StartLineNumber
    }
}
foreach ($v in $seen.DriveWrites) {
    Add-Finding 'drive-variable' 'medium' "Changes $($v.Extent.Text)" $v.Extent.StartLineNumber
}
foreach ($v in $seen.SpecialVars) {
    Add-Finding 'dynamic-code' 'medium' "Uses PowerShell runtime internals through $($v.Extent.Text)" $v.Extent.StartLineNumber
}
foreach ($m in $seen.SpecialMembers) {
    Add-Finding 'dynamic-code' 'medium' "Uses PowerShell runtime internals through $($m.Member.Value)" $m.Extent.StartLineNumber
}
foreach ($r in $seen.Redirections) {
    if ($r.Location.Extent.Text -ne '$null') { Add-Finding 'writes-file' 'medium' "Writes output to a file: $($r.Location.Extent.Text)" $r.Extent.StartLineNumber }
}
foreach ($v in $seen.Drives) {
    # ${C:\file} reads or writes a file through variable syntax.
    if ($v.VariablePath.DriveName -ne 'env') { Add-Finding 'drive-variable' 'medium' "Uses $($v.Extent.Text) to reach a file or function" $v.Extent.StartLineNumber }
}
foreach ($u in $ast.UsingStatements) {
    if ($u.UsingStatementKind -ne 'Namespace') { Add-Finding 'loads-code' 'medium' "Loads other code: $($u.Extent.Text)" $u.Extent.StartLineNumber }
}
if ($null -ne $ast.ScriptRequirements) {
    foreach ($mod in $ast.ScriptRequirements.RequiredModules) {
        Add-Finding 'loads-code' 'medium' "Requires another module: $($mod.Name)" 1
    }
    foreach ($asm in $ast.ScriptRequirements.RequiredAssemblies) {
        Add-Finding 'loads-code' 'medium' "Requires a .NET assembly: $asm" 1
    }
}
$body = $ast.Extent.Text
# Strip harmless PowerShell backtick identity escapes (backtick before non-escape characters) so
# patterns still match obfuscated tokens like "Amsi`Utils" or "Virtual`Alloc" without altering line numbers.
$scanBody = [regex]::Replace($body, '`([^0abefnrtuv`''"\r\n\s])', '$1')
$patterns = @(
    @('amsi-bypass', 'high', '(?i)amsi(Utils|InitFailed|Context|ScanBuffer)', 'Tries to switch off antivirus script scanning'),
    @('native-injection', 'high', '(?i)\b(VirtualAlloc(Ex)?|VirtualProtect|WriteProcessMemory|CreateRemoteThread|QueueUserAPC|NtMapViewOfSection|NtAllocateVirtualMemory|NtProtectVirtualMemory|NtWriteVirtualMemory|NtCreateThreadEx|RtlCreateUserThread)\b', 'Uses Windows functions for injecting code into memory'),
    @('credential-theft', 'high', '(?i)(sekurlsa|mimikatz|lsass|comsvcs\.dll.*MiniDump)', 'Refers to password-stealing tools'),
    @('reflective-load', 'high', '(?i)(\[((System\.)?Reflection\.)?Assembly\]\s*::\s*Load\s*\(|CurrentDomain\s*\.\s*Load\s*\()', 'Loads a program straight from memory'),
    @('log-tamper', 'high', '(?i)(wevtutil(\.exe)?\s+[''"]?(cl|clear-log)[''"]?\b|Clear-EventLog|Remove-EventLog)', 'Clears or removes event logs')
)
foreach ($p in $patterns) {
    $m = [regex]::Match($scanBody, $p[2])
    if ($m.Success) { Add-Finding $p[0] $p[1] $p[3] ($scanBody.Substring(0, $m.Index).Split("`n").Count) }
}
$web = [regex]::Match($scanBody, '(?i)(Net\.WebClient|Net\.Http\.HttpClient|Net\.(Http)?WebRequest|Net\.Sockets\.(TcpClient|Socket|UdpClient)|DownloadString|DownloadFile|DownloadData|GetStringAsync|GetByteArrayAsync|GetStreamAsync)')
if ($web.Success) {
    $at = $scanBody.Substring(0, $web.Index).Split("`n").Count
    if (-not $download) { Add-Finding 'network-command' 'medium' 'Downloads from the network' $at }
    $download = $at
}
$runsCode = $execute
if (-not $runsCode) {
    $dyn = [regex]::Match($scanBody, '(?i)(\[(System\.Management\.Automation\.)?scriptblock\]\s*::\s*Create|InvokeScript\s*\(|InvokeCommand\s*\.\s*ExpandString\s*\(|AddScript\s*\(|NewScriptBlock\s*\()')
    if ($dyn.Success) { $runsCode = $scanBody.Substring(0, $dyn.Index).Split("`n").Count }
}
if ($download -and $runsCode) {
    Add-Finding 'download-and-run' 'high' 'Downloads code and runs it, so nobody can check what will really run' $download
}
if ($scanBody -match '(?i)FromBase64String' -and $runsCode) { Add-Finding 'hidden-code' 'high' 'Decodes hidden text and runs it' $runsCode }
# Brigalow accepts 200 findings. Put the worst first, so padding a script with small ones can't push a
# serious one off the end, and say so when there were more.
$order = @{ high = 0; medium = 1; low = 2; info = 3 }
$sorted = @($findings.Values | Sort-Object -Stable { $order[$_.severity] })
$kept = @($sorted | Select-Object -First 190 | ForEach-Object {
    $detail = if ($_.times -gt 1) { "$($_.detail) ($($_.times) times)" } else { $_.detail }
    [ordered]@{ rule = $_.rule; severity = $_.severity; detail = $detail; line = $_.line }
})
if ($sorted.Count -gt 190) { $kept += [ordered]@{ rule = 'more-findings'; severity = 'medium'; detail = "There are $($sorted.Count - 190) more things to review than fit in this list"; line = $null } }
[ordered]@{ findings = $kept; unknown = @($unknown | Sort-Object -Unique) } | ConvertTo-Json -Depth 5 -Compress
