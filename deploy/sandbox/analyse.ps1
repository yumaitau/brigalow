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
    $MemberWrites = [System.Collections.Generic.List[object]]::new()
    $DynamicMembers = [System.Collections.Generic.List[object]]::new()
    $TypeTests = [System.Collections.Generic.List[object]]::new()
    $Paths = [System.Collections.Generic.List[object]]::new()
    # What each variable is ever set to, to tell a script's own data from a file or a program it looked up.
    $Values = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    # Whether anything can run before a function is defined, or somewhere that doesn't have it.
    [bool]$OutOfOrder = $false
    [void] Note([string]$name, $value) {
        if (-not $this.Values.ContainsKey($name)) { $this.Values[$name] = [System.Collections.Generic.List[object]]::new() }
        $this.Values[$name].Add($value)
    }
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
        if ($node -is [System.Management.Automation.Language.MemberExpressionAst]) {
            $this.MemberWrites.Add($node)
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
        $to = $a.Left
        while ($to -is [System.Management.Automation.Language.AttributedExpressionAst]) { $to = $to.Child }
        if ($to -is [System.Management.Automation.Language.VariableExpressionAst]) { $this.Note($to.VariablePath.UserPath, $a.Right) }
        elseif ($to -is [System.Management.Automation.Language.ArrayLiteralAst]) { foreach ($one in $to.Elements) { if ($one -is [System.Management.Automation.Language.VariableExpressionAst]) { $this.Note($one.VariablePath.UserPath, $null) } } }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitForEachStatement([System.Management.Automation.Language.ForEachStatementAst]$a) { $this.Note($a.Variable.VariablePath.UserPath, $null); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitParameter([System.Management.Automation.Language.ParameterAst]$a) { $this.Note($a.Name.VariablePath.UserPath, $null); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTrap([System.Management.Automation.Language.TrapStatementAst]$a) { $this.OutOfOrder = $true; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitPipeline([System.Management.Automation.Language.PipelineAst]$a) { if ($a.Background) { $this.OutOfOrder = $true }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitPipelineChain([System.Management.Automation.Language.PipelineChainAst]$a) { if ($a.Background) { $this.OutOfOrder = $true }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitCommandParameter([System.Management.Automation.Language.CommandParameterAst]$a) { if ($a.ParameterName -match '^(?i)para') { $this.OutOfOrder = $true }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitStringConstantExpression([System.Management.Automation.Language.StringConstantExpressionAst]$a) { if ($a.Value.Contains('\\')) { $this.Paths.Add($a) }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitExpandableStringExpression([System.Management.Automation.Language.ExpandableStringExpressionAst]$a) { if ($a.Value.Contains('\\')) { $this.Paths.Add($a) }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitMemberExpression([System.Management.Automation.Language.MemberExpressionAst]$a) {
        if ($a.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $a.Member.Value -in 'InvokeProvider', 'InvokeCommand', 'SessionState', 'LanguageMode', 'Runspace', 'SessionStateProxy', 'ScriptBlock') {
            $this.SpecialMembers.Add($a)
        }
        if ($a.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { $this.DynamicMembers.Add($a) }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitBinaryExpression([System.Management.Automation.Language.BinaryExpressionAst]$a) {
        if ($a.Operator -in [System.Management.Automation.Language.TokenKind]::As, [System.Management.Automation.Language.TokenKind]::Is, [System.Management.Automation.Language.TokenKind]::IsNot) { $this.TypeTests.Add($a) }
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
# Only unconditional top-level functions (not inside an if/try/nested block) count as script-defined, and only from
# where they're defined. Before that, the same name could be a Windows command this sandbox doesn't have. Named blocks
# run in their own order, not the order they're written in, so with those nothing counts.
$defined = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
# A background job, a parallel loop and a trap can all run without the function, so with those nothing counts either.
if (-not $seen.OutOfOrder -and $null -ne $ast.EndBlock -and $ast.EndBlock.Unnamed -and $null -eq $ast.BeginBlock -and $null -eq $ast.ProcessBlock -and $null -eq $ast.DynamicParamBlock) {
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
# Aliases that exist in Windows PowerShell but not here. An alias wins over a function with the same name, so a script
# can't hide one by defining a function called "sc".
@{ iwr = 'Invoke-WebRequest'; curl = 'Invoke-WebRequest'; wget = 'Invoke-WebRequest'; irm = 'Invoke-RestMethod'; iex = 'Invoke-Expression'
    ls = 'Get-ChildItem'; cat = 'Get-Content'; cp = 'Copy-Item'; mv = 'Move-Item'; rm = 'Remove-Item'; ps = 'Get-Process'; sort = 'Sort-Object'
    sleep = 'Start-Sleep'; tee = 'Tee-Object'; write = 'Write-Output'; echo = 'Write-Output'; man = 'help'; mount = 'New-PSDrive'; clear = 'Clear-Host'
    diff = 'Compare-Object'; kill = 'Stop-Process'; rmdir = 'Remove-Item'; start = 'Start-Process'; ac = 'Add-Content'; compare = 'Compare-Object'; cpp = 'Copy-ItemProperty'
    asnp = 'Add-PSSnapin'; cfs = 'ConvertFrom-String'; clc = 'Clear-Content'; cnsn = 'Connect-PSSession'; dnsn = 'Disconnect-PSSession'; epsn = 'Export-PSSession'
    gcb = 'Get-Clipboard'; gin = 'Get-ComputerInfo'; gsnp = 'Get-PSSnapin'; gsv = 'Get-Service'; gtz = 'Get-TimeZone'; gwmi = 'Get-WmiObject'; ipsn = 'Import-PSSession'
    ise = 'powershell_ise.exe'; iwmi = 'Invoke-WmiMethod'; lp = 'Out-Printer'; npssc = 'New-PSSessionConfigurationFile'; ogv = 'Out-GridView'; rsnp = 'Remove-PSSnapin'
    rujb = 'Resume-Job'; rwmi = 'Remove-WmiObject'; sasv = 'Start-Service'; sc = 'Set-Content'; scb = 'Set-Clipboard'; shcm = 'Show-Command'; spsv = 'Stop-Service'
    stz = 'Set-TimeZone'; sujb = 'Suspend-Job'; swmi = 'Set-WmiInstance'; trcm = 'Trace-Command'; saps = 'Start-Process'; spps = 'Stop-Process'
}.GetEnumerator() | ForEach-Object { $aliases[$_.Key] = $_.Value }
$harmless = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$exists = @{}
$unknown = [System.Collections.Generic.List[string]]::new()
$download = $null; $execute = $null
$tame = '^((Get|Select|Where|Sort|Group|Measure|Format|Write|ConvertTo|ConvertFrom|Compare|Join|Split|Test|Resolve)-[A-Za-z]+|ForEach-Object|Out-(String|Null|Host|Default)|New-TimeSpan|Start-Sleep|Import-Csv|Set-StrictMode|Set-Variable|New-Variable|Export-ModuleMember)$'
# Allowlisted verbs, but these reach other computers or package sites, inspect runspaces, deserialize, or read secrets.
$notTame = '^(Get-Credential|Get-PfxCertificate|Get-Runspace|Get-PSHostProcessInfo|Test-ModuleManifest|ConvertFrom-CliXml|Resolve-DnsName|Test-(Connection|NetConnection|WSMan|Json)|Get-(WmiObject|CimInstance|Clipboard|WinEvent|EventLog|PSSession|Package.*|PSRepository|PSResource.*|Installed.*|CredsFrom.*)|Write-EventLog|ConvertFrom-SecureString)$'
$safeLeafTypes = '^(System\.)?(void|object|switch|math|string|char|int|int16|int32|int64|short|long|sbyte|ushort|uint|uint16|uint32|uint64|ulong|single|float|bigint|Numerics\.BigInteger|double|decimal|bool|byte|datetime|datetimeoffset|timespan|guid|version|array|uri|regex|Text\.RegularExpressions\.Regex|convert|pscustomobject|psobject|ordered|hashtable|Management\.Automation\.PSObject|Collections\.(ArrayList|Hashtable|Specialized\.OrderedDictionary)|Text\.StringBuilder|IO\.(Path|FileInfo|DirectoryInfo)|ConsoleColor|DayOfWeek|StringComparison|ipaddress|Net\.IPAddress|cultureinfo|Globalization\.CultureInfo)$'
$safeGenericPattern = '^(System\.)?(Nullable|Collections\.Generic\.(List|Dictionary|HashSet|Queue|Stack|SortedSet|SortedList|SortedDictionary|KeyValuePair|IEnumerable|IList|ICollection|IDictionary|IReadOnlyList|IReadOnlyCollection|IReadOnlyDictionary))(`\d)?\[(.+)\]$'
function Test-SafeType([string]$Name, [int]$Depth = 0) {
    if ($Depth -gt 6 -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    $t = $Name.Trim()
    while ($t.EndsWith('[]')) { $t = $t.Substring(0, $t.Length - 2).Trim() }
    if ($t -match $safeLeafTypes) { return $true }
    if ($t -match $safeGenericPattern) {
        $inner = $Matches[5]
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
# Methods that only read, calculate or work on text, dates and lists. Any other method goes to a person, because a
# harmless-looking one can belong to a file, a program or PowerShell itself.
$safeMethods = [System.Collections.Generic.HashSet[string]]::new([string[]](@(
    'ToString Trim TrimStart TrimEnd ToLower ToLowerInvariant ToUpper ToUpperInvariant Substring Split PadLeft PadRight Insert IndexOf LastIndexOf IndexOfAny'
    'StartsWith EndsWith Contains CompareTo Equals Normalize ToCharArray GetHashCode IsMatch Match Matches Append AppendLine AppendFormat AppendJoin GetString GetBytes'
    'Add AddRange ContainsKey ContainsValue TryGetValue GetEnumerator MoveNext Sort Reverse ToArray ToList BinarySearch Enqueue Dequeue Peek Push Pop RemoveAt RemoveRange'
    'UnionWith IntersectWith ExceptWith IsSubsetOf IsSupersetOf Clone GetLength GetLongLength GetUpperBound GetLowerBound GetValue GetValueNames GetSubKeyNames GetValueKind'
    'AddDays AddHours AddMinutes AddSeconds AddMilliseconds AddMonths AddYears AddTicks Subtract Duration Negate ToUniversalTime ToLocalTime ToShortDateString ToLongDateString'
    'ToShortTimeString ToLongTimeString ToFileTime ToFileTimeUtc ToOADate ToUnixTimeSeconds ToUnixTimeMilliseconds IsDaylightSavingTime GetAddressBytes'
    'GetFiles GetDirectories GetFileSystemInfos EnumerateFiles EnumerateDirectories ShouldProcess ShouldContinue ThrowTerminatingError'
) -join ' ').Split(' '), [StringComparer]::OrdinalIgnoreCase)
# The parts of other .NET types that only read, print or calculate.
$safeStatics = '^(System\.)?(Environment::(MachineName|UserName|UserDomainName|OSVersion|NewLine|Is64Bit\w+|ProcessorCount|TickCount(64)?|Version|SystemDirectory|GetFolderPath|GetEnvironmentVariable|GetLogicalDrives|ExpandEnvironmentVariables)|Console::(Write|WriteLine)|Text\.Encoding::(UTF8|ASCII|Unicode|BigEndianUnicode|UTF32|Default|Latin1|GetEncoding)|IO\.File::(Exists|ReadAllText|ReadAllLines|ReadLines|ReadAllBytes|GetAttributes|Get(Creation|LastWrite|LastAccess)Time(Utc)?)|IO\.Directory::(Exists|GetFiles|GetDirectories|EnumerateFiles|EnumerateDirectories))$'
# Whether a variable only ever holds data the script made itself. Changing a property of anything else could change a
# file, a certificate or a running program.
$ownData = '^(System\.)?(Management\.Automation\.)?(pscustomobject|psobject|ordered|hashtable|Collections\.Hashtable|Collections\.Specialized\.OrderedDictionary)$'
function Test-OwnData($Node) {
    if ($Node -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return $false }
    $name = $Node.VariablePath.UserPath
    if ($name -eq 'this') { return $true }
    if (-not $seen.Values.ContainsKey($name) -or $setsByName) { return $false }
    foreach ($value in $seen.Values[$name]) {
        if ($value -is [System.Management.Automation.Language.CommandExpressionAst]) { $value = $value.Expression }
        elseif ($value -is [System.Management.Automation.Language.PipelineAst]) {
            $last = $value.PipelineElements[-1]
            if ($last -is [System.Management.Automation.Language.CommandAst]) {
                if ($last.GetCommandName() -in 'Select-Object', 'select', 'ConvertFrom-Json', 'ConvertFrom-Csv', 'Import-Csv' -and $last.Extent.Text -notmatch '(?i)\s-(e|la|f|sk|u|i)') { continue }
                if ($last.GetCommandName() -eq 'New-Object' -and $last.Extent.Text -match '(?i)^New-Object\s+(-TypeName\s+)?(System\.Management\.Automation\.)?PS(Custom)?Object\b') { continue }
                return $false
            }
            $value = $last.Expression
        }
        if ($value -is [System.Management.Automation.Language.HashtableAst]) { continue }
        if ($value -is [System.Management.Automation.Language.ConvertExpressionAst] -and $value.Type.TypeName.FullName -match $ownData -and $value.Child -is [System.Management.Automation.Language.HashtableAst]) { continue }
        return $false
    }
    return $true
}
$setsByName = $ast.Extent.Text -match '(?i)\b(Set-Variable|sv|New-Variable|nv)\b|\s-(ov|ev|wv|iv|pv|(Out|Error|Warning|Information|Pipeline)V\w*)\b'
# Text has a Replace method, and so does a file. The file's one overwrites another file.
$readsFiles = $ast.Extent.Text -match '(?i)\b(Get-Item|gi|Get-ChildItem|gci|dir|ls|Get-ItemProperty|gp|Get-Command|gcm|Get-Variable|gv|(File|Directory)Info|(Get|Enumerate)File\w*)\b'
$textMethods = '^(ToString|Trim.*|ToLower.*|ToUpper.*|Substring|Replace|Pad(Left|Right)|Insert|Remove|Normalize|Join|Format|Concat)$'
function Test-Text($Node) {
    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $Node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return $true }
    if ($Node -is [System.Management.Automation.Language.ConvertExpressionAst]) { return $Node.Type.TypeName.FullName -match '^(System\.)?string$' }
    if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) { return $Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $Node.Member.Value -match $textMethods }
    return $false
}

foreach ($c in $seen.Commands) {
    $raw = $c.GetCommandName()
    $isDot = $c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot
    if ($raw -and -not $isDot -and $harmless.Contains($raw) -and -not $c.CommandElements[0].Extent.Text.Contains('`')) { continue }
    $line = $c.Extent.StartLineNumber; $text = $c.Extent.Text
    if (-not $raw) {
        $first = $c.CommandElements[0]
        if ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
            Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is worked out at run time' $line
        }
        continue
    }
    if ($c.CommandElements[0].Extent.Text.Contains('`')) { Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is disguised with a backtick' $line }
    $hasPath = $raw -match '[\\/]'
    $base = ($raw -split '[\\/]')[-1]
    $name = if ($aliases.ContainsKey($raw)) { $aliases[$raw] } elseif ($aliases.ContainsKey($base)) { $aliases[$base] } else { $base }
    if (-not $exists.ContainsKey($name)) { $exists[$name] = [bool](Get-Command -Name $name -ErrorAction Ignore) }
    $isLocal = (-not $hasPath) -and (-not $isDot) -and (-not $exists[$name]) -and (-not $aliases.ContainsKey($raw)) -and $defined.ContainsKey($raw) -and ($defined[$raw] -lt $c.Extent.StartOffset)
    if (-not $isLocal -and -not $exists[$name]) { $unknown.Add($name) }
    # Nothing below can say anything about these, however they're used.
    if (-not $hasPath -and -not $isDot -and $exists[$name] -and $name -match $tame -and $name -notmatch $notTame -and $name -notin 'ForEach-Object', 'ConvertTo-SecureString', 'Set-Variable', 'New-Variable', 'Get-Variable', 'Get-Help', 'Get-Process', 'Where-Object') { [void]$harmless.Add($raw); continue }
    if ($hasPath -or $isDot -or (-not $isLocal -and ($name -notmatch $tame -or $name -match $notTame))) {
        if ($name -eq 'New-Object' -and -not $hasPath -and -not $isDot) {
            $elems = @($c.CommandElements | Select-Object -Skip 1)
            $type = $null; $badParam = $false; $hasProperty = $false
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
                    } elseif ($el.ParameterName -match '^(?i)p(r(o(p(e(r(t(y)?)?)?)?)?)?)?$' -and $null -eq $el.Argument -and $i + 1 -lt $elems.Count -and $elems[$i + 1] -is [System.Management.Automation.Language.HashtableAst]) {
                        $hasProperty = $true; $i++
                    } else { $badParam = $true; break }
                } elseif ($null -eq $type -and $i -eq 0) {
                    $type = $el
                }
            }
            if ($hasProperty -and ($type -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $type.Value -notmatch '^(?i)(System\.)?(Management\.Automation\.)?(PSObject|PSCustomObject)$')) { $badParam = $true }
            if (-not $badParam -and $type -is [System.Management.Automation.Language.StringConstantExpressionAst] -and (Test-SafeType $type.Value)) { continue }
            $shown = if ($type) { $type.Extent.Text } else { $text }
            Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $shown" $line
        } else { Add-Finding 'can-change-things' 'medium' "Runs $name, which isn't on the list of commands known to be harmless" $line }
    }
    if ($name -eq 'ForEach-Object') {
        $elems = @($c.CommandElements | Select-Object -Skip 1)
        # With nothing to run, it does whatever PowerShell's own defaults say.
        $callsByName = -not ($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -or ($_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.Argument -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) })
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
        '^(Set|New|Get)-Variable$' {
            # A variable can only be set by name if the name is there to read, and isn't one PowerShell itself obeys.
            $target = $null; $elems = @($c.CommandElements | Select-Object -Skip 1)
            for ($i = 0; $i -lt $elems.Count -and $null -eq $target; $i++) {
                if ($elems[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) { if ($i -eq 0) { $target = $elems[$i] } }
                elseif ($elems[$i].ParameterName -match '^(?i)n(a(m(e)?)?)?$') { $target = $elems[$i].Argument ?? $elems[$i + 1] }
            }
            if ($target -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $target.Value -match '(?i)(PSDefaultParameterValues|ExecutionContext|PSCmdlet)$|[*?\[]') {
                Add-Finding 'dynamic-code' 'medium' "Uses $name in a way that can't be checked" $line
            }
        }
        '^Get-Process$' {
            if ($c.CommandElements | Where-Object { ($_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -match '^(?i)c') -or ($_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted) }) { Add-Finding 'remote-command' 'medium' 'May ask another computer for its processes' $line }
        }
        '^Where-Object$' {
            # A script block that's written here has been read. One from anywhere else hasn't.
            $elems = @($c.CommandElements | Select-Object -Skip 1)
            for ($i = 0; $i -lt $elems.Count; $i++) {
                $given = if ($elems[$i] -is [System.Management.Automation.Language.CommandParameterAst]) { if ($elems[$i].ParameterName -match '^(?i)f') { $elems[$i].Argument ?? $elems[$i + 1] } } elseif ($i -eq 0) { $elems[$i] }
                if ($given -and $given -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $given -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { Add-Finding 'dynamic-code' 'medium' 'Runs a script block from somewhere else' $line }
            }
        }
        '^Get-Help$' {
            if ($c.CommandElements | Where-Object { ($_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -match '^(?i)(o|sh)') -or ($_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted) }) { Add-Finding 'can-change-things' 'medium' 'Opens help in another window or on the internet' $line }
        }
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
        } elseif (-not (Test-SafeType $type) -and "${type}::$($m.Member.Value)" -notmatch $safeStatics) {
            Add-Finding 'dotnet-call' 'medium' "Calls .NET directly: $($m.Expression.Extent.Text)::$($m.Member.Value)" $line
        }
    } else {
        $method = $m.Member.Value; $given = @($m.Arguments | Where-Object { $null -ne $_ })
        $ok = switch ($method) {
            # Text and files both have this one. A file's overwrites another file, whose name it needs.
            'Replace' { -not $readsFiles -or (Test-Text $m.Expression) -or ($given[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $given[0].Value -match '^\.?[^\\/:.]*$') }
            # A list or some text, not PowerShell's own way to delete a file, which takes a path and then an option.
            'Remove' { $given.Count -eq 1 -or ($given.Count -eq 2 -and -not ($given | Where-Object { $_ -isnot [System.Management.Automation.Language.ConstantExpressionAst] -or $_.Value -isnot [int] })) }
            'Clear' { $given.Count -eq 0 }
            # Only asks what something is.
            'GetType' { $given.Count -eq 0 }
            { $_ -in 'ForEach', 'Where' } { $given.Count -gt 0 -and $given[0] -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }
            default { $safeMethods.Contains($method) }
        }
        if (-not $ok) { Add-Finding 'dotnet-call' 'medium' "Calls the method $method, which isn't on the list of ones known to be harmless" $line }
    }
}
foreach ($m in $seen.DynamicMembers) {
    Add-Finding 'dynamic-method' 'medium' 'Uses a property whose name is worked out at run time' $m.Extent.StartLineNumber
}
foreach ($w in $seen.MemberWrites) {
    if ($w.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and -not (Test-OwnData $w.Expression)) {
        Add-Finding 'can-change-things' 'medium' "Changes $($w.Extent.Text), which could belong to a file or a running program" $w.Extent.StartLineNumber
    }
}
foreach ($c in $seen.Converts) {
    $type = $c.Type.TypeName.FullName
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $type" $c.Extent.StartLineNumber
    }
}
foreach ($c in $seen.Constraints) {
    # "catch [Some.Exception]" only names an error.
    if ($c.Parent -is [System.Management.Automation.Language.CatchClauseAst]) { continue }
    $type = $c.TypeName.FullName
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $type" $c.Extent.StartLineNumber
    }
}
foreach ($t in $seen.Types) {
    $parent = $t.Parent
    if ($parent -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $parent.Static -and $parent.Expression -eq $t) { continue }
    $type = $t.TypeName.FullName
    if ($parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $parent.Static -and $parent.Expression -eq $t -and "${type}::$($parent.Member.Extent.Text)" -match $safeStatics) { continue }
    if (-not (Test-SafeType $type)) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET type: $type" $t.Extent.StartLineNumber
    }
}
# "-as 'adsi'" makes the same object as [adsi], but the type is only text.
foreach ($b in $seen.TypeTests) {
    if ($b.Right -is [System.Management.Automation.Language.TypeExpressionAst]) { continue }
    $type = if ($b.Right -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $b.Right.Value } else { $b.Right.Extent.Text }
    if (-not ($b.Right -is [System.Management.Automation.Language.StringConstantExpressionAst] -and (Test-SafeType $type))) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET type: $type" $b.Extent.StartLineNumber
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
# A module manifest has no commands, but it can name files that run as soon as someone imports the module. PowerShell
# checks the signature on a script, but never on a program.
if ([IO.Path]::GetExtension($Path) -eq '.psd1') {
    $table = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $false)
    foreach ($pair in $table.KeyValuePairs) {
        $key = if ($pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $pair.Item1.Value } else { '' }
        if ($key -notmatch '^(?i)(RootModule|ModuleToProcess|NestedModules|RequiredModules|RequiredAssemblies|ScriptsToProcess)$') { continue }
        foreach ($text in $pair.Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
            if (-not $text.Value) { continue }
            # The usual case: a script module beside the manifest, which needs a signature of its own.
            if ($key -match '^(?i)(RootModule|ModuleToProcess|NestedModules)$' -and $text.Value -match '^(\.[\\/])?[\w .-]+\.psm1$') { continue }
            Add-Finding 'loads-code' 'medium' "Importing this module also loads $($text.Value) ($key)" $text.Extent.StartLineNumber
        }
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
    @('dynamic-code', 'medium', '(?i)\b(get_)?(InvokeProvider|InvokeCommand|SessionState|SessionStateProxy|ExecutionContext|PSDefaultParameterValues)\b|\bExpandP\w*\s+["'']?ScriptBlock\b', "Mentions PowerShell's own controls, which can change files or run other code"),
    @('dynamic-code', 'medium', '`(e|u\{)', 'Uses a backtick code that Windows PowerShell reads as something else'),
    @('drive-variable', 'medium', '(?i)\s-(ov|ev|wv|iv|pv|(Out|Error|Warning|Information|Pipeline)V\w*)[:\s]+["''(]*\+?(?!(global|script|local|private):\w+\b(?!:))[^\s;|)]*[:\\$(]', 'Saves output to something other than an ordinary variable'),
    @('log-tamper', 'high', '(?i)(wevtutil(\.exe)?\s+[''"]?(cl|clear-log)[''"]?\b|Clear-EventLog|Remove-EventLog)', 'Clears or removes event logs')
)
foreach ($t in $seen.Paths) {
    # A full address or one worked out at run time could be outside your network. A plain name, such as \\files, can't be.
    if ($t.Value -match '(^|::)\\\\(([\w-]+(\.[\w-]+)+(@[^\\]*)?|[^\\]*\$[^\\]*)\\)') { Add-Finding 'network-command' 'medium' "Reaches another computer: $($t.Value)" $t.Extent.StartLineNumber }
}
foreach ($p in $patterns) {
    $m = [regex]::Match($(if ($p[2][0] -eq '`') { $body } else { $scanBody }), $p[2])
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
