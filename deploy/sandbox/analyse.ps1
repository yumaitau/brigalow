# Static review using PowerShell's own parser. The sample is parsed, never executed, here.
# The sandbox is Linux, so a Windows-only effect can look harmless when run. Automatic signing is
# therefore an allowlist: anything not known to only read, calculate or print goes to a person.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$tokens = $null; $problems = $null
# A formatting file is XML with code in it. The rules read a script made of only that code. $from says which line of the
# file each line of the script came from.
$formatting = [IO.Path]::GetExtension($Path) -eq '.ps1xml'
$from = [System.Collections.Generic.List[int]]::new()
$early = [System.Collections.Generic.List[object]]::new()
if ($formatting) {
    # Decoded the way Brigalow and PowerShell do it: by the marker at the front. What the XML says about its own encoding
    # doesn't count, or it could make this read something other than what runs.
    $reader = [IO.StreamReader]::new($Path, [Text.UTF8Encoding]::new($false), $true)
    try { $whole = $reader.ReadToEnd() } finally { $reader.Dispose() }
    # The same signature would do for a script with the same text, and PowerShell 7 can read some of these files as one. If
    # it can, the rules read the whole file that way too. Tags look like commands called "<", which don't exist.
    $asScript = $null; $ignored = $null; $outside = @()
    [void][System.Management.Automation.Language.Parser]::ParseInput($whole, [ref]$ignored, [ref]$asScript)
    if (-not $asScript.Count) {
        $copy = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString() + '.ps1')
        [IO.File]::WriteAllText($copy, $whole, [Text.UTF8Encoding]::new($true))
        # In a process of its own, because this script can't define its classes twice in one.
        try { $outside = @((& ([Environment]::ProcessPath) -NoLogo -NoProfile -NonInteractive -File $PSCommandPath $copy | ConvertFrom-Json).findings | Where-Object { $_.severity -in 'high', 'medium' -and $_.rule -ne 'not-plain' -and $_.detail -notlike 'Runs <*' }) } finally { [IO.File]::Delete($copy) }
    }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = 'Prohibit'
    $settings.XmlResolver = $null
    $made = [Text.StringBuilder]::new()
    $xml = [Xml.XmlReader]::Create([IO.StringReader]::new($whole), $settings)
    # Every element that's open, and the ones that hold code or a name, with their text so far and the line each line of it
    # is on. PowerShell joins the text in an element, whatever else is in there with it.
    $open = [System.Collections.Generic.Stack[string]]::new()
    $holding = [System.Collections.Generic.Stack[object]]::new()
    try {
        while ($xml.Read()) {
            if ($xml.NodeType -eq 'Element') {
                if ($xml.IsEmptyElement) { continue }
                $open.Push($xml.LocalName)
                if ($xml.LocalName -match '^(ScriptBlock|GetScriptBlock|SetScriptBlock|Script|TypeName|MethodName)$') {
                    $holding.Push(@{ Depth = $open.Count; Text = [Text.StringBuilder]::new(); Lines = [System.Collections.Generic.List[int]]::new() })
                }
            } elseif ($holding.Count -and $xml.NodeType -in 'Text', 'CDATA', 'Whitespace', 'SignificantWhitespace') {
                $breaks = $xml.Value.Split("`n").Count - 1
                foreach ($one in $holding) {
                    if (-not $one.Lines.Count) { $one.Lines.Add($xml.LineNumber) }
                    for ($n = 1; $n -le $breaks; $n++) { $one.Lines.Add($xml.LineNumber + $n) }
                    [void]$one.Text.Append($xml.Value)
                }
            } elseif ($xml.NodeType -eq 'EndElement') {
                $name = $open.Pop()
                if (-not $holding.Count -or $holding.Peek().Depth -ne $open.Count + 1) { continue }
                $done = $holding.Pop(); $text = "$($done.Text)"
                if (-not $text.Trim()) { continue }
                if ($name -notmatch 'Script') {
                    if (@($open) -match '^(CodeProperty|CodeMethod|GetCodeReference|SetCodeReference|TypeConverter|TypeAdapter)$') { $early.Add(@('loads-code', 'medium', "Uses compiled code, which this check can't read: $($text.Trim())", $done.Lines[0])) }
                    continue
                }
                # Each piece has to make sense alone. Otherwise one could close its own brackets, or hide the next.
                $alone = $null
                [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$ignored, [ref]$alone)
                if ($alone.Count) {
                    $at = [Math]::Min($alone[0].Extent.StartLineNumber, $done.Lines.Count) - 1
                    $early.Add(@('syntax-error', 'high', "PowerShell can't read this line: $($alone[0].Message)", $done.Lines[$at]))
                    continue
                }
                # On lines of its own, because a comment or --% takes the rest of the line with it.
                [void]$made.Append("`$null = {`n").Append($text).Append("`n}`n")
                $from.Add($done.Lines[0]); $from.AddRange($done.Lines); $from.Add($done.Lines[-1])
            }
        }
    } catch {
        $early.Add(@('syntax-error', 'high', "PowerShell can't read this file: $($_.Exception.GetBaseException().Message)", 1))
    } finally { $xml.Dispose() }
    $Path = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString() + '.ps1')
    [IO.File]::WriteAllText($Path, "$made", [Text.UTF8Encoding]::new($true))
}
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
    $Texts = [System.Collections.Generic.List[object]]::new()
    $SetsVariable = [System.Collections.Generic.List[object]]::new()
    # What each variable is ever set to, to tell a script's own data from a file or a program it looked up.
    $Values = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    # Whether anything can run before a function is defined, or somewhere that doesn't have it.
    [bool]$OutOfOrder = $false
    # The same, for following a path back to where it starts. Text from outside the script is $null.
    $Sources = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    # Where each variable is used, the names of the script's own functions, and anything outside plain PowerShell.
    $Uses = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    $Functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $Bodies = [System.Collections.Generic.List[object]]::new()
    # Variables that turn whatever they're given into something other than text, such as a list or a file.
    $Typed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $Odd = [System.Collections.Generic.List[object]]::new()
    $Lasting = [System.Collections.Generic.List[object]]::new()
    $Defaults = [System.Collections.Generic.List[object]]::new()
    [string]$Own = ''
    [void] Strange($node, [string]$what) { $this.Odd.Add(@{ node = $node; what = $what }) }
    [void] Named([System.Management.Automation.Language.VariableExpressionAst]$node) {
        $name = $node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
        if ($name -match $this.Own -and $name -ne 'null') { $this.Strange($node, "sets PowerShell's own variable $($node.Extent.Text)") }
    }
    # Changing part of what a variable holds.
    [void] Part($node, $value) {
        while ($node -is [System.Management.Automation.Language.IndexExpressionAst] -or $node -is [System.Management.Automation.Language.MemberExpressionAst]) { $node = if ($node -is [System.Management.Automation.Language.IndexExpressionAst]) { $node.Target } else { $node.Expression } }
        if ($node -is [System.Management.Automation.Language.VariableExpressionAst]) { $this.From($node.VariablePath.UserPath, $value) }
    }
    [void] From([string]$name, $value) {
        $name = $name -replace '^(?i)(global|local|script|private):', ''
        if (-not $this.Sources.ContainsKey($name)) { $this.Sources[$name] = [System.Collections.Generic.List[object]]::new() }
        $this.Sources[$name].Add($value)
    }
    [void] Note([string]$name, $value) {
        $name = $name -replace '^(?i)(global|local|script|private):', ''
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
    [System.Management.Automation.Language.AstVisitAction] VisitInvokeMemberExpression([System.Management.Automation.Language.InvokeMemberExpressionAst]$a) {
        $this.Calls.Add($a)
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitConvertExpression([System.Management.Automation.Language.ConvertExpressionAst]$a) { $this.Converts.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTypeConstraint([System.Management.Automation.Language.TypeConstraintAst]$a) { $this.Constraints.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTypeExpression([System.Management.Automation.Language.TypeExpressionAst]$a) { $this.Types.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitAttribute([System.Management.Automation.Language.AttributeAst]$a) { $this.Attributes.Add($a); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitAssignmentStatement([System.Management.Automation.Language.AssignmentStatementAst]$a) {
        $this.CheckAssignTarget($a.Left)
        $to = $a.Left; $turned = $false
        while ($to -is [System.Management.Automation.Language.AttributedExpressionAst]) { if ($to -is [System.Management.Automation.Language.ConvertExpressionAst] -and $to.Type.TypeName.FullName -notmatch '^(System\.)?string$') { $turned = $true }; $to = $to.Child }
        if ($turned -and $to -is [System.Management.Automation.Language.VariableExpressionAst]) { [void]$this.Typed.Add(($to.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', '')) }
        if ($to -is [System.Management.Automation.Language.VariableExpressionAst]) {
            $this.Named($to)
            $this.Note($to.VariablePath.UserPath, $a.Right)
            $this.From($to.VariablePath.UserPath, $(if ($a.Operator -eq [System.Management.Automation.Language.TokenKind]::Equals) { $a.Right } else { $a }))
        } elseif ($to -is [System.Management.Automation.Language.IndexExpressionAst] -or $to -is [System.Management.Automation.Language.MemberExpressionAst]) { $this.Part($to, $a) }
        elseif ($to -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            foreach ($each in $to.Elements) {
                $one = $each
                while ($one -is [System.Management.Automation.Language.AttributedExpressionAst]) { $one = $one.Child }
                if ($one -is [System.Management.Automation.Language.VariableExpressionAst]) { $this.Named($one); $this.Note($one.VariablePath.UserPath, $null); $this.From($one.VariablePath.UserPath, $a) }
                else { $this.Part($one, $a); if ($one -isnot [System.Management.Automation.Language.IndexExpressionAst] -and $one -isnot [System.Management.Automation.Language.MemberExpressionAst]) { $this.Strange($a, 'sets a variable in an unusual way') } }
            }
        } else { $this.Strange($a, 'sets a variable in an unusual way') }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitForEachStatement([System.Management.Automation.Language.ForEachStatementAst]$a) { $this.CheckAssignTarget($a.Variable); $this.Named($a.Variable); $this.Note($a.Variable.VariablePath.UserPath, $null); $this.From($a.Variable.VariablePath.UserPath, $a.Condition); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitParameter([System.Management.Automation.Language.ParameterAst]$a) {
        $this.CheckAssignTarget($a.Name); $this.Named($a.Name); $this.Note($a.Name.VariablePath.UserPath, $null); $this.From($a.Name.VariablePath.UserPath, $a)
        if ($a.DefaultValue) { $this.Defaults.Add($a) }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitVariableExpression([System.Management.Automation.Language.VariableExpressionAst]$a) {
        $name = $a.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
        if (-not $this.Uses.ContainsKey($name)) { $this.Uses[$name] = [System.Collections.Generic.List[object]]::new() }
        $this.Uses[$name].Add($a)
        # These are still there after the script ends, and PowerShell obeys some of them.
        if ($a.VariablePath.IsGlobal -or $a.VariablePath.UserPath -match '^(?i)variable:') { $this.Lasting.Add($a) }
        if ($a.VariablePath.IsDriveQualified) { $this.Drives.Add($a) }
        elseif (($a.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', '') -in 'ExecutionContext', 'PSDefaultParameterValues') { $this.SpecialVars.Add($a) }
        elseif ($a.VariablePath.UserPath -eq 'PSCmdlet') {
            $by = $a.Parent
            if (-not ($by -is [System.Management.Automation.Language.MemberExpressionAst] -and $by.Expression -eq $a -and $by.Member.Extent.Text -match '^(ParameterSetName|ShouldProcess|ShouldContinue|ThrowTerminatingError|WriteVerbose|WriteWarning|WriteDebug|WriteError|WriteObject)$')) { $this.Strange($a, "uses PowerShell's internals through `$PSCmdlet") }
        }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitParamBlock([System.Management.Automation.Language.ParamBlockAst]$a) {
        foreach ($one in $a.Attributes) { if ($one.TypeName.FullName -notmatch '^(?i)(CmdletBinding|OutputType)(Attribute)?$') { $this.Strange($one, "gives a function another name or purpose with $($one.Extent.Text)") } }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitFunctionDefinition([System.Management.Automation.Language.FunctionDefinitionAst]$a) {
        [void]$this.Functions.Add($a.Name); $this.Bodies.Add($a)
        if ($a.IsWorkflow -or $a.Name -match '[:\\/]') { $this.Strange($a, "defines $($a.Name) in an unusual way") }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitScriptBlock([System.Management.Automation.Language.ScriptBlockAst]$a) { if ($null -ne $a.DynamicParamBlock) { $this.Strange($a.DynamicParamBlock, 'works out its options as it runs') }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitSwitchStatement([System.Management.Automation.Language.SwitchStatementAst]$a) { if ($a.Flags.HasFlag([System.Management.Automation.Language.SwitchFlags]::File)) { $this.Strange($a, 'reads a file with switch') }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTypeDefinition([System.Management.Automation.Language.TypeDefinitionAst]$a) { $this.Strange($a, "defines its own type, $($a.Name)"); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitDataStatement([System.Management.Automation.Language.DataStatementAst]$a) { $this.Strange($a, 'has a data section'); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitUsingExpression([System.Management.Automation.Language.UsingExpressionAst]$a) { $this.Strange($a, "uses $($a.Extent.Text) in another thread"); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitConfigurationDefinition([System.Management.Automation.Language.ConfigurationDefinitionAst]$a) { $this.Strange($a, 'sets up computers with a configuration'); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitDynamicKeywordStatement([System.Management.Automation.Language.DynamicKeywordStatementAst]$a) { $this.Strange($a, 'uses a word that a module can define'); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitBlockStatement([System.Management.Automation.Language.BlockStatementAst]$a) { $this.Strange($a, "runs a $($a.Kind.Text) block"); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitTrap([System.Management.Automation.Language.TrapStatementAst]$a) { $this.OutOfOrder = $true; $this.Strange($a, 'has a trap'); return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitPipeline([System.Management.Automation.Language.PipelineAst]$a) { if ($a.Background) { $this.OutOfOrder = $true }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitPipelineChain([System.Management.Automation.Language.PipelineChainAst]$a) { if ($a.Background) { $this.OutOfOrder = $true }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitCommandParameter([System.Management.Automation.Language.CommandParameterAst]$a) {
        if ($a.ParameterName -match '^(?i)para') { $this.OutOfOrder = $true }
        if ($a.ParameterName -match '^(?i)(ov|ev|wv|iv|pv|pi\w*|(out|error|warning|information)v\w*)$') { $this.SetsVariable.Add($a) }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitStringConstantExpression([System.Management.Automation.Language.StringConstantExpressionAst]$a) {
        if ($a.StringConstantType -eq 'BareWord' -and $a.Extent.Text -cne $a.Value) { $this.Strange($a, "hides a name inside quotes: $($a.Extent.Text)") }
        if ($a.Value -match '^(?i)(InvokeProvider|InvokeCommand|SessionState|SessionStateProxy|LanguageMode|Runspace|ScriptBlock|ResolvedCommand|PSTypeName)$' -and $a.Parent -isnot [System.Management.Automation.Language.MemberExpressionAst]) { $this.Strange($a, "names PowerShell's own controls: $($a.Value)") }
        if ($a.Value -match '[\\/:]') { $this.Texts.Add($a) }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitExpandableStringExpression([System.Management.Automation.Language.ExpandableStringExpressionAst]$a) { if ($a.Value -match '[\\/:]') { $this.Texts.Add($a) }; return 'Continue' }
    [System.Management.Automation.Language.AstVisitAction] VisitMemberExpression([System.Management.Automation.Language.MemberExpressionAst]$a) {
        if ($a.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $a.Member.Value -in 'InvokeProvider', 'InvokeCommand', 'SessionState', 'LanguageMode', 'Runspace', 'SessionStateProxy', 'ScriptBlock', 'PSObject', 'ResolvedCommand') {
            $this.SpecialMembers.Add($a)
        }
        if ($a.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { $this.DynamicMembers.Add($a) }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitUnaryExpression([System.Management.Automation.Language.UnaryExpressionAst]$a) {
        if ($a.TokenKind -match 'PlusPlus|MinusMinus') {
            $this.CheckAssignTarget($a.Child)
            if ($a.Child -is [System.Management.Automation.Language.VariableExpressionAst]) { $this.Named($a.Child) } else { $this.Part($a.Child, $a) }
        }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitBinaryExpression([System.Management.Automation.Language.BinaryExpressionAst]$a) {
        if ($a.Operator -in [System.Management.Automation.Language.TokenKind]::As, [System.Management.Automation.Language.TokenKind]::Is, [System.Management.Automation.Language.TokenKind]::IsNot) { $this.TypeTests.Add($a) }
        return 'Continue'
    }
    [System.Management.Automation.Language.AstVisitAction] VisitFileRedirection([System.Management.Automation.Language.FileRedirectionAst]$a) { $this.Redirections.Add($a); return 'Continue' }
}
$seen = [Collector]::new()
# Variables that PowerShell itself fills in or obeys. A script that sets one isn't a plain script.
$ownVariables = '^(?i)(_|PSItem|this|args|input|Matches|foreach|switch|PSCmdlet|PSBoundParameters|ExecutionContext|Error|Host|HOME|PROFILE|PSHOME|PWD|PID|ShellId|StackTrace|PSScriptRoot|PSCommandPath|MyInvocation|PSVersionTable|PSCulture|PSUICulture|NestedPromptLevel|ConsoleFileName|true|false|null|OFS|PSDefaultParameterValues|EnabledExperimentalFeatures|PSSenderInfo|LASTEXITCODE|\?|\^|\$)$'
$seen.Own = $ownVariables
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
function Add-Finding($Rule, $Severity, $Detail, $Line, [switch]$Placed) {
    if ($Detail.Length -gt 300) { $Detail = $Detail.Substring(0, 300) + '...' }
    $key = "$Rule|$Detail"
    if ($formatting -and -not $Placed) { $Line = if ($Line -ge 1 -and $Line -le $from.Count) { $from[$Line - 1] } }
    if ($findings.Contains($key)) { $findings[$key].times++ }
    else { $findings[$key] = @{ rule = $Rule; severity = $Severity; detail = $Detail; line = $Line; times = 1 } }
}
# A command can go over several lines.
function Get-OneLine([string]$Text) { ($Text -replace '\s*`?\r?\n\s*', ' ').Trim() }
# What a command was given for one of its parameters, or as the first thing without a name.
$switches = '^(?i)(Wait|NoNewWindow|PassThru|UseNewEnvironment|LoadUserProfile|WhatIf|Confirm|Verbose|Debug)$'
function Get-Given($Command, [string]$Parameter, [switch]$First) {
    $elems = @($Command.CommandElements | Select-Object -Skip 1)
    for ($i = 0; $i -lt $elems.Count; $i++) {
        if ($elems[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $elems[$i].ParameterName -match $Parameter) { return $elems[$i].Argument ?? $elems[$i + 1] }
    }
    if (-not $First) { return }
    for ($i = 0; $i -lt $elems.Count; $i++) {
        if ($elems[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) { return $elems[$i] }
        if (-not $elems[$i].Argument -and $elems[$i].ParameterName -notmatch $switches) { $i++ }
    }
}
# The script that another copy of PowerShell is told to run. Only its name is ever shown: what's after it can be a password.
function Add-Child([string]$Text, $Line) {
    $text = Get-OneLine $Text
    $start = 'Starts another copy of PowerShell'
    if ($text -match '(?i)(?:^|[\s''"`(,])[-/\u2013\u2014\u2015]f(?:i(?:l(?:e)?)?)?(?=[\s:''"`,])[\s:''"`,+]*(.+)$') {
        $rest = ($Matches[1] -split '\s[-/\u2013\u2014\u2015][A-Za-z]')[0]
        $file = if ($rest -match '(?i)^(.*?\.ps1)(?![\w.])') { $Matches[1] } elseif ($rest -match '^([^\s''"`,;)]+)') { $Matches[1] }
    } elseif ($text -match '(?i)([^\s''"`,;(]+\.ps1)(?![\w.])') { $file = $Matches[1] }
    if ($file) { Add-Finding 'child-powershell' 'medium' "${start}: $file" $Line }
    elseif ($text -match '\$(?!(true|false|null)\b)[\w{(]|(^|\s)@\w') { Add-Finding 'child-powershell' 'medium' "$start, with something that's worked out at run time" $Line }
    else { Add-Finding 'child-powershell' 'medium' "$start to run a command" $Line }
}
foreach ($one in $early) { Add-Finding $one[0] $one[1] $one[2] $one[3] -Placed }
foreach ($p in $problems | Select-Object -First 5) {
    # The usual cause after copying from a document. An editor shows it as a quote like any other.
    $curly = if ("$($ast.Extent.Text)".Split("`n")[$p.Extent.StartLineNumber - 1] -match '[\u2018-\u201F]') { ' It has a curly quote, such as Word makes, and PowerShell counts it as an ordinary one.' }
    Add-Finding 'syntax-error' 'high' "PowerShell can't read this line: $($p.Message)$curly" $p.Extent.StartLineNumber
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
# The only commands a script can use and still be signed without a person. Each one just reads, calculates or prints.
$allowed = [System.Collections.Generic.HashSet[string]]::new([string[]](@(
    'Compare-Object ConvertFrom-Csv ConvertFrom-Json ConvertFrom-StringData ConvertTo-Csv ConvertTo-Html ConvertTo-Json ConvertTo-SecureString ConvertTo-Xml'
    'Export-ModuleMember ForEach-Object Format-Custom Format-Hex Format-List Format-Table Format-Wide Get-Alias Get-ChildItem Get-Command Get-Content Get-Culture'
    'Get-Date Get-Error Get-ExecutionPolicy Get-ExperimentalFeature Get-FileHash Get-Help Get-History Get-Host Get-Item Get-ItemProperty Get-ItemPropertyValue'
    'Get-Location Get-Member Get-Module Get-Process Get-PSDrive Get-PSProvider Get-Random Get-SecureRandom Get-TimeZone Get-UICulture Get-Unique Get-Uptime'
    'Get-Variable Get-Verb Group-Object Import-Csv Join-Path Join-String Measure-Command Measure-Object New-TimeSpan New-Variable Out-Default Out-Host Out-Null'
    'Out-String Resolve-Path Select-Object Select-String Set-StrictMode Set-Variable Sort-Object Split-Path Start-Sleep Test-Path Where-Object Write-Debug'
    'Write-Error Write-Host Write-Information Write-Output Write-Progress Write-Verbose Write-Warning'
) -join ' ').Split(' '), [StringComparer]::OrdinalIgnoreCase)
# The ones where it also matters what they're given.
$careful = '^(ForEach-Object|Where-Object|ConvertTo-SecureString|(Set|New|Get)-Variable|Get-(Command|Module|Alias|Help|Process|ChildItem|Content|Item|ItemProperty|ItemPropertyValue|FileHash)|Format-Hex|Import-Csv|Select-(Object|String)|(Join|Split|Resolve|Test)-Path|(Compare|Group|Measure)-Object|Measure-Command)$'
# These sound as if they only read, but reach other computers or package sites, or read secrets.
$reaches = '^(Resolve-DnsName|Test-(Connection|NetConnection|WSMan)|Get-(Credential|WmiObject|CimInstance|Clipboard|WinEvent|EventLog|PSSession|Package.*|PSRepository|PSResource.*|Installed.*|CredsFrom.*)|Write-EventLog)$'
# Commands this computer doesn't have, but whose names say they only read. They're listed apart from ones that change things.
$sounds = '^(Get|Select|Where|Sort|Group|Measure|Format|Write|ConvertTo|ConvertFrom|Compare|Join|Split|Test|Resolve)-[A-Za-z]+$'
# Windows commands that only read, which this sandbox doesn't have, and the options that can't reach another computer, use
# another account or write a file. Brigalow sends these to a person unless the organisation has chosen to trust them. From
# Microsoft's reference pages for Windows Server 2025 and PowerShell 5.1, on 25 December 2026.
$windowsReads = @{
    'Get-ADComputer' = 'Filter Identity Properties ResultPageSize ResultSetSize SearchBase SearchScope'
    'Get-ADDefaultDomainPasswordPolicy' = ''
    'Get-ADDomain' = ''
    'Get-ADDomainController' = 'Filter'
    'Get-ADForest' = ''
    'Get-ADGroup' = 'Filter Identity Properties ResultPageSize ResultSetSize SearchBase SearchScope'
    'Get-ADGroupMember' = 'Identity Recursive'
    'Get-ADOrganizationalUnit' = 'Filter Identity Properties ResultPageSize ResultSetSize SearchBase SearchScope'
    'Get-ADPrincipalGroupMembership' = 'Identity'
    'Get-ADUser' = 'Filter Identity Properties ResultPageSize ResultSetSize SearchBase SearchScope'
    'Get-Acl' = 'Audit Exclude Filter Include LiteralPath Path'
    'Get-AuthenticodeSignature' = 'FilePath LiteralPath'
    'Get-ComputerInfo' = 'Property'
    'Get-Disk' = 'FriendlyName Number SerialNumber'
    'Get-DnsClientCache' = 'Entry Name Section Status Type'
    'Get-DnsClientServerAddress' = 'AddressFamily InterfaceAlias InterfaceIndex'
    'Get-HotFix' = 'Description Id'
    'Get-LocalGroup' = 'Name SID'
    'Get-LocalGroupMember' = 'Group Member Name SID'
    'Get-LocalUser' = 'Name SID'
    'Get-MpComputerStatus' = ''
    'Get-NetAdapter' = 'IncludeHidden InterfaceDescription InterfaceIndex Name Physical'
    'Get-NetFirewallProfile' = 'All Name'
    'Get-NetFirewallRule' = 'Action All Description Direction DisplayGroup DisplayName Enabled Group Name'
    'Get-NetIPAddress' = 'AddressFamily AddressState IPAddress InterfaceAlias InterfaceIndex PrefixLength Type'
    'Get-NetIPConfiguration' = 'All Detailed InterfaceAlias InterfaceIndex'
    'Get-NetRoute' = 'AddressFamily DestinationPrefix InterfaceAlias InterfaceIndex NextHop'
    'Get-NetTCPConnection' = 'LocalAddress LocalPort OwningProcess RemoteAddress RemotePort State'
    'Get-NetUDPEndpoint' = 'LocalAddress LocalPort OwningProcess'
    'Get-Partition' = 'DiskNumber DriveLetter PartitionNumber'
    'Get-PhysicalDisk' = 'FriendlyName HealthStatus Manufacturer Model SerialNumber'
    'Get-PnpDevice' = 'Class FriendlyName InstanceId PresentOnly Status'
    'Get-Printer' = 'Full Name'
    'Get-Service' = 'DependentServices DisplayName Exclude Include Name RequiredServices'
    'Get-SmbMapping' = ''
    'Get-SmbShare' = 'IncludeHidden Name Special'
    'Get-SmbShareAccess' = 'Name'
    'Get-Volume' = 'DriveLetter FileSystemLabel'
    'Get-WindowsFeature' = 'Name'
    'Search-ADAccount' = 'AccountDisabled AccountExpired AccountExpiring AccountInactive ComputersOnly DateTime LockedOut PasswordExpired PasswordNeverExpires ResultPageSize ResultSetSize SearchBase SearchScope TimeSpan UsersOnly'
}
# Options that don't take a value. Any other option does.
$readSwitches = 'Recursive', 'Audit', 'IncludeHidden', 'Physical', 'All', 'Detailed', 'PresentOnly', 'Full', 'DependentServices', 'RequiredServices', 'AccountDisabled', 'AccountExpired', 'AccountExpiring', 'AccountInactive', 'ComputersOnly', 'LockedOut', 'PasswordExpired', 'PasswordNeverExpires', 'UsersOnly'
# The one thing each can be given without saying which option it's for. The rest have to say.
$readFirst = @{
    'Get-ADComputer' = 'Identity'; 'Get-ADGroup' = 'Identity'; 'Get-ADGroupMember' = 'Identity'; 'Get-ADOrganizationalUnit' = 'Identity'; 'Get-ADPrincipalGroupMembership' = 'Identity'; 'Get-ADUser' = 'Identity'
    'Get-Acl' = 'Path'; 'Get-AuthenticodeSignature' = 'FilePath'; 'Get-HotFix' = 'Id'; 'Get-LocalGroup' = 'Name'; 'Get-LocalGroupMember' = 'Group'; 'Get-LocalUser' = 'Name'; 'Get-NetAdapter' = 'Name'
    'Get-Service' = 'Name'; 'Get-SmbShare' = 'Name'; 'Get-SmbShareAccess' = 'Name'; 'Get-Volume' = 'DriveLetter'; 'Get-WindowsFeature' = 'Name'
}
# Directory fields anyone in the organisation can usually see. Others can hold passwords, or let a script guess one.
$readFields = 'AccountExpirationDate accountExpires AccountLockoutTime badPasswordTime badPwdCount BadLogonCount CanonicalName City CN Company Country Created createTimeStamp DNSHostName Department Description DisplayName DistinguishedName Division EmailAddress EmployeeID EmployeeNumber Enabled Fax GivenName GroupCategory GroupScope HomeDirectory HomeDrive Initials IPv4Address IPv6Address isDeleted LastBadPasswordAttempt lastLogon LastLogonDate lastLogonTimestamp LockedOut lockoutTime logonCount LogonWorkstations mail Manager ManagedBy Member MemberOf Members MobilePhone Modified modifyTimeStamp Name ObjectClass ObjectGUID Office OfficePhone OperatingSystem OperatingSystemVersion Organization PasswordExpired PasswordLastSet PasswordNeverExpires PasswordNotRequired PostalCode PrimaryGroup ProfilePath ProtectedFromAccidentalDeletion pwdLastSet SamAccountName ScriptPath servicePrincipalName SID State StreetAddress Surname telephoneNumber Title userAccountControl UserPrincipalName whenChanged whenCreated' -split ' '
$windowsModules = 'ActiveDirectory', 'Defender', 'DnsClient', 'Microsoft.PowerShell.LocalAccounts', 'NetAdapter', 'NetSecurity', 'NetTCPIP', 'PnpDevice', 'PrintManagement', 'ServerManager', 'SmbShare', 'Storage'
$reads = [System.Collections.Generic.List[string]]::new()
# Directory searches written as a block. PowerShell passes them on as text and never runs them.
$searches = [System.Collections.Generic.List[object]]::new()
$safeLeafTypes = '^(System\.)?(void|object|switch|math|string|char|int|int16|int32|int64|short|long|sbyte|ushort|uint|uint16|uint32|uint64|ulong|single|float|bigint|Numerics\.BigInteger|double|decimal|bool|byte|datetime|datetimeoffset|timespan|guid|version|array|uri|regex|Text\.RegularExpressions\.Regex|convert|pscustomobject|psobject|ordered|hashtable|Management\.Automation\.PSObject|Collections\.(ArrayList|Hashtable|Specialized\.OrderedDictionary)|Text\.StringBuilder|IO\.(Path|FileInfo|DirectoryInfo)|ConsoleColor|DayOfWeek|StringComparison|ipaddress|Net\.IPAddress|cultureinfo|Globalization\.CultureInfo)$'
# Making one of these from a path on another computer reaches for it as soon as anyone asks if it's there.
$fileTypes = '(?i)\b(File|Directory)Info\b'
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
$safeStatics = '^(System\.)?(Environment::(MachineName|UserName|UserDomainName|OSVersion|NewLine|Is64Bit\w+|ProcessorCount|TickCount(64)?|Version|SystemDirectory|GetFolderPath|GetEnvironmentVariables?|GetLogicalDrives|ExpandEnvironmentVariables)|Console::(Write|WriteLine)|Text\.Encoding::(UTF8|ASCII|Unicode|BigEndianUnicode|UTF32|Default|Latin1|GetEncoding)|IO\.File::(Exists|ReadAllText|ReadAllLines|ReadLines|ReadAllBytes|GetAttributes|Get(Creation|LastWrite|LastAccess)Time(Utc)?)|IO\.Directory::(Exists|GetFiles|GetDirectories|EnumerateFiles|EnumerateDirectories))$'
# Whether a variable only ever holds data the script made itself. Changing a property of anything else could change a
# file, a certificate or a running program.
$ownData = '^(System\.)?(Management\.Automation\.)?(pscustomobject|psobject|ordered|hashtable|Collections\.Hashtable|Collections\.Specialized\.OrderedDictionary)$'
# --- Where a path leads -------------------------------------------------------------------------------------------
# A script can only be signed without a person if it's plain where each path starts: on this computer, or wherever whoever
# runs the script chose. Even reading a file on another one sends it your name and proof of your password.
# "Get-Starts" follows a value back and gives every way it can begin: the text it starts with, and what comes next. That's
# "none" if that's all of it, "given" if a whole path comes from outside the script, "made" if it's text the script works
# out in a way this can't follow, and "object" for anything else, whose fields could be anything. Whatever this doesn't
# know is an "object", and needs a person.
$setsByName = $seen.SetsVariable.Count -gt 0 -or [bool]($seen.Commands | Where-Object { $_.GetCommandName() -match '(^|[\\/])(Set-Variable|sv|set|New-Variable|nv)$' } | Select-Object -First 1)
# How much following it's done. A script that needs more than this isn't plain, whatever's in it.
$script:steps = 0; $most = 20000 + 20 * $seen.Commands.Count
$givenVariables = '^(PSScriptRoot|PSCommandPath|PWD|HOME|PROFILE|PSHOME)$'
$givenEnv = '^(TEMP|TMP|USERPROFILE|HOMEDRIVE|PUBLIC|ProgramFiles|ProgramFiles\(x86\)|ProgramW6432|CommonProgramFiles|ProgramData|ALLUSERSPROFILE|SystemRoot|windir|SystemDrive|APPDATA|LOCALAPPDATA|OneDrive|OneDriveCommercial)$'
$sureEnv = '^(TEMP|TMP|USERPROFILE|PUBLIC|ProgramFiles|CommonProgramFiles|ProgramData|ALLUSERSPROFILE|SystemRoot|windir|SystemDrive|APPDATA|LOCALAPPDATA)$'
$bitEnv = '^(USERNAME|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS|OS|SESSIONNAME)$'
$dateOnly = '^[yMdHhmsft\-_. ]+$'
# Stands for a number, a date, a file's name and so on: something short, with no slash or colon in it.
$bit = [string][char]0xE000
# "Sure" means it can't turn out to be empty.
function New-Start([string]$Text, [string]$Rest, [string]$Tail, [bool]$Sure) { return [pscustomobject]@{ text = $Text; rest = $Rest; tail = $Tail; sure = $Sure } }
function Join-Starts($Before, $After) {
    $all = foreach ($b in $Before) {
        if ($b.rest -in 'made', 'object') { New-Start $b.text 'made'; continue }
        foreach ($a in $After) {
            $rest = if ($a.rest -eq 'object') { 'made' } else { $a.rest }
            # The name of one of this computer's drives.
            if ($b.tail -eq 'drive') { New-Start '' $(if ($a.rest -eq 'none' -and $a.text -match '^:?([\\/].*)?$') { 'given' } else { 'made' }); continue }
            if ($b.rest -eq 'none') { New-Start ($b.text + $a.text) $rest $a.tail; continue }
            # After a whole path, more of its last part or something below it. "\\server" could come in, though, and turn
            # into another name.
            $tail = $b.tail + $a.text
            if ($tail -match '^[^\\/]*[.@:][^\\/]*[\\/]') { New-Start '' 'made' } else { New-Start $b.text 'given' $(if ($rest -eq 'none') { $tail } else { $tail + $bit }) $b.sure }
            # It could also be empty, and then whatever's next is where it starts.
            if ($b.sure) { continue }
            New-Start ($b.text + $a.text) $rest $a.tail
        }
    }
    if (@($all).Count -gt 64 -or -not @($all).Count) { return New-Start '' 'made' }
    return $all
}
function Get-CommandNamed($Command) {
    $raw = $Command.GetCommandName()
    if ($raw -and $aliases.ContainsKey($raw)) { return $aliases[$raw] }
    return $raw
}
# A command's options and what each is given, with a table of options (@options) opened up. Nothing if any can't be read.
function Get-Options($Command) {
    $parts = $Command.CommandElements; $loose = $false
    $info = Get-Info (Get-CommandNamed $Command)
    $out = [System.Collections.Generic.List[object]]::new()
    for ($i = 1; $i -lt $parts.Count; $i++) {
        $part = $parts[$i]
        if ($part -is [System.Management.Automation.Language.CommandParameterAst]) {
            $option = if ($info) { $info.names[$part.ParameterName] }
            if (-not $option) { return $null }
            $value = $part.Argument
            if ($null -eq $value -and -not $info.switches.Contains($option)) { $i++; if ($i -ge $parts.Count) { return $null }; $value = $parts[$i] }
            $out.Add(@{ name = $option; value = $value })
        } elseif ($part -is [System.Management.Automation.Language.VariableExpressionAst] -and $part.Splatted) {
            $table = Find-Table $part.VariablePath.UserPath
            if (-not $info -or $null -eq $table) { return $null }
            foreach ($pair in $table.KeyValuePairs) {
                $option = if ($pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $info.names[$pair.Item1.Value] }
                if (-not $option) { return $null }
                $out.Add(@{ name = $option; value = $pair.Item2 })
            }
        } else { $loose = $true; $out.Add(@{ name = ''; value = $part }) }
    }
    if (-not $loose) { return , $out }
    # Give the rest their names, in order.
    $named = foreach ($o in $out) { if ($o.name) { $o.name } }
    $free = @(if ($info) { foreach ($n in $info.order) { if ($n -notin $named) { $n } } }); $at = 0
    foreach ($o in $out) { if (-not $o.name) { $o.name = if ($at -lt $free.Count) { $free[$at] } else { '?' }; $at++ } }
    return , $out
}
$infos = @{}
function Get-Info($Name) {
    if (-not $Name) { return }
    if (-not $infos.ContainsKey($Name)) {
        $infos[$Name] = $null
        $found = if ($allowed.Contains($Name)) { Get-Command $Name -CommandType Cmdlet -ErrorAction Ignore }
        if ($found) {
            $names = @{}; $switches = [System.Collections.Generic.HashSet[string]]::new()
            # Windows has these for certificates.
            if ($Name -eq 'Get-ChildItem') { foreach ($n in 'DnsName', 'EKU', 'ExpiringInDays', 'CodeSigningCert', 'SSLServerAuthentication', 'DocumentEncryptionCert') { $names[$n] = $n; if ($n -match 'Cert$|Authentication$') { [void]$switches.Add($n) } } }
            foreach ($p in $found.Parameters.Values) { $names[$p.Name] = $p.Name; foreach ($a in $p.Aliases) { $names[$a] = $p.Name }; if ($p.SwitchParameter) { [void]$switches.Add($p.Name) } }
            $set = @($found.ParameterSets | Where-Object Name -eq 'AllCommandSet') + @($found.ParameterSets | Sort-Object IsDefault -Descending) | Select-Object -First 1
            $paths = @($found.Parameters.Values | Where-Object Name -match '^(Literal|File|PS)?Path$')
            $infos[$Name] = @{
                names = $names; switches = $switches
                order = @($set.Parameters | Where-Object Position -ge 0 | Sort-Object Position | ForEach-Object Name)
                takesPath = $paths.Count -and $Name -notin 'Join-Path', 'Split-Path'
                byValue = [bool]($paths.Attributes | Where-Object ValueFromPipeline)
            }
        }
    }
    return $infos[$Name]
}
# Whether a variable is only ever read, so what it was given at the start is still what's in it.
function Test-Untouched([string]$Name) {
    if ($setsByName) { return $false }
    foreach ($use in $seen.Uses[$Name]) {
        if ($use.Splatted) { continue }
        $by = $use.Parent
        while ($by -is [System.Management.Automation.Language.AttributedExpressionAst]) { $by = $by.Parent }
        if ($by -is [System.Management.Automation.Language.AssignmentStatementAst] -or ($by -is [System.Management.Automation.Language.ForEachStatementAst] -and $by.Variable -eq $use)) { continue }
        if ($by -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) { return $false }
        if (($by -is [System.Management.Automation.Language.MemberExpressionAst] -and $by.Expression -eq $use) -or ($by -is [System.Management.Automation.Language.IndexExpressionAst] -and $by.Target -eq $use)) { continue }
        if ($by -is [System.Management.Automation.Language.BinaryExpressionAst] -or $by -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { continue }
        if ($by -is [System.Management.Automation.Language.CommandAst] -and ($allowed.Contains([string](Get-CommandNamed $by)) -or $windowsReads.ContainsKey([string](Get-CommandNamed $by))) -and (Get-CommandNamed $by) -notmatch '^(Write-Output|Set-Variable|New-Variable)$') {
            # "Select-Object -InputObject $x" hands on the very same thing. As the names of some fields, it's only read.
            $at = $by.CommandElements.IndexOf($use)
            if ((Get-CommandNamed $by) -ne 'Select-Object' -or $at -eq 1 -or ($by.CommandElements[$at - 1] -is [System.Management.Automation.Language.CommandParameterAst] -and $by.CommandElements[$at - 1].ParameterName -eq 'Property')) { continue }
        }
        if ($by -is [System.Management.Automation.Language.CommandExpressionAst] -and ($by.Parent.Parent -is [System.Management.Automation.Language.ForEachStatementAst] -or $by.Parent.PipelineElements.Count -gt 1)) { continue }
        return $false
    }
    return $true
}
# The table a variable holds, if it's written out in the script, set once and never changed.
function Find-Table([string]$Name) {
    $Name = $Name -replace '^(?i)(global|local|script|private):', ''
    $from = $seen.Sources[$Name]
    if (-not $from -or $from.Count -ne 1 -or -not (Test-Untouched $Name)) { return $null }
    $at = $from[0]
    while ($at -and $at -isnot [System.Management.Automation.Language.HashtableAst]) {
        $at = switch ($at.GetType().Name) {
            'CommandExpressionAst' { $at.Expression }
            'ConvertExpressionAst' { if ($at.Type.TypeName.FullName -match '^(pscustomobject|ordered|hashtable)$') { $at.Child } }
            'PipelineAst' { if ($at.PipelineElements.Count -eq 1) { $at.PipelineElements[0] } }
        }
    }
    return $at
}
function Find-Field($Table, [string]$Field, [int]$Depth, $Chain) {
    $pair = @($Table.KeyValuePairs | Where-Object { $_.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.Item1.Value -eq $Field })
    if ($pair.Count -eq 1) { return Get-Starts $pair[0].Item2 $Depth $Chain }
    return New-Start '' 'object'
}
function Get-BlockStarts($Block, [int]$Depth, $Chain) {
    $said = @($Block.Statements | Where-Object { $_ -isnot [System.Management.Automation.Language.AssignmentStatementAst] -and -not ($_ -is [System.Management.Automation.Language.PipelineAst] -and $_.PipelineElements[-1] -is [System.Management.Automation.Language.CommandAst] -and $_.PipelineElements[-1].GetCommandName() -match '^(Write-(Host|Verbose|Warning|Information|Debug|Progress)|Out-Null)$') })
    if (-not $said.Count) { return New-Start '' 'none' }
    foreach ($one in $said) { Get-Starts $one $Depth $Chain }
}
function Get-Bound($Command, [string]$Names) {
    $options = Get-Options $Command
    if ($null -eq $options) { return $null }
    $hits = @($options | Where-Object { $_.name -match $Names })
    if ($hits.Count -eq 1) { return $hits[0].value }
}
# The folder something is in. Taking the last part off can leave nothing, or just a slash.
function Get-Above($Starts) {
    foreach ($s in $Starts) {
        if ($s.rest -eq 'given' -and -not $s.text) { New-Start '' 'given' }
        elseif ($s.rest -eq 'none' -and -not $s.text.Contains($bit)) {
            $text = $s.text.Replace('/', '\').TrimEnd('\'); $cut = $text.LastIndexOf('\')
            New-Start $(if ($cut -lt 0) { '' } else { $text.Substring(0, $cut + 1) }) 'none'
            if ($cut -gt 0) { New-Start $text.Substring(0, $cut) 'none' }
        } elseif ($s.text -match '^[A-Za-z]:[\\/]') { New-Start 'C:\' 'given' }
        else { New-Start '' 'made' }
    }
}
# The last part of a path: a name, unless the script wrote something else there.
function Get-Last($Starts, [bool]$Whole) {
    foreach ($s in $Starts) {
        $end = if ($s.rest -eq 'given' -and -not $s.text) { $s.tail } elseif ($s.rest -eq 'none') { $s.text } else { ':' }
        $end = $end.Replace('/', '\').TrimEnd('\'); $cut = $end.LastIndexOf('\')
        if ($cut -ge 0) { $end = $end.Substring($cut + 1) } elseif ($s.rest -eq 'given') { $end = $bit + $end }
        if ($end.Contains(':')) { New-Start '' 'made' } elseif ($Whole -and $s.rest -eq 'none') { New-Start $end 'none' } else { New-Start $bit 'none' }
    }
}
function Get-PipedStarts($Elements, [int]$Depth, $Chain) {
    $starts = @(New-Start '' 'object')
    foreach ($e in $Elements) {
        if ($e -is [System.Management.Automation.Language.CommandExpressionAst]) { $starts = @(Get-Starts $e.Expression $Depth $Chain); continue }
        $name = Get-CommandNamed $e
        $first = $e -eq $Elements[0]
        # A function in the script wins over a command with the same name, wherever it's defined.
        if ($name -and $seen.Functions.Contains($name)) {
            $body = @($seen.Bodies | Where-Object { $_.Name -eq $name })
            $starts = @(if ($first -and $body.Count -eq 1 -and $defined.ContainsKey($name) -and $body[0].Body.EndBlock -and $body[0].Body.EndBlock.Unnamed -and -not $body[0].Body.ProcessBlock -and -not $body[0].Body.BeginBlock -and "f:$name" -notin $Chain) { Get-BlockStarts $body[0].Body.EndBlock $Depth (@($Chain) + "f:$name") } else { New-Start '' 'object' })
            continue
        }
        if (-not $name) { $starts = @(New-Start '' 'object'); continue }
        $options = Get-Options $e
        if ($null -eq $options) { $starts = @(New-Start '' 'object'); continue }
        $starts = @(switch -Regex ($name) {
            '^(Where-Object|Sort-Object|Get-Unique)$' { if ($first) { New-Start '' 'object' } else { $starts }; break }
            '^Select-Object$' {
                $picks = @($options | Where-Object { $_.name -in 'Property', 'InputObject', 'ExcludeProperty' })
                $field = $options | Where-Object { $_.name -eq 'ExpandProperty' }
                if ($first -or $picks.Count) { New-Start '' 'object' }
                elseif ($field) { if ($field.value -is [System.Management.Automation.Language.StringConstantExpressionAst]) { Get-Field $starts $field.value.Value } else { New-Start '' 'object' } }
                else { $starts }
                break
            }
            '^ForEach-Object$' {
                if ($options.Count -eq 1 -and $options[0].value -is [System.Management.Automation.Language.StringConstantExpressionAst]) { Get-Field $starts $options[0].value.Value; break }
                if ($options.Count -eq 1 -and $options[0].value -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $options[0].value.ScriptBlock.EndBlock -and $options[0].value.ScriptBlock.EndBlock.Unnamed -and -not $options[0].value.ScriptBlock.ProcessBlock -and -not $options[0].value.ScriptBlock.BeginBlock) { Get-BlockStarts $options[0].value.ScriptBlock.EndBlock $Depth $Chain } else { New-Start '' 'object' }
                break
            }
            '^Write-Output$' { foreach ($o in $options) { if ($o.name -eq 'InputObject' -or $o.name -eq '?') { Get-Starts $o.value $Depth $Chain } else { New-Start '' 'object' } }; break }
            '^Join-Path$' {
                $path = Get-Bound $e '^Path$'; $child = Get-Bound $e '^ChildPath$'
                if ($path -and $child) { Join-Starts @(Join-Starts @(Get-Starts $path $Depth $Chain) (New-Start '\' 'none')) @(Get-Starts $child $Depth $Chain) } else { New-Start '' 'object' }
                break
            }
            '^Split-Path$' {
                $path = Get-Bound $e '^(Path|LiteralPath)$'; $how = @($options.name | Where-Object { $_ -notin 'Path', 'LiteralPath', 'Parent' })
                if (-not $path) { New-Start '' 'object' } elseif (-not $how.Count) { Get-Above @(Get-Starts $path $Depth $Chain) } elseif ($how.Count -eq 1 -and $how[0] -in 'Leaf', 'LeafBase', 'Extension') { Get-Last @(Get-Starts $path $Depth $Chain) ($how[0] -eq 'Leaf') } else { New-Start '' 'object' }
                break
            }
            # Each of these checks its own path, and gives back real files or folders.
            '^(Get-ChildItem|Get-Item|Resolve-Path|Get-Location)$' { New-Start '' 'given'; break }
            '^Get-PSDrive$' { if ($options | Where-Object { $_.name -eq 'PSProvider' -and $_.value -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.value.Value -eq 'FileSystem' }) { New-Start '' 'given' 'drive' } else { New-Start '' 'object' }; break }
            '^Get-Date$' {
                $plain = -not ($options | Where-Object { ($_.name -eq 'Format' -and -not ($_.value -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.value.Value -cmatch $dateOnly)) -or ($_.name -eq 'UFormat' -and -not ($_.value -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.value.Value -match '^(%[A-Za-z]|[-_. ])+$')) })
                if ($plain) { New-Start $bit 'none' } else { New-Start '' 'made' }; break
            }
            '^(Get-Process|Get-Uptime|Get-TimeZone|Get-Culture|Get-UICulture|New-TimeSpan|Measure-Object|Test-Path)$' { New-Start $bit 'none'; break }
            '^(Out-String|Join-String|Get-Content|ConvertTo-(Csv|Html|Json))$' { New-Start '' 'made'; break }
            # What's in a file, and anything else, could be whatever its owner likes.
            default { New-Start '' 'object' }
        })
    }
    return $starts
}
$shortFields = '^(Name|BaseName|Extension|PSChildName|ProcessName|Length|Count|Id|Date|Year|Month|Day|Hour|Minute|Second|Millisecond|Ticks|DayOfWeek|DayOfYear|(Total)?(Days|Hours|Minutes|Seconds)|(LastWrite|Creation|LastAccess)Time(Utc)?)$'
# Fields anyone can ask every item for by name. None of these is also the name of something that can be done.
$plainFields = '^(FullName|DirectoryName|Directory|Parent|Path|Value|Key|Version|Status|Line|Message|ToString|ToUpper|ToLower|Trim)$'
# A field of something: a file's own path, or a short piece of text.
function Get-Field($Base, [string]$Field) {
    foreach ($b in $Base) {
        if ($b.rest -eq 'none' -and -not $b.text) { New-Start '' 'none'; continue }
        if ($b.rest -eq 'none' -and $b.text -eq $bit) { New-Start $(if ($Field -match $shortFields) { $bit } else { '' }) $(if ($Field -match $shortFields) { 'none' } else { 'object' }); continue }
        if ($b.rest -ne 'given' -or $b.text) { New-Start '' 'object'; continue }
        if ($b.tail -eq 'drive') { if ($Field -match '^(Name|Root)$') { New-Start '' 'given' 'drive' } else { New-Start '' 'object' } }
        elseif ($Field -match '^(FullName|DirectoryName|Directory|Parent|PSPath|PSParentPath|Path|ProviderPath)$') { New-Start '' 'given' }
        elseif ($Field -match $shortFields) { New-Start $bit 'none' }
        else { New-Start '' 'object' }
    }
}
# A parameter that whoever runs the script has to fill in, or that has a value already.
function Test-Sure($Parameter) {
    return [bool]($Parameter.DefaultValue -or ($Parameter.StaticType -eq [string] -and $Parameter.Extent.Text -notmatch '(?i)AllowEmpty|AllowNull' -and ($Parameter.Attributes | Where-Object { $_ -is [System.Management.Automation.Language.AttributeAst] -and $_.TypeName.FullName -match '^(?i)Parameter$' -and ($_.NamedArguments | Where-Object { $_.ArgumentName -eq 'Mandatory' -and ($_.ExpressionOmitted -or $_.Argument.Extent.Text -eq '$true') }) })))
}
# What a function's parameter is given, everywhere the script calls it.
function Get-ArgumentStarts($Function, $Parameter, [int]$Depth, $Chain) {
    $all = @($Function.Parameters; $Function.Body.ParamBlock.Parameters) | Where-Object { $_ }
    $name = $Parameter.Name.VariablePath.UserPath
    if ($Parameter.Attributes | Where-Object { $_.Extent.Text -match '(?i)pipeline|remaining' }) { return New-Start '' 'object' }
    $calls = @($seen.Commands | Where-Object { $_.GetCommandName() -eq $Function.Name })
    # A function can say which parameter comes first. If it does, this leaves that to a person.
    $ordered = [bool](@($all.Attributes; $Function.Body.ParamBlock.Attributes) | Where-Object { $_ -is [System.Management.Automation.Language.AttributeAst] -and ($_.NamedArguments | Where-Object { $_.ArgumentName -match '^(Position|PositionalBinding|ParameterSetName)$' }) } | Select-Object -First 1)
    # Nothing here calls it, so whoever does is outside.
    if (-not $calls.Count) { return New-Start '' 'given' '' (Test-Sure $Parameter) }
    $isSwitch = @($all | Where-Object { $_.StaticType -eq [switch] } | ForEach-Object { $_.Name.VariablePath.UserPath })
    foreach ($call in $calls) {
        $named = @{}; $rest = [System.Collections.Generic.Queue[object]]::new(); $parts = @($call.CommandElements | Select-Object -Skip 1)
        for ($i = 0; $i -lt $parts.Count; $i++) {
            if ($parts[$i] -is [System.Management.Automation.Language.CommandParameterAst]) {
                $which = @($all | Where-Object { $_.Name.VariablePath.UserPath -eq $parts[$i].ParameterName } | ForEach-Object { $_.Name.VariablePath.UserPath })[0]
                if (-not $which) { return New-Start '' 'object' }
                $value = $parts[$i].Argument
                if ($null -eq $value -and $which -notin $isSwitch) { $i++; $value = if ($i -lt $parts.Count) { $parts[$i] } }
                $named[$which] = $value
            } elseif ($parts[$i] -is [System.Management.Automation.Language.VariableExpressionAst] -and $parts[$i].Splatted) { return New-Start '' 'object' }
            elseif ($ordered) { return New-Start '' 'object' }
            else { $rest.Enqueue($parts[$i]) }
        }
        foreach ($p in $all) { $n = $p.Name.VariablePath.UserPath; if (-not $named.ContainsKey($n) -and $n -notin $isSwitch -and $rest.Count) { $named[$n] = $rest.Dequeue() } }
        if ($named.ContainsKey($name)) { Get-Starts $named[$name] $Depth $Chain } elseif (-not $Parameter.DefaultValue) { New-Start '' 'none' }
    }
    if ($Parameter.DefaultValue) { Get-Starts $Parameter.DefaultValue $Depth $Chain }
}
function Get-VariableStarts($Node, [int]$Depth, $Chain) {
    $name = $Node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
    if ($Node.Splatted) { return New-Start '' 'object' }
    if ($Node.VariablePath.IsDriveQualified) {
        $field = $Node.VariablePath.UserPath.Substring($Node.VariablePath.DriveName.Length + 1)
        if ($Node.VariablePath.DriveName -ne 'env') { return New-Start '' 'object' }
        if ($field -match $givenEnv) { return New-Start '' 'given' '' ($field -match $sureEnv) }
        return New-Start $(if ($field -match $bitEnv) { $bit } else { '' }) $(if ($field -match $bitEnv) { 'none' } else { 'made' })
    }
    if ($name -in '_', 'PSItem') {
        # Whatever came down the pipeline to the block this is in.
        for ($up = $Node.Parent; $up; $up = $up.Parent) {
            if ($up -is [System.Management.Automation.Language.SwitchStatementAst] -or $up -is [System.Management.Automation.Language.CatchClauseAst] -or $up -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return New-Start '' 'object' }
            if ($up -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
            for ($command = $up.Parent; $command -and $command -isnot [System.Management.Automation.Language.CommandAst] -and $command -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst]; $command = $command.Parent) { }
            if ($command -isnot [System.Management.Automation.Language.CommandAst] -or $command.Parent -isnot [System.Management.Automation.Language.PipelineAst] -or (Get-CommandNamed $command) -notmatch '^(ForEach|Where|Select|Sort|Group|Measure)-Object$|^Format-(Table|List|Wide)$') { return New-Start '' 'object' }
            $before = @(foreach ($e in $command.Parent.PipelineElements) { if ($e -eq $command) { break }; $e })
            if (-not $before.Count) { return New-Start '' 'object' }
            return Get-PipedStarts $before $Depth $Chain
        }
        return New-Start '' 'object'
    }
    if ($name -match $givenVariables) { return New-Start '' 'given' '' ($name -match '^PS') }
    if ($name -eq 'PID') { return New-Start $bit 'none' }
    if ($name -match $ownVariables) { return New-Start '' 'object' }
    if ($setsByName) { return New-Start '' 'object' }
    if (-not $seen.Sources.ContainsKey($name)) { return New-Start '' 'none' }
    if ($name -in $Chain) { return New-Start '' 'object' }
    $chain2 = @($Chain) + $name
    foreach ($source in $seen.Sources[$name]) {
        if ($source -is [System.Management.Automation.Language.ParameterAst]) {
            $block = $source.Parent
            if ($block -is [System.Management.Automation.Language.FunctionDefinitionAst]) { Get-ArgumentStarts $block $source $Depth $chain2 }
            elseif ($null -eq $block.Parent.Parent) { New-Start '' 'given' '' (Test-Sure $source); if ($source.DefaultValue) { Get-Starts $source.DefaultValue $Depth $chain2 } }
            elseif ($block.Parent.Parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) { Get-ArgumentStarts $block.Parent.Parent $source $Depth $chain2 }
            else { New-Start '' 'object' }
        } elseif ($source -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            # "+=" leaves the start alone if there's a whole one there already, and what's added goes below it. Adding files
            # to an empty list is fine too.
            $added = @(if ($source.Operator -eq [System.Management.Automation.Language.TokenKind]::PlusEquals -and $source.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { Get-Starts $source.Right $Depth $chain2 })
            $already = @($seen.Sources[$name] | Where-Object { $_ -isnot [System.Management.Automation.Language.AssignmentStatementAst] } | ForEach-Object { if ($_ -is [System.Management.Automation.Language.ParameterAst]) { New-Start '' 'object' } else { Get-Starts $_ $Depth $chain2 } } | Where-Object { $_.rest -ne 'none' -or $_.text })
            if (-not $added.Count) { New-Start '' 'object' }
            elseif (-not $already.Count -and -not ($added | Where-Object { $_.rest -ne 'given' -or $_.text })) { New-Start '' 'given' }
            elseif ($already.Count -and -not ($already | Where-Object { $_.rest -ne 'none' -or $_.text -notmatch '^([A-Za-z]:|\\\\[A-Za-z][\w-]*|\.)\\.*[^\\/:]$' }) -and -not ($added | Where-Object { $_.text -notmatch '^[\\/][^\\/]' })) { New-Start 'C:\' 'given' }
            else { New-Start '' 'object' }
        } elseif ((Test-One $source 0) -or (Test-Untouched $name)) { Get-Starts $source $Depth $chain2 }
        else { Get-Starts $source $Depth $chain2 | ForEach-Object { if ($_.rest -eq 'none' -and $_.text -and $_.text -ne $bit) { New-Start '' 'object' } else { $_ } } }
    }
}
# Whether something is one piece of text, not a list. Adding to a list makes another item, which starts somewhere else.
function Test-One($Node, [int]$Depth) {
    if ($Depth -gt 12) { return $false }
    switch ($Node.GetType().Name) {
        { $_ -in 'StringConstantExpressionAst', 'ExpandableStringExpressionAst' } { return $true }
        'CommandExpressionAst' { return Test-One $Node.Expression ($Depth + 1) }
        'PipelineAst' { return $Node.PipelineElements.Count -eq 1 -and (Test-One $Node.PipelineElements[0] ($Depth + 1)) }
        'ParenExpressionAst' { return Test-One $Node.Pipeline ($Depth + 1) }
        'ConvertExpressionAst' { return $Node.Type.TypeName.FullName -match '^(System\.)?string$' }
        'BinaryExpressionAst' { return $Node.Operator -eq [System.Management.Automation.Language.TokenKind]::Format -or ($Node.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus -and (Test-One $Node.Left ($Depth + 1))) }
        'VariableExpressionAst' {
            $name = $Node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
            if ($Node.VariablePath.IsDriveQualified) { return $Node.VariablePath.DriveName -eq 'env' }
            if ($name -match '^PS(ScriptRoot|CommandPath|HOME)$|^HOME$') { return $true }
            if ($setsByName -or $name -match $ownVariables -or $seen.Typed.Contains($name) -or -not $seen.Sources.ContainsKey($name)) { return $false }
            foreach ($source in $seen.Sources[$name]) {
                if ($source -is [System.Management.Automation.Language.ParameterAst]) { if ($source.StaticType -ne [string]) { return $false } }
                elseif ($source -is [System.Management.Automation.Language.AssignmentStatementAst] -or -not (Test-One $source ($Depth + 1))) { return $false }
            }
            return $true
        }
    }
    return $false
}
function Get-Starts($Node, [int]$Depth, $Chain) {
    if (++$script:steps -gt $most) { return New-Start '' 'object' }
    $all = @(Read-Starts $Node $Depth $Chain)
    if (-not $all.Count -or $all.Count -gt 256) { return New-Start '' 'object' }
    return $all
}
function Read-Starts($Node, [int]$Depth, $Chain) {
    if ($null -eq $Node -or $Depth -gt 24) { return New-Start '' 'object' }
    $next = $Depth + 1
    switch ($Node.GetType().Name) {
        'StringConstantExpressionAst' { return New-Start $Node.Value 'none' }
        'ConstantExpressionAst' { return New-Start $bit 'none' }
        'CommandExpressionAst' { return Get-Starts $Node.Expression $next $Chain }
        'PipelineAst' { return Get-PipedStarts $Node.PipelineElements $next $Chain }
        'ParenExpressionAst' { return Get-Starts $Node.Pipeline $next $Chain }
        'ReturnStatementAst' { if ($Node.Pipeline) { return Get-Starts $Node.Pipeline $next $Chain } else { return New-Start '' 'none' } }
        'SubExpressionAst' { return Get-BlockStarts $Node.SubExpression $next $Chain }
        'ArrayExpressionAst' { return Get-BlockStarts $Node.SubExpression $next $Chain }
        'ArrayLiteralAst' { return $Node.Elements | ForEach-Object { Get-Starts $_ $next $Chain } }
        'TernaryExpressionAst' { Get-Starts $Node.IfTrue $next $Chain; Get-Starts $Node.IfFalse $next $Chain; return }
        'IfStatementAst' { foreach ($body in @($Node.Clauses | ForEach-Object { $_.Item2 }) + @($Node.ElseClause | Where-Object { $_ })) { Get-BlockStarts $body $next $Chain }; if (-not $Node.ElseClause) { New-Start '' 'none' }; return }
        'VariableExpressionAst' { return Get-VariableStarts $Node $next $Chain }
        'ConvertExpressionAst' {
            $type = $Node.Type.TypeName.FullName
            if ($type -match '^(System\.)?(string|IO\.(File|Directory)Info)(\[\])?$') { return Get-Starts $Node.Child $next $Chain }
            if ($type -match '^(System\.)?(int|int32|int64|long|double|decimal|bool|datetime|timespan|version|guid)$') { return New-Start $bit 'none' }
            return New-Start '' 'object'
        }
        'BinaryExpressionAst' {
            if ($Node.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus) {
                $right = @(Get-Starts $Node.Right $next $Chain)
                Join-Starts @(Get-Starts $Node.Left $next $Chain) $right
                if (-not (Test-One $Node.Left 0)) { $right }
                return
            }
            if ($Node.Operator -eq [System.Management.Automation.Language.TokenKind]::QuestionQuestion) { Get-Starts $Node.Left $next $Chain; Get-Starts $Node.Right $next $Chain; return }
            if ($Node.Operator -eq [System.Management.Automation.Language.TokenKind]::Format -and $Node.Left -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $Node.Left.Value -notmatch '\{\{|\}\}') {
                $right = $Node.Right; while ($right -is [System.Management.Automation.Language.ParenExpressionAst] -and $right.Pipeline.PipelineElements.Count -eq 1 -and $right.Pipeline.PipelineElements[0].Expression -is [System.Management.Automation.Language.ArrayLiteralAst]) { $right = $right.Pipeline.PipelineElements[0].Expression }
                $values = @(if ($right -is [System.Management.Automation.Language.ArrayLiteralAst]) { $right.Elements } else { $right })
                $all = @(New-Start '' 'none')
                foreach ($piece in [regex]::Split($Node.Left.Value, '(\{\d+[^}]*\})')) {
                    $value = if ($piece -match '^\{(\d+)(?::([yMdHhmsft\-_. ]+|[DNFPXdnfpx]\d*))?\}$') {
                        $which = [int]$Matches[1]; $shaped = [bool]$Matches[2]
                        if ($which -ge $values.Count) { New-Start '' 'made' } elseif ($shaped) { New-Start $bit 'none' } else { Get-Starts $values[$which] $next $Chain }
                    } elseif ($piece -match '^\{') { New-Start '' 'made' } else { New-Start $piece 'none' }
                    $all = @(Join-Starts $all @($value))
                }
                return $all
            }
            if ($Node.Operator -eq [System.Management.Automation.Language.TokenKind]::Format) {
                foreach ($s in @(Get-Starts $Node.Left $next $Chain)) {
                    $gap = $s.text.IndexOf('{')
                    if ($gap -ge 0) { New-Start $s.text.Substring(0, $gap) 'made' }
                    elseif ($s.rest -eq 'given') { $gap = $s.tail.IndexOf('{'); if ($gap -ge 0) { Join-Starts (New-Start $s.text 'given' $s.tail.Substring(0, $gap) $s.sure) (New-Start '' 'made') } else { $s } }
                    else { $s }
                }
                return
            }
            if ($Node.Operator.ToString() -in 'Ireplace', 'Creplace') {
                $swap = @(if ($Node.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) { $Node.Right.Elements } else { $Node.Right })
                foreach ($s in @(Get-Starts $Node.Left $next $Chain)) {
                    if ($s.rest -ne 'none' -or $s.text.Contains($bit) -or ($swap | Where-Object { $_ -isnot [System.Management.Automation.Language.StringConstantExpressionAst] }) -or $swap.Count -gt 2) { New-Start '' 'made'; continue }
                    try { New-Start ([regex]::Replace($s.text, $swap[0].Value, [string]$(if ($swap.Count -eq 2) { $swap[1].Value }), $(if ($Node.Operator.ToString() -eq 'Ireplace') { 'IgnoreCase' } else { 'None' }), [timespan]::FromSeconds(1))) 'none' } catch { New-Start '' 'made' }
                }
                return
            }
            return New-Start '' $(if ($Node.Operator.ToString() -match 'join|replace') { 'made' } else { 'object' })
        }
        'ExpandableStringExpressionAst' {
            if ($Node.StringConstantType -eq 'BareWord' -and $Node.Extent.Text -match '["''\u2018-\u201f]') { return New-Start '' 'made' }
            $raw = $Node.Extent.Text; $from = $Node.Extent.StartOffset
            if ($raw -cmatch '`[0abefnrtuv]') { return New-Start '' 'made' }
            $quote = switch ($Node.StringConstantType) { 'DoubleQuoted' { 1 } 'BareWord' { 0 } default { return New-Start '' 'made' } }
            $all = @(New-Start '' 'none'); $at = $quote
            foreach ($inner in $Node.NestedExpressions) {
                $to = $inner.Extent.StartOffset - $from
                $all = @(Join-Starts $all @(New-Start ($raw.Substring($at, $to - $at) -replace '`(.)', '$1') 'none'))
                $all = @(Join-Starts $all @(Get-Starts $inner $next $Chain))
                $at = $inner.Extent.EndOffset - $from
            }
            return Join-Starts $all @(New-Start ($raw.Substring($at, $raw.Length - $quote - $at) -replace '`(.)', '$1') 'none')
        }
        'IndexExpressionAst' {
            if ($Node.Target -is [System.Management.Automation.Language.VariableExpressionAst] -and $Node.Index -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $table = Find-Table $Node.Target.VariablePath.UserPath
                if ($table) { return Find-Field $table $Node.Index.Value $next $Chain }
            } elseif ($Node.Target -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $table = Find-Table $Node.Target.VariablePath.UserPath
                if ($table) { New-Start '' 'none'; foreach ($pair in $table.KeyValuePairs) { Get-Starts $pair.Item2 $next $Chain }; return }
            }
            # One of some files is still a file. One letter of some text could be anything.
            $base = @(Get-Starts $Node.Target $next $Chain)
            return New-Start '' $(if ($base.Count -and -not ($base | Where-Object { $_.rest -ne 'given' -or $_.text -or $_.tail }) -and $Node.Target -is [System.Management.Automation.Language.VariableExpressionAst] -and -not $Node.Target.VariablePath.IsDriveQualified -and $Node.Target.VariablePath.UserPath -notmatch $givenVariables) { 'given' } else { 'object' })
        }
        'MemberExpressionAst' {
            $field = if ($Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Node.Member.Value }
            if (-not $field) { return New-Start '' 'object' }
            if ($Node.Static) {
                $what = "$($Node.Expression.Extent.Text)::$field"
                if ($what -match '^\[(System\.)?Environment\]::(MachineName|UserName|UserDomainName)$|^\[(System\.)?datetime\]::(Now|UtcNow|Today)$') { return New-Start $bit 'none' }
                if ($what -match '^\[(System\.)?Environment\]::SystemDirectory$') { return New-Start '' 'given' }
                if ($what -match '^\[(System\.)?IO\.Path\]::(Alt)?DirectorySeparatorChar$') { return New-Start '\' 'none' }
                return New-Start '' 'object'
            }
            if ($Node.Expression -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $table = Find-Table $Node.Expression.VariablePath.UserPath
                if ($table) { return Find-Field $table $field $next $Chain }
            }
            return Get-Field @(Get-Starts $Node.Expression $next $Chain) $field
        }
        'InvokeMemberExpressionAst' {
            $method = if ($Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Node.Member.Value }
            $given = @($Node.Arguments | Where-Object { $null -ne $_ })
            if ($Node.Static) {
                $type = $Node.Expression.Extent.Text
                if ($type -match '^\[(System\.)?IO\.Path\]$') {
                    if ($method -eq 'Combine') { foreach ($g in $given) { Get-Starts $g $next $Chain }; return }
                    if ($method -eq 'GetFullPath' -and $given.Count -eq 1) { return Get-Starts $given[0] $next $Chain }
                    if ($method -eq 'GetDirectoryName' -and $given.Count -eq 1) { return Get-Above @(Get-Starts $given[0] $next $Chain) }
                    if ($method -eq 'GetRandomFileName') { return New-Start $bit 'none' }
                    if ($method -match '^Get(FileName|FileNameWithoutExtension|Extension)$' -and $given.Count -eq 1) { return Get-Last @(Get-Starts $given[0] $next $Chain) $false }
                    if ($method -eq 'GetTempPath') { return New-Start '' 'given' }
                } elseif ($type -match '^\[(System\.)?Environment\]$' -and $method -eq 'GetFolderPath') { return New-Start '' 'given' }
                elseif ($type -match '^\[(System\.)?guid\]$') { return New-Start $bit 'none' }
                return New-Start '' 'object'
            }
            $plain = if (-not $given.Count) { $method -match '^(Trim|TrimEnd|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|ToString|ToLocalTime|ToUniversalTime)$' }
            elseif ($given.Count -eq 1 -and $method -match '^Add(Days|Months|Hours|Minutes|Years)$') { $true }
            elseif ($given.Count -eq 1 -and $given[0] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { if ($method -eq 'ToString') { $given[0].Value -cmatch $dateOnly } else { $method -eq 'TrimEnd' -and $given[0].Value -match '^[\\/ ]+$' } }
            if ($plain) {
                $trims = $method -match '^Trim'; $edge = [char[]]$(if ($given.Count -and $trims) { $given[0].Value } else { '' })
                foreach ($s in @(Get-Starts $Node.Expression $next $Chain)) {
                    if (-not $trims -or -not $s.text) { $s } elseif ($s.rest -eq 'none') { New-Start $(if ($edge.Count) { $s.text.TrimEnd($edge) } elseif ($method -eq 'Trim') { $s.text.Trim() } else { $s.text.TrimEnd() }) 'none' } else { New-Start '' 'made' }
                }
                return
            }
            if ($method -eq 'Replace' -and $given.Count -eq 2 -and -not ($given | Where-Object { $_ -isnot [System.Management.Automation.Language.StringConstantExpressionAst] }) -and $given[0].Value) {
                foreach ($s in @(Get-Starts $Node.Expression $next $Chain)) { if ($s.rest -eq 'none') { New-Start $s.text.Replace($given[0].Value, $given[1].Value) 'none' } else { New-Start '' 'made' } }
                return
            }
            return New-Start '' $(if ($method -match '^(Trim|TrimStart|TrimEnd|Replace|Substring|Insert|Remove|PadLeft|PadRight|ToString|Split)$') { 'made' } else { 'object' })
        }
    }
    return New-Start '' 'object'
}
# Nothing if it's plain where a path starts, or what's wrong with it. No starts at all means there's nothing to open.
$whole = '^([A-Za-z]:\\|(env|hklm|hkcu|cert|temp):|~\\|\.{1,2}\\|\\[^\\?:]+\\)'
function Test-Start($Starts) {
    if (-not @($Starts).Count) { return "Works out a path as it runs, so nobody can see where it leads" }
    foreach ($s in $Starts) {
        if ($s.rest -eq 'given' -and -not $s.text) { continue }
        # A name or a number could turn out to be empty, which can turn one slash into two.
        if ($s.text.Contains($bit) -and $s.text -notmatch '^\s*[\\/]{2}' -and $s.text.Replace($bit, '').TrimStart() -match '^(.*::)?[\\/]{2}') { return 'Reaches another computer' }
        $where = $s.text.TrimStart().Replace('/', '\')
        $cut = $where.IndexOf('::')
        if ($cut -ge 0) {
            if ($where.Substring(0, $cut) -notmatch '^(Microsoft\.PowerShell\.(Core|Security)\\)?(FileSystem|Registry|Certificate)$') { return 'Reaches something other than files' }
            $where = $where.Substring($cut + 2)
        }
        if ($where.StartsWith('\\') -or $where.StartsWith('\?')) { return 'Reaches another computer' }
        $colon = $where.IndexOf(':')
        if ($colon -gt 0 -and $where.IndexOf('\') -notin 0..$colon -and $where.Substring(0, $colon) -notmatch '^([A-Za-z]|env|hklm|hkcu|cert|temp)$') { return 'Reaches something other than files' }
        if ($s.rest -ne 'none' -and $where -notmatch $whole) { return "Works out a path as it runs, so nobody can see where it leads" }
    }
}
# Options that take text, a number or a choice, and never a path.
$notPaths = '^(Filter|Include|Exclude|Pattern|Encoding|Delimiter|Property|Name|TotalCount|Tail|ReadCount|Depth|Header|Algorithm|Context|Culture|Attributes|Stream|PathType|OlderThan|NewerThan|(Error|Warning|Information|Progress)Action|(Out|Error|Warning|Information|Pipeline)Variable|OutBuffer|Count|Offset|Credential)$'
function Test-Paths($Command, $Info, $Options) {
    foreach ($o in $Options) {
        if ($null -eq $o.value -or $Info.switches.Contains($o.name) -or $o.name -match $notPaths) { continue }
        $why = Test-Start @(Get-Starts $o.value 0 @())
        if ($why) { return $why }
    }
    return Test-Piped $Command $Info.byValue
}
# What comes down the pipeline can be a path too, or an object with one in it.
function Test-Piped($Command, [bool]$ByValue) {
    if ($Command.Parent -isnot [System.Management.Automation.Language.PipelineAst] -or $Command.Parent.PipelineElements[0] -eq $Command) { return }
    $before = @(foreach ($e in $Command.Parent.PipelineElements) { if ($e -eq $Command) { break }; $e })
    $starts = @(Get-PipedStarts $before 0 @())
    if ($starts | Where-Object rest -eq 'object') { return "Uses something from the pipeline that could hold a path or a computer's name" }
    if ($ByValue) { return Test-Start $starts }
}
# Get-Command and Get-Module hand back other files' code, which a script could then run. Asking whether something is
# there, or for its name and version, is fine.
function Test-OnlyAsked($Command) {
    $line = $Command.Parent
    if ($line -isnot [System.Management.Automation.Language.PipelineAst] -or $line.PipelineElements[0] -ne $Command) { return $false }
    if ($line.PipelineElements.Count -gt 1) {
        foreach ($then in $line.PipelineElements | Select-Object -Skip 1) {
            if ($then -isnot [System.Management.Automation.Language.CommandAst]) { return $false }
            $which = Get-CommandNamed $then
            if ($which -eq 'Out-Null') { return $true }
            $options = if ($which -match '^(Select|Sort|Where)-Object$|^Format-(Table|List|Wide)$') { Get-Options $then }
            if (-not $options) { return $false }
            foreach ($o in $options) {
                if ($null -eq $o.value -or $o.name -in 'First', 'Last') { continue }
                if ($o.name -notin 'Property', 'ExpandProperty', 'Value') { return $false }
                foreach ($n in $(if ($o.value -is [System.Management.Automation.Language.ArrayLiteralAst]) { $o.value.Elements } else { $o.value })) {
                    if ($o.name -eq 'Value') { if ($n -isnot [System.Management.Automation.Language.ConstantExpressionAst]) { return $false } }
                    elseif ($n -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $n.Value -notin 'Name', 'Version', 'Source', 'CommandType', 'ModuleType', 'ModuleBase', 'Path', 'Description') { return $false }
                }
            }
            # From here on there's only text.
            if ($which -match '^Format-' -or ($which -eq 'Select-Object' -and ($options | Where-Object { $_.name -in 'Property', 'ExpandProperty' }))) { return $true }
        }
        return $false
    }
    if ($line.Parent -is [System.Management.Automation.Language.IfStatementAst]) { return $true }
    if ($line.Parent -is [System.Management.Automation.Language.AssignmentStatementAst]) {
        # Kept, and then only asked about.
        $to = $line.Parent.Left
        if ($to -isnot [System.Management.Automation.Language.VariableExpressionAst] -or $line.Parent.Operator -ne [System.Management.Automation.Language.TokenKind]::Equals) { return $false }
        foreach ($use in $seen.Uses[($to.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', '')]) {
            if ($use -eq $to) { continue }
            $by = $use.Parent
            if ($by -is [System.Management.Automation.Language.MemberExpressionAst] -and $by -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $by.Expression -eq $use -and $by.Member.Extent.Text -in 'Name', 'Version', 'Source', 'Path') { continue }
            if ($by -is [System.Management.Automation.Language.CommandExpressionAst] -and $by.Parent.Parent -is [System.Management.Automation.Language.IfStatementAst] -and $by.Parent.PipelineElements.Count -eq 1) { continue }
            if (Test-Truth $by $use) { continue }
            return $false
        }
        return $true
    }
    if ($line.Parent -isnot [System.Management.Automation.Language.ParenExpressionAst]) { return $false }
    return Test-Truth $line.Parent.Parent $line.Parent
}
# Whether something is only used to answer yes or no.
function Test-Truth($By, $Of) {
    if ($By -is [System.Management.Automation.Language.UnaryExpressionAst]) { return $By.TokenKind -in 'Not', 'Exclaim' }
    if ($By -is [System.Management.Automation.Language.ConvertExpressionAst]) { return $By.Type.TypeName.FullName -match '^(System\.)?bool(ean)?$' }
    if ($By -is [System.Management.Automation.Language.BinaryExpressionAst]) { return ($By.Operator.ToString() -match '^(And|Or|Xor)$') -or ($By.Left.Extent.Text -eq '$null' -and $By.Right -eq $Of) }
    return $false
}
function Test-OwnData($Node) {
    if ($Node -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return $false }
    $name = $Node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
    if ($name -match $ownVariables -or -not $seen.Values.ContainsKey($name) -or $setsByName) { return $false }
    foreach ($value in $seen.Values[$name]) {
        if ($value -is [System.Management.Automation.Language.CommandExpressionAst]) { $value = $value.Expression }
        elseif ($value -is [System.Management.Automation.Language.PipelineAst]) {
            $last = $value.PipelineElements[-1]
            if ($last -is [System.Management.Automation.Language.CommandAst]) {
                $made = Get-CommandNamed $last
                if ($seen.Functions.Contains([string]$made)) { return $false }
                if ($made -in 'ConvertFrom-Json', 'ConvertFrom-Csv', 'Import-Csv') { continue }
                # Naming the fields makes a new object. Without any, it hands on the one it was given.
                if ($made -eq 'Select-Object') {
                    $options = Get-Options $last
                    if ($null -ne $options -and ($options | Where-Object { $_.name -eq 'Property' -and (Test-Names $_.value $true) }) -and -not ($options | Where-Object { $_.name -eq 'ExpandProperty' })) { continue }
                }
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
# Whether the fields a command is asked for are written out, so nobody can hide which ones they are.
function Test-Names($Node, [bool]$Wild, [int]$Depth = 0) {
    if ($null -eq $Node -or $Depth -gt 8) { return $false }
    $more = $Depth + 1
    switch ($Node.GetType().Name) {
        'StringConstantExpressionAst' { return $Wild -or $Node.Value -notmatch '[*?\[\]]' }
        'ConstantExpressionAst' { return $true }
        'ScriptBlockExpressionAst' { return $true }
        'CommandExpressionAst' { return Test-Names $Node.Expression $Wild $more }
        'ParenExpressionAst' { return Test-Names $Node.Pipeline $Wild $more }
        'PipelineAst' { return $Node.PipelineElements.Count -eq 1 -and (Test-Names $Node.PipelineElements[0] $Wild $more) }
        'ArrayLiteralAst' { foreach ($e in $Node.Elements) { if (-not (Test-Names $e $Wild $more)) { return $false } }; return $true }
        'ArrayExpressionAst' { foreach ($s in $Node.SubExpression.Statements) { if (-not (Test-Names $s $Wild $more)) { return $false } }; return $true }
        'HashtableAst' {
            foreach ($pair in $Node.KeyValuePairs) {
                if ($pair.Item1 -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { return $false }
                if ($pair.Item1.Value -match '^(?i)(e|ex|exp|expr|expre|expres|express|expressi|expressio|expression)$' -and -not (Test-Names $pair.Item2 $Wild $more)) { return $false }
            }
            return $true
        }
        'VariableExpressionAst' {
            $name = $Node.VariablePath.UserPath -replace '^(?i)(global|local|script|private):', ''
            $from = $seen.Sources[$name]
            if (-not $from -or $setsByName -or $name -match $ownVariables -or -not (Test-Untouched $name)) { return $false }
            foreach ($source in $from) { if ($source -is [System.Management.Automation.Language.AssignmentStatementAst] -or $source -is [System.Management.Automation.Language.ParameterAst] -or -not (Test-Names $source $Wild $more)) { return $false } }
            return $true
        }
    }
    return $false
}
# A directory search that's written out, and only asks about ordinary fields.
function Test-Search($Node) {
    if ($Node -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $text = $Node.Extent.Text -replace '^\{|\}$', '' }
    elseif ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $text = $Node.Value } else { return $false }
    if ($text.Trim() -eq '*') { return $true }
    # Take away the text it compares with, then see that every word left is a field, a comparison or a joining word.
    $left = $text -replace "'[^']*'", ' x ' -replace '"[^"]*"', ' x '
    foreach ($part in [regex]::Split($left, '(?i)\s-(?:and|or)\s')) {
        if ($part -notmatch '^(?i)[\s(]*(?:-not\s*|!\s*)?[\s(]*([\w-]+)\s+-(eq|ne|like|notlike|lt|le|gt|ge)\s+(x|\d+|\$true|\$false)[\s)]*$' -or $Matches[1] -notin $readFields) { return $false }
    }
    return $true
}
# Whether a Windows command that only reads is used in a way that's plain, and can't do more.
function Test-WindowsRead($Command, [string]$Name) {
    $parts = $Command.CommandElements
    if ($Name -eq 'Import-Module') { return $parts.Count -eq 2 -and $parts[1] -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $parts[1].Value -in $windowsModules }
    if (-not $windowsReads.ContainsKey($Name) -or $Command.Parent -isnot [System.Management.Automation.Language.PipelineAst]) { return $false }
    # Things from the pipeline can name another computer. Files are the exception, for the two that take them.
    if ($Command.Parent.PipelineElements[0] -ne $Command -and ($Name -notin 'Get-Acl', 'Get-AuthenticodeSignature' -or (Test-Piped $Command $true))) { return $false }
    $options = $windowsReads[$Name] -split ' '; $given = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    for ($i = 1; $i -lt $parts.Count; $i++) {
        $option = $null; $value = $parts[$i]
        if ($value -is [System.Management.Automation.Language.CommandParameterAst]) {
            # Only whole names. PowerShell accepts short ones, but -S could be -Server.
            $option = $value.ParameterName; $value = $value.Argument
            if ($option -notin $options -and $option -ne 'ErrorAction') { return $false }
            if ($option -in $readSwitches) { if ($null -ne $value -and $value.Extent.Text -notin '$true', '$false') { return $false }; continue }
            if ($null -eq $value) { $i++; if ($i -ge $parts.Count) { return $false }; $value = $parts[$i] }
        } else { $option = $readFirst[$Name] }
        if (-not $option -or $value -is [System.Management.Automation.Language.CommandParameterAst] -or -not $given.Add($option) -or ($value -is [System.Management.Automation.Language.VariableExpressionAst] -and $value.Splatted)) { return $false }
        if ($option -eq 'Filter' -and $Name -like 'Get-AD*') { if (-not (Test-Search $value)) { return $false }; $searches.Add($value.Extent); continue }
        if ($option -eq 'Properties') {
            foreach ($s in @(Get-Starts $value 0 @())) { if ($s.rest -ne 'none' -or $s.text -notin $readFields) { return $false } }
            continue
        }
        if ($option -in 'TimeSpan', 'DateTime') { if ($value -isnot [System.Management.Automation.Language.ConstantExpressionAst] -and $value -isnot [System.Management.Automation.Language.ParenExpressionAst]) { return $false }; continue }
        # Everything else is a name, a number or a path that's there to read, or that whoever runs the script gives.
        $starts = @(Get-Starts $value 0 @())
        if (Test-Start $starts) { return $false }
        if ($option -notin 'Path', 'LiteralPath', 'FilePath' -and ($starts | Where-Object { $_.text -match '^\s*[\\/]' })) { return $false }
    }
    return $true
}
# What's wrong with how a command is used, if anything: the rule, and what to say.
function Test-Use($Command, [string]$Name) {
    $options = Get-Options $Command
    if ($null -eq $options) { return @('unclear-option', "Gives $Name an option that's shortened or worked out as it runs, so this can't tell what it does") }
    $info = Get-Info $Name
    if ($info.takesPath) {
        $why = Test-Paths $Command $info $options
        if ($why) { return @('network-command', $why) }
    }
    switch -Regex ($Name) {
        '^(Join|Split)-Path$' {
            if ($options | Where-Object { $_.name -eq 'Resolve' }) {
                $why = Test-Start @(Get-PipedStarts @($Command) 0 @())
                if ($why) { return @('network-command', $why) }
            }
            return
        }
        '^Get-Process$' {
            $why = Test-Piped $Command $false
            if ($why) { return @('remote-command', 'May ask another computer for its processes') }
            return
        }
        '^Get-(Command|Module|Alias|Help)$' {
            if ($Command.Parent -isnot [System.Management.Automation.Language.PipelineAst] -or $Command.Parent.PipelineElements[0] -ne $Command) { return @('dynamic-code', "Looks up other code with $Name, using something from the pipeline") }
            $fine = if ($Name -eq 'Get-Help') { 'Name', 'Full', 'Detailed', 'Examples', 'Parameter', 'Category', 'ErrorAction' } else { 'Name', 'ErrorAction', 'CommandType', 'ListAvailable', 'All', 'Scope' }
            foreach ($o in $options) {
                if ($o.name -notin $fine) { return @('dynamic-code', "Looks up other code with $Name $($o.name)") }
                if ($o.name -ne 'Name') { continue }
                foreach ($s in @(Get-Starts $o.value 0 @())) {
                    if ($Name -eq 'Get-Help' -and $s.rest -eq 'given' -and -not $s.text -and -not $s.tail) { continue }
                    if ($s.rest -ne 'none' -or $s.text -notmatch '^[\w.*-]+$') { return @('dynamic-code', "Looks up other code with $Name, by a name that isn't plain to see") }
                }
            }
            if ($Name -ne 'Get-Help' -and -not (Test-OnlyAsked $Command)) { return @('dynamic-code', "Looks up other code with $Name, which it could then run") }
            return
        }
        '^(Select|Group|Measure|Compare)-Object$' {
            foreach ($o in $options) {
                if ($o.name -eq 'Property' -and -not (Test-Names $o.value ($Name -eq 'Select-Object'))) { return @('dynamic-code', "Picks out fields with $Name that aren't plain to see") }
                if ($o.name -eq 'ExpandProperty' -and ($o.value -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $o.value.Value -match '[*?\[]')) { return @('dynamic-code', 'Opens up a property in a way that could be other code') }
            }
            return
        }
        '^Measure-Command$' {
            foreach ($o in $options) { if ($o.name -eq 'Expression' -and $o.value -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { return @('dynamic-code', 'Runs a script block from somewhere else') } }
            return
        }
        '^(Set|New|Get)-Variable$' {
            # A variable can only be set by name if the name is there to read, and isn't one PowerShell itself obeys.
            $target = @($options | Where-Object { $_.name -eq 'Name' })
            foreach ($o in $options) { if ($o.name -eq 'Scope' -and ($o.value -isnot [System.Management.Automation.Language.ConstantExpressionAst] -or [string]$o.value.Value -notmatch '^(?i)(Local|Script|0)$')) { return @('dynamic-code', "Uses $Name on a variable that's still there after the script ends") } }
            $which = [string]$(if ($target.Count -eq 1 -and $target[0].value -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $target[0].value.Value -replace '^(?i)(local|script|private):', '' })
            if ($which -notmatch '^\w+$' -or $which -match '^(?i)(PSDefaultParameterValues|ExecutionContext|PSCmdlet)$' -or ($Name -ne 'Get-Variable' -and $which -match $ownVariables)) { return @('dynamic-code', "Uses $Name in a way that can't be checked") }
            return
        }
    }
}
# Text has a Replace method, and so does a file. The file's one overwrites another file.
$readsFiles = $ast.Extent.Text -match '(?i)\b(Get-Item|gi|Get-ChildItem|gci|dir|ls|Get-ItemProperty|gp|Get-Command|gcm|Get-Variable|gv|(File|Directory)Info|(Get|Enumerate)File\w*)\b'
$textMethods = '^(ToString|Trim.*|ToLower.*|ToUpper.*|Substring|Replace|Pad(Left|Right)|Insert|Remove|Normalize|Join|Format|Concat)$'
function Test-Text($Node) {
    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $Node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return $true }
    if ($Node -is [System.Management.Automation.Language.ConvertExpressionAst]) { return $Node.Type.TypeName.FullName -match '^(System\.)?string$' }
    if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) { return $Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $Node.Member.Value -match $textMethods }
    return $false
}

# A function with the name of one of PowerShell's own commands would be used instead of it.
foreach ($f in $seen.Functions) { if ($allowed.Contains($f) -or $aliases.ContainsKey($f) -or $windowsReads.ContainsKey($f)) { Add-Finding 'not-plain' 'medium' "This script replaces PowerShell's own $f with a function" 1 } }
$ownCalls = [System.Collections.Generic.List[object]]::new()
foreach ($c in $seen.Commands) {
    $raw = $c.GetCommandName()
    $isDot = $c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot
    if ($raw -and -not $isDot -and $harmless.Contains($raw) -and -not $c.CommandElements[0].Extent.Text.Contains('`')) { continue }
    if ($searches.Count -and ($searches | Where-Object { $_.StartOffset -le $c.Extent.StartOffset -and $_.EndOffset -ge $c.Extent.EndOffset })) { continue }
    $line = $c.Extent.StartLineNumber; $text = $c.Extent.Text
    if (-not $raw) {
        $first = $c.CommandElements[0]
        if ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
            $shown = ($first.Extent.Text -split "`n")[0]
            if ($shown -match '(?i)\$PSScriptRoot|\$PSCommandPath|\.(ps1|psm1|exe|cmd|bat|com|vbs|js|msi)\b') { Add-Finding 'dynamic-command' 'medium' "Runs another file, $shown. It isn't part of this one, so it can change after this is approved" $line }
            else { Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is worked out at run time' $line }
        }
        continue
    }
    if ($c.CommandElements[0].Extent.Text.Contains('`')) { Add-Finding 'dynamic-command' 'medium' 'Runs a command whose name is disguised with a backtick' $line }
    $hasPath = $raw -match '[\\/]'
    $base = ($raw -split '[\\/]')[-1]
    $name = if ($aliases.ContainsKey($raw)) { $aliases[$raw] } elseif ($aliases.ContainsKey($base)) { $aliases[$base] } else { $base }
    if (-not $exists.ContainsKey($name)) { $exists[$name] = [bool](Get-Command -Name $name -ErrorAction Ignore) }
    $isLocal = (-not $hasPath) -and (-not $isDot) -and (-not $exists[$name]) -and (-not $aliases.ContainsKey($raw)) -and $defined.ContainsKey($raw) -and ($defined[$raw] -lt $c.Extent.StartOffset)
    if ($isLocal) { $ownCalls.Add($c) }
    if (-not $hasPath -and -not $isDot -and -not $isLocal -and -not $raw.Contains('`') -and (Test-WindowsRead $c $name)) {
        $reads.Add($(if ($name -eq 'Import-Module') { "Import-Module $($c.CommandElements[1].Value)" } else { $name }))
        continue
    }
    if (-not $isLocal -and -not $exists[$name]) { $unknown.Add($name) }
    # Nothing below can say anything about these, however they're used.
    $plain = -not $hasPath -and -not $isDot -and -not $isLocal -and $exists[$name] -and $allowed.Contains($name)
    if ($plain -and $name -notmatch $careful) { [void]$harmless.Add($raw); continue }
    if (-not $isLocal -and -not $plain) {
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
            if (-not $badParam -and $type -is [System.Management.Automation.Language.StringConstantExpressionAst] -and (Test-SafeType $type.Value) -and $type.Value -notmatch $fileTypes) { continue }
            $shown = if ($type) { $type.Extent.Text } else { $text }
            Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $shown" $line
        } elseif (($hasPath -or ($isDot -and $raw -match '\.')) -and $raw -notmatch '^(?i)([a-z]:\\windows|\$env:(windir|systemroot))\\' -and $raw -notmatch '^[\w.]+\\\w+-\w+$') {
            Add-Finding 'can-change-things' 'medium' "Runs another file, $raw. It isn't part of this one, so it can change after this is approved" $line
        } elseif ($name -eq 'Import-Module') {
            Add-Finding 'can-change-things' 'medium' "Loads another module: $(Get-OneLine $text). It isn't part of this file, so it can change after this is approved" $line
        } elseif ($hasPath -or $isDot -or $exists[$name] -or $name -notmatch $sounds -or $name -match $reaches) { Add-Finding 'can-change-things' 'medium' "Runs $name, which isn't on the list of commands known to be harmless" $line }
    }
    if ($plain) {
        $wrong = Test-Use $c $name
        if ($wrong) { Add-Finding $wrong[0] 'medium' "$($wrong[1]): $(($text -split "`n")[0])" $line }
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
        if ($elems.Count -eq 1 -and $elems[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] -and ($elems[0].Value -match $shortFields -or $elems[0].Value -match $plainFields)) { $callsByName = $false }
        if ($callsByName) {
            Add-Finding 'method-by-name' 'medium' 'Calls a method by name on every item' $line
        }
    }
    switch -Regex ($name) {
        '^Where-Object$' {
            # A script block that's written here has been read. One from anywhere else hasn't.
            $elems = @($c.CommandElements | Select-Object -Skip 1)
            for ($i = 0; $i -lt $elems.Count; $i++) {
                $given = if ($elems[$i] -is [System.Management.Automation.Language.CommandParameterAst]) { if ($elems[$i].ParameterName -match '^(?i)f') { $elems[$i].Argument ?? $elems[$i + 1] } } elseif ($i -eq 0) { $elems[$i] }
                if ($given -and $given -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $given -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { Add-Finding 'dynamic-code' 'medium' 'Runs a script block from somewhere else' $line }
            }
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
            } else { Add-Child $text $line }
        }
        '^Start-Process$' {
            $what = Get-Given $c '^(?i)fi' -First
            $shown = "$($what.Extent.Text)".Trim('"', "'")
            if ($shown -match '(?i)(^|[\\/])(powershell|pwsh)(\.exe)?$') { Add-Child $text $line }
            # A path can start with a variable. What matters is whether the program's own name is there to read.
            elseif ($what -and $what -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -and ($shown -split '[\\/]')[-1] -match '[$(@]') { Add-Finding 'dynamic-command' 'medium' "Starts something whose name is worked out at run time: $(Get-OneLine $shown)" $line }
        }
        '^(Invoke-Command|Start-Job|Start-ThreadJob)$' {
            $what = Get-Given $c '^(?i)fi'
            if ($what) { Add-Finding 'can-change-things' 'medium' "Runs another file, $(Get-OneLine $what.Extent.Text). It isn't part of this one, so it can change after this is approved" $line }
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
# "-OutVariable" and the like set a variable. PowerShell obeys some of them itself, so the name has to be there to read.
foreach ($n in $seen.SetsVariable) {
    $name = $n.Argument
    if ($null -eq $name) { $parts = @($n.Parent.CommandElements); $at = [array]::IndexOf($parts, $n); $name = if ($at -ge 0 -and $at + 1 -lt $parts.Count) { $parts[$at + 1] } }
    if ($name -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $name.Value -notmatch '^\+?((script|local|private):)?\w+$' -or ($name.Value -replace '^\+?((?i)(script|local|private):)?', '') -match $ownVariables) { Add-Finding 'dynamic-code' 'medium' "Sets a variable in a way that can't be checked: $($n.Extent.Text)" $n.Extent.StartLineNumber }
}
# Whether something can only be text: worked out from text, or the name of a file.
$makesFiles = $ast.Extent.Text -match '(?i)\b(File|Directory)Info\b'
function Test-OnlyText($Node) {
    if ($Node -is [System.Management.Automation.Language.MemberExpressionAst] -and $Node -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -and -not $Node.Static -and $Node.Member.Extent.Text -match '^(Name|BaseName|Extension|FullName|DirectoryName|PSChildName)$') {
        return -not (@(Get-Starts $Node.Expression 0 @()) | Where-Object { $_.rest -ne 'given' -or $_.text })
    }
    return -not $makesFiles -and -not (@(Get-Starts $Node 0 @()) | Where-Object { $_.rest -notin 'none', 'made' })
}
# --- Characters made from numbers ---------------------------------------------------------------------------------
# Some characters are orders to the window that shows them: they can change its title or what's been copied. So a
# character made from a number, or from a code such as "\u001b", has to be there to read, and be one people can see.
$charType = '^(System\.)?char(\[\])?$'
function Test-Code($Value) {
    if ($Value -isnot [int] -and $Value -isnot [long]) { return $false }
    return $Value -in 9, 10, 13 -or ($Value -ge 32 -and $Value -le 126) -or ($Value -ge 161 -and $Value -le 0xD7FF -and $Value -notin 0xAD, 0x061C, 0x115F, 0x1160, 0x3164, 0xFFA0 -and -not ($Value -ge 0x200B -and $Value -le 0x200F) -and -not ($Value -ge 0x2028 -and $Value -le 0x202E) -and -not ($Value -ge 0x2060 -and $Value -le 0x206F))
}
function Test-Seen($Node, [int]$Depth = 0) {
    if ($null -eq $Node -or $Depth -gt 8) { return $false }
    $next = $Depth + 1
    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $true }
    if ($Node -is [System.Management.Automation.Language.ConstantExpressionAst]) { return Test-Code $Node.Value }
    if ($Node -is [System.Management.Automation.Language.CommandExpressionAst]) { return Test-Seen $Node.Expression $next }
    if ($Node -is [System.Management.Automation.Language.PipelineAst]) { return $Node.PipelineElements.Count -eq 1 -and (Test-Seen $Node.PipelineElements[0] $next) }
    if ($Node -is [System.Management.Automation.Language.ParenExpressionAst]) { return Test-Seen $Node.Pipeline $next }
    if ($Node -is [System.Management.Automation.Language.ArrayExpressionAst]) { return -not ($Node.SubExpression.Statements | Where-Object { -not (Test-Seen $_ $next) }) }
    if ($Node -is [System.Management.Automation.Language.ArrayLiteralAst]) { return -not ($Node.Elements | Where-Object { -not (Test-Seen $_ $next) }) }
    if ($Node -is [System.Management.Automation.Language.ConvertExpressionAst]) { return $Node.Type.TypeName.FullName -match '^(System\.)?(char|int|byte|string)(\[\])?$' -and (Test-Seen $Node.Child $next) }
    if ($Node -is [System.Management.Automation.Language.BinaryExpressionAst] -and $Node.Operator -eq [System.Management.Automation.Language.TokenKind]::DotDot) {
        $ends = @($Node.Left, $Node.Right)
        if ($ends | Where-Object { $_ -isnot [System.Management.Automation.Language.ConstantExpressionAst] -or -not (Test-Code $_.Value) }) { return $false }
        return -not ($ends | Where-Object { $_.Value -lt 32 -or $_.Value -gt 126 })
    }
    if ($Node -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $name = $Node.VariablePath.UserPath
        if ($name -in '_', 'PSItem') {
            # "65..90 | ForEach-Object { [char]$_ }" says what each one is.
            $up = $Node.Parent; while ($null -ne $up -and $up -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $up = $up.Parent }
            $by = $up.Parent
            if ($by -isnot [System.Management.Automation.Language.CommandAst] -or (Get-CommandNamed $by) -ne 'ForEach-Object' -or $by.Parent -isnot [System.Management.Automation.Language.PipelineAst]) { return $false }
            return $by.Parent.PipelineElements.IndexOf($by) -eq 1 -and (Test-Seen $by.Parent.PipelineElements[0] $next)
        }
        $loop = $Node.Parent; while ($null -ne $loop -and -not ($loop -is [System.Management.Automation.Language.ForEachStatementAst] -and $loop.Variable.VariablePath.UserPath -eq $name)) { $loop = $loop.Parent }
        if ($setsByName -or -not $seen.Values.ContainsKey($name)) { return $false }
        $given = $seen.Values[$name]
        if ($loop) { return $given.Count -eq 1 -and (Test-Seen $loop.Condition $next) }
        # Anything else that changes it, such as "$n++" or "$n -= 38", makes a number that isn't there to read.
        if ($seen.Uses[$name] | Where-Object { $_.Parent -is [System.Management.Automation.Language.UnaryExpressionAst] -or ($_.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Parent.Left -eq $_ -and $_.Parent.Operator -ne [System.Management.Automation.Language.TokenKind]::Equals) }) { return $false }
        return -not ($given | Where-Object { -not (Test-Seen $_ $next) })
    }
    return $false
}
function Add-Unseen($Node) { Add-Finding 'control-codes' 'medium' "Makes text from numbers or codes, which can hide orders to the window: $(($Node.Extent.Text -split "`n")[0])" $Node.Extent.StartLineNumber }
foreach ($c in $seen.Constraints) {
    $type = $c.TypeName.FullName
    if ($type -notmatch '(?i)\bchar\b' -or $c.Parent -is [System.Management.Automation.Language.CatchClauseAst]) { continue }
    $what = $c.Parent
    if ($type -notmatch $charType) { Add-Unseen $what; continue }
    if ($what -is [System.Management.Automation.Language.ParameterAst]) {
        # Whoever runs the script chooses what goes in its own options. Its functions are given whatever it likes.
        $up = $what.Parent; while ($null -ne $up -and $up -isnot [System.Management.Automation.Language.FunctionDefinitionAst] -and $up -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $up = $up.Parent }
        if ($null -ne $up -or ($null -ne $what.DefaultValue -and -not (Test-Seen $what.DefaultValue))) { Add-Unseen $what }
        continue
    }
    if ($what -isnot [System.Management.Automation.Language.ConvertExpressionAst]) { Add-Unseen $what; continue }
    $set = $what; while ($set.Parent -is [System.Management.Automation.Language.AttributedExpressionAst]) { $set = $set.Parent }
    if ($set.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $set.Parent.Left -eq $set) {
        # It turns whatever it's given into a character from now on, not only here.
        $kept = $what.Child
        $name = if ($kept -is [System.Management.Automation.Language.VariableExpressionAst]) { $kept.VariablePath.UserPath -replace '^(?i)(local|script|private):', '' }
        $all = if ($name) { $seen.Values[$name] }
        $part = if ($name) { $seen.Uses[$name] | Where-Object { $_.Parent -is [System.Management.Automation.Language.IndexExpressionAst] -and $_.Parent.Parent -isnot [System.Management.Automation.Language.CommandExpressionAst] } | Select-Object -First 1 }
        if (-not $all -or $part -or $setsByName -or $set.Parent.Operator -ne [System.Management.Automation.Language.TokenKind]::Equals -or ($all | Where-Object { -not (Test-Seen $_) })) { Add-Unseen $set.Parent }
    } elseif (-not (Test-Seen $what.Child)) { Add-Unseen $what }
}
foreach ($t in $seen.Types) {
    if ($t.TypeName.FullName -notmatch '(?i)\bchar\b') { continue }
    $by = $t.Parent
    $asks = $by -is [System.Management.Automation.Language.MemberExpressionAst] -and $by.Static -and $by.Expression -eq $t -and $by.Member.Extent.Text -match '^(?i)(Is\w+|GetNumericValue|GetUnicodeCategory)$'
    $isOne = $by -is [System.Management.Automation.Language.BinaryExpressionAst] -and ($by.Operator -in [System.Management.Automation.Language.TokenKind]::Is, [System.Management.Automation.Language.TokenKind]::IsNot -or (Test-Seen $by.Left))
    $given = $by -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $by.Static -and $by.Expression -eq $t -and $t.TypeName.FullName -match '^(System\.)?char$' -and $by.Arguments.Count -and -not ($by.Arguments | Where-Object { -not (Test-Seen $_) })
    if (-not ($asks -or $isOne -or $given)) { Add-Unseen $by }
}
foreach ($b in $seen.TypeTests) { if ($b.Operator -eq [System.Management.Automation.Language.TokenKind]::As -and $b.Right -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $b.Right.Value -match '(?i)\bchar\b' -and -not (Test-Seen $b.Left)) { Add-Unseen $b } }
foreach ($m in $seen.Calls) {
    if ($m.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }
    $given = @($m.Arguments | Where-Object { $null -ne $_ }); $first = $given | Select-Object -First 1
    $fine = switch -Regex ($m.Member.Value) {
        '^(Unescape\w*|HexUnescape|ChangeType|ToType|GetChars)$' { $false }
        '^ToChar$' { -not ($given | Where-Object { -not (Test-Seen $_) }) }
        # What's in a file is no different from reading it with Get-Content.
        '^GetString$' { $given.Count -eq 1 -and ((Test-Seen $first) -or ($first -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $first.Extent.Text -match '^(?i)\[(System\.)?IO\.File\]::ReadAllBytes\(')) }
        # These turn a number into a character when they're asked for some padding, or for several of one.
        '^Pad(Left|Right)$' { $given.Count -lt 2 -or (Test-Seen $given[1]) -and $given[1] -isnot [System.Management.Automation.Language.VariableExpressionAst] }
        '^(new|Append)$' { $given.Count -ne 2 -or ($m.Static -and $m.Expression.Extent.Text -notmatch '^(?i)\[(System\.)?string\]$') -or $first -is [System.Management.Automation.Language.StringConstantExpressionAst] -or ($first -is [System.Management.Automation.Language.ConvertExpressionAst] -and $first.Type.TypeName.FullName -match $charType) }
        default { $true }
    }
    if (-not $fine) { Add-Unseen $m }
}
foreach ($c in $seen.Commands) {
    if ((Get-CommandNamed $c) -ne 'New-Object') { continue }
    if ($c.Extent.Text -match '(?i)\bchar\b' -or ($c.Extent.Text -match '(?i)[\s''":](System\.)?String\b(?!\w*\.)' -and $c.Extent.Text -notmatch '(?i)^New-Object\s+(-TypeName\s+)?[''"]?(System\.)?String[''"]?\s*(-ArgumentList\s+)?\(?\s*(\[char\]\s*)?[''"].[''"]\s*,\s*\d+\s*\)?$')) { Add-Unseen $c }
}
# JSON and "name=value" text have codes of their own. In a file they're somebody else's, but here they're the script's.
if ($seen.Commands | Where-Object { (Get-CommandNamed $_) -in 'ConvertFrom-Json', 'ConvertFrom-StringData' }) {
    foreach ($t in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
        if ($t.Value -match '(?i)\\u[0-9a-f]{0,3}$|\\u(00[01789][0-9a-f]|20[0-2][0-9a-f]|206)|^u?0{0,2}(0[0-8bcef]|1[0-9a-f]|7f|[89][0-9a-f])(?![0-9a-z])|^u0{0,2}$') { Add-Unseen $t }
    }
}
$body = $ast.Extent.Text
foreach ($m in $seen.Calls) {
    $line = $m.Extent.StartLineNumber
    if ($m.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
        Add-Finding 'dynamic-method' 'medium' 'Calls a method whose name is worked out at run time' $line
    } elseif ($m.Static) {
        $type = if ($m.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) { $m.Expression.TypeName.FullName } else { '' }
        if ($type -match '^(System\.)?IO\.Path$' -and $m.Member.Value -eq 'GetTempFileName') {
            Add-Finding 'writes-file' 'medium' 'Creates a temporary file with [IO.Path]::GetTempFileName' $line
        } elseif ($type -match $fileTypes) {
            Add-Finding 'dotnet-object' 'medium' "Creates a .NET object: $type" $line
        } elseif (-not (Test-SafeType $type) -and "${type}::$($m.Member.Value)" -notmatch $safeStatics) {
            Add-Finding 'dotnet-call' 'medium' "Calls .NET directly: $($m.Expression.Extent.Text)::$($m.Member.Value)" $line
        } elseif ($type -match '^(System\.)?IO\.(File|Directory)$') {
            $why = Test-Start (Get-Starts @($m.Arguments)[0] 0 @())
            if ($why) { Add-Finding 'network-command' 'medium' "$why`: $($m.Extent.Text)" $line }
        }
    } else {
        $method = $m.Member.Value; $given = @($m.Arguments | Where-Object { $null -ne $_ })
        $ok = switch ($method) {
            # Text and files both have this one. A file's overwrites another file.
            'Replace' { -not $readsFiles -or (Test-Text $m.Expression) -or (Test-One $m.Expression 0) -or (Test-OnlyText $m.Expression) }
            # A certificate store has these too.
            { $_ -in 'Add', 'AddRange', 'Insert', 'RemoveAt', 'RemoveRange' } { $body -notmatch '(?i)\bcert(ificate)?:' }
            # A list or some text, not PowerShell's own way to delete a file, which takes a path and then an option.
            'Remove' { ($given.Count -eq 1 -and $body -notmatch '(?i)\bcert(ificate)?:') -or ($given.Count -eq 2 -and -not ($given | Where-Object { $_ -isnot [System.Management.Automation.Language.ConstantExpressionAst] -or $_.Value -isnot [int] })) }
            'Clear' { $given.Count -eq 0 }
            # Only asks what something is.
            'GetType' { $given.Count -eq 0 }
            { $_ -in 'ForEach', 'Where' } { $given.Count -gt 0 -and $given[0] -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }
            default { $safeMethods.Contains($method) }
        }
        if (-not $ok) { Add-Finding 'dotnet-call' 'medium' "Calls the method $method, which isn't on the list of ones known to be harmless" $line }
    }
}
# "@options" can hold any option at all, so what's in it has to be there to read.
foreach ($uses in $seen.Uses.Values) {
    foreach ($use in $uses) {
        if (-not $use.Splatted) { continue }
        $table = if ($use.VariablePath.UserPath -ne 'PSBoundParameters') { Find-Table $use.VariablePath.UserPath }
        if ($null -eq $table -or ($table.KeyValuePairs | Where-Object { $_.Item1 -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $_.Item1.Value -match '^(?i)([a-z]v|pi\w*|(out|error|warning|information)v\w*)$' })) { Add-Finding 'unclear-option' 'medium' "Uses options that aren't plain to see: $($use.Extent.Text)" $use.Extent.StartLineNumber }
    }
}
foreach ($v in $seen.Lasting) { Add-Finding 'can-change-things' 'medium' "Uses $($v.Extent.Text), which is still there after the script ends and can change what runs next" $v.Extent.StartLineNumber }
foreach ($o in $seen.Odd) { Add-Finding 'not-plain' 'medium' "This script $($o.what), which this check can't follow" $o.node.Extent.StartLineNumber }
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
    } elseif ($type -match $fileTypes) {
        $from = if ($type -notmatch '^(System\.)?IO\.(File|Directory)Info(\[\])?$') { @(New-Start '' 'object') }
        elseif ($c.Parent -is [System.Management.Automation.Language.ParameterAst]) { @(Get-VariableStarts $c.Parent.Name 0 @()) }
        else {
            $child = $c.Parent.Child; while ($child -is [System.Management.Automation.Language.AttributedExpressionAst]) { $child = $child.Child }
            $up = $c.Parent; while ($up -is [System.Management.Automation.Language.AttributedExpressionAst]) { $up = $up.Parent }
            if ($up -is [System.Management.Automation.Language.AssignmentStatementAst] -and $up.Left.Extent.StartOffset -le $c.Extent.StartOffset -and $up.Left.Extent.EndOffset -ge $c.Extent.EndOffset -and $child -is [System.Management.Automation.Language.VariableExpressionAst]) { @(Get-VariableStarts $child 0 @()) } else { @(Get-Starts $child 0 @()) }
        }
        $why = Test-Start $from
        if ($why) { Add-Finding 'network-command' 'medium' "$why`: $($c.Parent.Extent.Text)" $c.Extent.StartLineNumber }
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
    if ($b.Right -is [System.Management.Automation.Language.TypeExpressionAst] -and ($b.Operator -ne [System.Management.Automation.Language.TokenKind]::As -or $b.Right.TypeName.FullName -notmatch $fileTypes)) { continue }
    $type = if ($b.Right -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $b.Right.Value } else { $b.Right.Extent.Text }
    if (-not ($b.Right -is [System.Management.Automation.Language.StringConstantExpressionAst] -and (Test-SafeType $type)) -or ($b.Operator -eq [System.Management.Automation.Language.TokenKind]::As -and $type -match $fileTypes)) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET type: $type" $b.Extent.StartLineNumber
    }
}
foreach ($a in $seen.Attributes) {
    $type = $a.TypeName.FullName
    if ($type -notmatch $safeAttributes) {
        Add-Finding 'dotnet-object' 'medium' "Uses .NET attribute: $type" $a.Extent.StartLineNumber
    }
}
foreach ($w in $seen.StaticWrites) { Add-Finding 'dotnet-call' 'medium' "Changes .NET state: $($w.Extent.Text)" $w.Extent.StartLineNumber }
foreach ($v in $seen.DriveWrites) {
    Add-Finding 'drive-variable' 'medium' "Changes $($v.Extent.Text)" $v.Extent.StartLineNumber
}
foreach ($v in $seen.SpecialVars) {
    Add-Finding 'dynamic-code' 'medium' "Uses PowerShell runtime internals through $($v.Extent.Text)" $v.Extent.StartLineNumber
}
foreach ($m in $seen.SpecialMembers) {
    # The names of something's fields are only text.
    if ($m.Member.Value -eq 'PSObject' -and $m.Parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $m.Parent.Member.Extent.Text -eq 'Properties' -and $m.Parent.Parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $m.Parent.Parent.Member.Extent.Text -eq 'Name' -and $m.Parent.Parent.Expression -eq $m.Parent) { continue }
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
# Some of Windows' own modules bring other names for their commands, and a name like that wins over a script's own
# function. "icim" becomes Invoke-CimMethod once CimCmdlets is loaded. Those names have no dash, or are one of these.
$otherNames = '^(?i)[a-z]+-(Volume|FileSystemCache|PhysicalDisk|DiskSNV|Storage|SmbClient|Appx|AppPackage|AppSharedPackage|AppProvisioned|ProvisionedApp|WindowsUnattend|WindowsFeature|GPPermission|VM)'
$otherReads = '^(?i)Get-(VMCheckpoint|GPPermissions|AppProvisioned\w*|AppxProvisioned\w*|ProvisionedApp\w*)$'
# Some modules bring functions, which can replace a script's own when it's started with powershell -File. This sandbox
# doesn't have them, so it can't look. Once one could be loaded, only a function that sounds as if it reads is still the
# script's own, and not if it's in one of these families, because those commands can reach another computer.
$families = '^(?i)[a-z]+-(Cim|Net|Smb|Dns|Disk|Partition|Volume|Storage|FileStorage|FileShare|Physical|Virtual|Masking|Initiator|Target|Pnp|Print|Mp|Windows|ServerManager)'
$onlyRead = '^(?i)(Get|Test|Show|Find|Measure|Write|ConvertTo|ConvertFrom|Select|Group|Compare|Join|Split|Resolve)-'
# The modules these come from have no functions, or are always there.
$noFunctions = '^(?i)(Get-AD|Search-AD|Get-Local|Import-Module (ActiveDirectory|Microsoft\.PowerShell\.LocalAccounts)$|Get-(Acl|AuthenticodeSignature|ComputerInfo|HotFix|Service)$)'
# Asking about a command loads the module it's in.
$asked = @(foreach ($c in $seen.Commands) {
    if ((Get-CommandNamed $c) -notin 'Get-Command', 'Get-Help') { continue }
    $about = @($c.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] })
    $about = if ($about.Count -and $about[0] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $about[0].Value } else { '?' }
    if (-not $allowed.Contains($about) -and $about -notmatch '^[\w.-]+\.exe$') { $about }
})
$loadsAnything = @($asked | Where-Object { -not $windowsReads.ContainsKey($_) }).Count
$loadsFunctions = @(@($asked) + @($reads) | Where-Object { $_ -and $_ -notmatch $noFunctions }).Count
# One finding for all of these. A long script can have dozens, and they'd hide the ones that matter more.
$replaced = @()
foreach ($c in $ownCalls) {
    $own = $c.GetCommandName()
    if ($own -notmatch '-') { Add-Finding 'not-plain' 'medium' "Calls its own function $own. Windows can have a command with the same short name, and would run that. A name like Get-Total, with a dash, is safer" $c.Extent.StartLineNumber }
    elseif (($own -match $otherNames -and $own -notmatch $onlyRead) -or $own -match $otherReads) { Add-Finding 'not-plain' 'medium' "Calls its own function $own, which could also be the name of a Windows command" $c.Extent.StartLineNumber }
    elseif ($loadsAnything -or ($loadsFunctions -and ($own -notmatch $onlyRead -or $own -match $families))) { $replaced += $c }
}
if ($replaced) {
    $names = @($replaced | ForEach-Object { $_.GetCommandName() } | Select-Object -Unique)
    $shown = if ($names.Count -gt 3) { "$($names[0..1] -join ', ') and $($names.Count - 2) more" } else { $names -join ', ' }
    Add-Finding 'not-plain' 'medium' "Can load a Windows module, which could replace the script's own functions: $shown" $replaced[0].Extent.StartLineNumber
}
# A module manifest has no commands, but it can name files that run as soon as someone imports the module. PowerShell
# checks the signature on a script, but never on a program. A signature doesn't cover a file's name, so a script that's
# only a table can be turned into a manifest later. These are the only commands a manifest can use.
$isManifest = [IO.Path]::GetExtension($Path) -eq '.psd1'
$couldBeManifest = $isManifest -or -not ($seen.Commands | Where-Object { $_.GetCommandName() -notin 'Import-LocalizedData', 'ConvertFrom-StringData', 'Write-Host', 'Out-Host', 'Join-Path' })
foreach ($table in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
    foreach ($pair in $table.KeyValuePairs) {
        $key = if ($pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $pair.Item1.Value } else { '' }
        # A number can't be one of the names that matter.
        if (-not $key -and $couldBeManifest -and $pair.Item1 -isnot [System.Management.Automation.Language.ConstantExpressionAst]) { Add-Finding 'loads-code' 'medium' "Works out the name of a setting: $($pair.Item1.Extent.Text)" $pair.Item1.Extent.StartLineNumber }
        if ($key -notmatch '^(?i)(RootModule|ModuleToProcess|NestedModules|RequiredModules|RequiredAssemblies|ScriptsToProcess|TypesToProcess|FormatsToProcess|StartupScript|ModulesToImport|AssembliesToLoad)$') { continue }
        # PowerShell turns anything else into text, so RootModule = 1 loads 1.dll.
        if ($couldBeManifest) {
            $odd = $pair.Item2.Find({ param($n) ($n -is [System.Management.Automation.Language.ConstantExpressionAst] -and $n -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) -or ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -ne 'null') -or $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.BinaryExpressionAst] -or $n -is [System.Management.Automation.Language.UnaryExpressionAst] }, $true)
            if ($odd) { Add-Finding 'loads-code' 'medium' "Works out what importing this module loads: $key = $($pair.Item2.Extent.Text)" $odd.Extent.StartLineNumber }
        }
        foreach ($text in $pair.Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
            if (-not $text.Value) { continue }
            # The usual case: a script module beside the manifest, which needs a signature of its own.
            if ($key -match '^(?i)(RootModule|ModuleToProcess|NestedModules)$' -and $text.Value -match '^(\.[\\/])?((?!\.+[\\/])[\w .-]+[\\/])*[\w .-]+\.psm1$') { continue }
            Add-Finding 'loads-code' 'medium' "Importing this module also loads $($text.Value) ($key)" $text.Extent.StartLineNumber
        }
    }
}
# Windows PowerShell reads a file with no marker at the front in the computer's own character set. A dash or a curly quote
# can turn into a quote mark there, and what follows is no longer text but a command.
$bytes = [IO.File]::ReadAllBytes($Path)
$marked = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) -or ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF)))
if (-not $marked -and [Text.Encoding]::Latin1.GetString($bytes) -match '[\x80-\xff]') {
    $other = $null; $ignored = $null
    # A very long file would take too much memory to read twice.
    if ($bytes.Length -lt 5MB) { [void][System.Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::GetEncoding(1252).GetString($bytes), [ref]$other, [ref]$ignored) }
    $same = $other.Count -eq $tokens.Count
    for ($i = 0; $same -and $i -lt $tokens.Count; $i++) { $same = $other[$i].Kind -eq $tokens[$i].Kind }
    if (-not $same) { Add-Finding 'read-differently' 'medium' 'Windows PowerShell 5.1 reads this file differently from PowerShell 7, because of a dash, a curly quote or an accent in it. Save it as "UTF-8 with BOM"' 1 }
}
# Strip harmless PowerShell backtick identity escapes (backtick before non-escape characters) so
# patterns still match obfuscated tokens like "Amsi`Utils" or "Virtual`Alloc" without altering line numbers.
$scanBody = [regex]::Replace($body, '`([^0abefnrtuv`''"\r\n\s])', '$1')
$patterns = @(
    @('amsi-bypass', 'high', '(?i)amsi(Utils|InitFailed|Context|ScanBuffer)', 'Tries to switch off antivirus script scanning'),
    @('native-injection', 'high', '(?i)\b(VirtualAlloc(Ex)?|VirtualProtect|WriteProcessMemory|CreateRemoteThread|QueueUserAPC|NtMapViewOfSection|NtAllocateVirtualMemory|NtProtectVirtualMemory|NtWriteVirtualMemory|NtCreateThreadEx|RtlCreateUserThread)\b', 'Uses Windows functions for injecting code into memory'),
    @('credential-theft', 'high', '(?i)(sekurlsa|mimikatz|lsass|comsvcs\.dll.*MiniDump)', 'Refers to password-stealing tools'),
    @('reads-passwords', 'medium', '(?i)\b(ms-Mcs-AdmPwd\w*|msLAPS-\w*Password\w*|msDS-(Group)?ManagedPassword\w*|unicodePwd|unixUserPassword|userPassword)\b', 'Names a directory field that can hold a password'),
    @('reflective-load', 'high', '(?i)(\[((System\.)?Reflection\.)?Assembly\]\s*::\s*Load\s*\(|CurrentDomain\s*\.\s*Load\s*\()', 'Loads a program straight from memory'),
    @('dynamic-code', 'medium', '(?i)\b(get_)?(InvokeProvider|InvokeCommand|SessionState|SessionStateProxy|ExecutionContext|PSDefaultParameterValues)\b|\bExpandP\w*\s+["'']?ScriptBlock\b', "Mentions PowerShell's own controls, which can change files or run other code"),
    @('control-codes', 'medium', '(?i)\[char\]\s*["''(]*(27|0x0*1b|0x0*9[0-9a-f]|14[4-9]|15[0-9])\b', 'Sends control codes to the window, which can do more than change colours'),
    @('control-codes', 'medium', '(?i)(%|\\x|\\u\{?0*|&#x0*)(07|1b|9b)(?![0-9a-z])|&#0*(7|27|155);|\\(e\]|e\[|033)', 'Has a code for a character that gives the window an order'),
    # `text.rs` has the same list. The last part leaves out the mark that most emoji have.
    # Add-Hidden says which one it is.
    @('hidden-characters', 'medium', '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\xA0\u00AD\u034F\u061C\u115F\u1160\u1680\u17B4\u17B5\u180B-\u180F\u2000-\u200F\u2028-\u202F\u205F-\u206F\u2800\u3000\u3164\uFE00-\uFE0D\uFEFF\uFFA0\uFFF0-\uFFFB\uDB40-\uDB43]|\uD80D[\uDC30-\uDC55]|\uD81B\uDFE4|\uD82F[\uDCA0-\uDCA3]|\uD834[\uDD59\uDD73-\uDD7A]|(?<![\u00A9\u00AE\u203C\u2049\u2122\u2139\u2190-\u21FF\u2300-\u23FF\u2460-\u24FF\u25A0-\u27BF\u2900-\u297F\u2B00-\u2BFF\u3030\u303D\u3297\u3299]|[\uD83C-\uD83E][\uDC00-\uDFFF]|[0-9#*](?=\uFE0F\u20E3))[\uFE0E\uFE0F]', ''),
    @('dynamic-code', 'medium', '(?i)\.(EXTERNALHELP|FORWARDHELP|REMOTEHELPRUNSPACE)', 'Gets its help from another file or command'),
    @('dynamic-code', 'medium', '`(e|u\{)', 'Uses a backtick code that Windows PowerShell reads as something else'),
    @('drive-variable', 'medium', '(?i)\s-(ov|ev|wv|iv|pv|(Out|Error|Warning|Information|Pipeline)V\w*)[:\s]+["''(]*\+?(?!(script|local|private):\w+\b(?!:))[^\s;|)]*[:\\$(]', 'Saves output to something other than an ordinary variable'),
    @('log-tamper', 'high', '(?i)(wevtutil(\.exe)?\s+[''"]?(cl|clear-log)[''"]?\b|Clear-EventLog|Remove-EventLog)', 'Clears or removes event logs')
)
# A name in code with a letter from another alphabet can look exactly like an ordinary one, so "$pаth" with a Cyrillic "а"
# is another variable than "$path". Only Latin letters can be in a name, with or without accents, and not the few of those
# that pass for another letter or a line, such as a dotless i. The match has to be exact, because to one that ignores case,
# the kelvin sign is a K. Text in quotes and comments can be in any language.
$foreign = '[\u0080-\uFFFF-[\u00AA\u00B5\u00BA\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u0130\u0132-\u017E\u0180-\u01BF\u01C4-\u0236\u0238-\u024F\u1E00-\u1EFF]]'
$named = $ast.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.VariableExpressionAst] -or $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -or
        $n -is [System.Management.Automation.Language.ParameterAst] -or $n -is [System.Management.Automation.Language.CommandParameterAst] -or $n -is [System.Management.Automation.Language.MemberExpressionAst] }, $true)
foreach ($n in $named) {
    $name = if ($n -is [System.Management.Automation.Language.VariableExpressionAst]) { $n.VariablePath.UserPath }
    elseif ($n -is [System.Management.Automation.Language.CommandAst]) { $n.GetCommandName() }
    elseif ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $n.Name }
    elseif ($n -is [System.Management.Automation.Language.ParameterAst]) { $n.Name.VariablePath.UserPath }
    elseif ($n -is [System.Management.Automation.Language.CommandParameterAst]) { $n.ParameterName }
    elseif ($n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $n.Member.Value }
    if ($name -and $name -cmatch $foreign) {
        $shown = -join ($name.ToCharArray() | ForEach-Object { if ([string]$_ -cmatch $foreign) { '<U+{0:X4}>' -f [int]$_ } else { $_ } })
        Add-Finding 'lookalike-characters' 'medium' "A name uses a character that can look like an ordinary letter, digit or dash: $shown" $n.Extent.StartLineNumber
    }
}
foreach ($t in $seen.Texts) {
    # Nor is a message.
    if ($t.Parent -is [System.Management.Automation.Language.CommandAst] -and $t.Parent.GetCommandName() -match '^Write-(Host|Verbose|Warning|Error|Information|Debug|Progress)$' -and -not $seen.Functions.Contains($t.Parent.GetCommandName())) { continue }
    # Text to look for isn't a path, and is full of slashes.
    if ($t.Parent -is [System.Management.Automation.Language.BinaryExpressionAst] -and $t.Parent.Right -eq $t -and $t.Parent.Operator.ToString() -match 'match|replace|split') { continue }
    if ($t.Parent -is [System.Management.Automation.Language.ArrayLiteralAst] -and $t.Parent.Parent -is [System.Management.Automation.Language.BinaryExpressionAst] -and $t.Parent.Parent.Operator.ToString() -match 'replace|split') { continue }
    $where = $t.Value.Trim().Replace('/', '\')
    $why = if ($where -match '^(.*?::)?\\\\[^\\\s]') { Test-Start (Get-Starts $t 0 @()) } elseif ($where -match '^[\w.\\]+::' -or $where -match '^(?!(https?|ftps?|mailto|urn):)\w{2,}:\\' -or $where -match '^(AD|WSMan|Function|Variable|Alias):') { Test-Start (Get-Starts $t 0 @()) }
    if ($why -is [string]) { Add-Finding 'network-command' 'medium' "$why`: $($t.Value)" $t.Extent.StartLineNumber }
}
# Which character it is and where, so whoever wrote the script can find it. Most come from a web page or a document.
$hiddenNames = @{
    0xA0 = 'a no-break space'; 0xAD = 'a soft hyphen'; 0x2003 = 'a wide space'; 0x2009 = 'a thin space'; 0x200B = 'a zero-width space'; 0x200C = 'a zero-width non-joiner'; 0x200D = 'a zero-width joiner'
    0x200E = 'a left-to-right mark'; 0x200F = 'a right-to-left mark'; 0x2028 = 'a line separator'; 0x2029 = 'a paragraph separator'; 0x202F = 'a narrow no-break space'; 0x2060 = 'a word joiner'
    0x3000 = 'a wide space'; 0xFEFF = 'a byte order mark, which only belongs at the start of a file'
}
function Add-Hidden($Text, $Pattern) {
    $line = 1; $from1 = 0; $most = 5000; $first = ''; $kinds = [Collections.Generic.HashSet[string]]::new()
    for ($m = [regex]::Match($Text, $Pattern); $m.Success -and $most -gt 0; $m = $m.NextMatch()) {
        $line += [regex]::Matches($Text.Substring($from1, $m.Index - $from1), "`n").Count; $from1 = $m.Index; $most--
        $point = if ([char]::IsHighSurrogate($Text[$m.Index]) -and $m.Index + 1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$m.Index + 1])) { [char]::ConvertToUtf32($Text[$m.Index], $Text[$m.Index + 1]) } else { [int]$Text[$m.Index] }
        $code = 'U+{0:X4}' -f $point
        $said = if ($point -ge 0xE0000 -or ($point -ge 0xFE00 -and $point -le 0xFE0F)) {
            if (-not $first) { $first = $code }
            "Has characters nobody can see, of a kind that can hold a hidden message. The first is $first"
        }
        elseif ($point -in 0xA0, 0x1680, 0x202F, 0x205F, 0x3000 -or ($point -ge 0x2000 -and $point -le 0x200A)) { "Has a space that isn't an ordinary one: $code" }
        elseif ($point -lt 0x20 -or ($point -ge 0x7F -and $point -lt 0xA0)) { "Has a control character: $code" }
        else { "Has a character nobody can see: $code" }
        # Dozens of kinds are one thing to look at, and mustn't push something else off the list.
        if ($kinds.Contains($said)) { } elseif ($kinds.Count -lt 6) { [void]$kinds.Add($said) } else { $said = 'Has more kinds of character that nobody can see'; $point = 0 }
        if ($hiddenNames[$point]) { $said += ", $($hiddenNames[$point])" }
        Add-Finding 'hidden-characters' 'medium' $said $line
    }
}
foreach ($p in $patterns) {
    # A backtick can come between a symbol and the mark after it, so this one needs them too.
    $where = if ($p[2][0] -eq '`' -or $p[0] -eq 'hidden-characters') { $body } else { $scanBody }
    if ($p[0] -eq 'hidden-characters') { Add-Hidden $where $p[2]; continue }
    $m = [regex]::Match($where, $p[2])
    if ($m.Success) { Add-Finding $p[0] $p[1] $p[3] ($where.Substring(0, $m.Index).Split("`n").Count) }
}
# Passwords and keys. Everyone who can open the script can read them, and Brigalow keeps it. A person looks at what's found
# here, and the message never repeats it. Comments count, because that's where people leave them.
$secrets = @(
    # Something named like one that's given a fixed value: $adminPassword = '...', Password = '...', -Password '...', "password": "..."
    '(?i)(password|passwd|passphrase|secret|api_?key|access_?key|account_?key|(sas|auth|access|bearer|api)_?token)["'']?(\s{0,20}[=:]\s{0,20}(\[[\w.]{1,60}\]\s{0,20})?|(?<=-\w{1,60})\s{1,20})(["''])(?![<{*%$#]|\.\.\.|x{3}|(https?|\w{2,}):[\\/])[^"''\s$]{4,200}\5',
    # A login inside a connection string.
    '(?i);\s{0,20}(password|pwd)\s{0,20}=\s{0,20}(?![<{*%$#])[^;"''\s$]{3,200}',
    # Ones with a format that nothing else has: AWS, private keys, GitHub, GitLab, Slack, Azure Storage, Google, Stripe and signed tokens.
    '\b(AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN ([A-Z]+ ){0,3}PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_\w{50}|\bglpat-[\w-]{20}|\bxox[abprs]-[\w-]{10}|AccountKey=[A-Za-z0-9+/]{40}|[?&]sig=[\w%+/]{30}|\bAIza[\w-]{35}\b|\bsk_live_\w{16}|\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{10}'
)
$places = [System.Collections.Generic.SortedSet[int]]::new()
foreach ($p in $secrets) {
    $m = [regex]::Match($body, $p); $line = 1; $from1 = 0
    while ($m.Success -and $places.Count -lt 50) {
        $line += [regex]::Matches($body.Substring($from1, $m.Index - $from1), "`n").Count; $from1 = $m.Index
        [void]$places.Add($line); $m = $m.NextMatch()
    }
}
foreach ($line in $places) { Add-Finding 'stored-password' 'medium' 'Looks like it has a password or key written in it. Everyone who can open the script can read that' $line }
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
if ($formatting) {
    [IO.File]::Delete($Path)
    foreach ($one in $outside) {
        $detail = $one.detail -replace ' \(\d+ times\)$'
        if (-not $findings.Contains("$($one.rule)|$detail")) { Add-Finding $one.rule $one.severity $detail $one.line -Placed }
    }
}
# Brigalow accepts 200 findings. Put the worst first, so padding a script with small ones can't push a
# serious one off the end, and say so when there were more.
$order = @{ high = 0; medium = 1; low = 2; info = 3 }
# Among equals, what the script loads comes first: a person is asked about those files when they change.
$loads = '^(Runs another file|Loads another module|Loads other code|Starts another copy of PowerShell|Requires another module|Importing this module)'
$sorted = @($findings.Values | Sort-Object -Stable { $order[$_.severity] }, { $_.detail -notmatch $loads })
$kept = @($sorted | Select-Object -First 190 | ForEach-Object {
    $detail = if ($_.times -gt 1) { "$($_.detail) ($($_.times) times)" } else { $_.detail }
    [ordered]@{ rule = $_.rule; severity = $_.severity; detail = $detail; line = $_.line }
})
if ($sorted.Count -gt 190) { $kept += [ordered]@{ rule = 'more-findings'; severity = 'medium'; detail = "There are $($sorted.Count - 190) more things to review than fit in this list"; line = $null } }
[ordered]@{ findings = $kept; unknown = @($unknown | Sort-Object -Unique); reads = @($reads | Sort-Object -Unique) } | ConvertTo-Json -Depth 5 -Compress
