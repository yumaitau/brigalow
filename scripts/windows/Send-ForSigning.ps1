<#
.SYNOPSIS
Sends a folder of scripts and Office files to Brigalow, or one of them, and saves the signed copies.

.DESCRIPTION
Sends every file under -Folder, waits for the checks, and saves each signed copy in the same place under
-SignedFolder. The originals are never changed. A folder of more than 1,000 files goes as several.

Risky files wait for a reviewer in Brigalow, exactly as they do when you use the website. Run the same command again
later to collect them. That also sends anything that's new or changed, and nothing twice. It's safe to stop at any time.

With -OneFile, it sends one file, waits for the checks, and lists what Brigalow found by line. Visual Studio Code can run
that as a task and show each finding where it is in your script. Help in Brigalow has the task, ready to use.

With -Application, it signs in as you, using the Azure CLI. Run 'az login' first.

Without it, it needs an API token from your Brigalow administrator. Put the token in the BRIGALOW_TOKEN environment
variable, or type it when you're asked. It isn't an option, because commands are often recorded.

When it ends, $LASTEXITCODE is 0 if everything that can be signed is, 2 if some files are still waiting for a reviewer,
3 if some couldn't be signed, and 1 if it had to stop.

.PARAMETER Folder
The folder to send, such as one made by Get-SigningReport.ps1.

.PARAMETER OneFile
One script or Office file to send, instead of a folder.

.PARAMETER ForEditor
For an editor's task. $LASTEXITCODE is 0 once Brigalow has answered, whatever the answer is. Otherwise Visual Studio Code
covers the answer with an error of its own.

.PARAMETER SignedFolder
A new folder for the signed copies, or the one you used last time. With -OneFile you can leave it out, and the signed copy
goes in a folder called Signed, next to the original.

.PARAMETER Server
Brigalow's address, such as https://brigalow.example.gov.au.

.PARAMETER Organisation
Your organisation's ID in Brigalow. Your administrator has it.

.PARAMETER Project
The ID of the project the files belong to. Your administrator has it.

.PARAMETER Application
Signs in as you, instead of using a token. It's the ID of Brigalow's app in Microsoft Entra. Your administrator has it.

.PARAMETER Tenant
Your organisation's Microsoft Entra tenant ID or domain name. Only needed with -Application, and only if your Azure CLI
knows about more than one.

.PARAMETER Ticket
A change or ticket number to show with every file.

.EXAMPLE
.\Send-ForSigning.ps1 -Folder D:\ToSign -SignedFolder D:\Signed -Server https://brigalow.example.gov.au -Organisation 11111111-1111-1111-1111-111111111111 -Project 22222222-2222-2222-2222-222222222222
#>
[CmdletBinding(DefaultParameterSetName = 'Folder')]
param(
    [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Folder')]
    [ValidateNotNullOrEmpty()]
    [string] $Folder,

    [Parameter(Mandatory = $true, ParameterSetName = 'One')]
    [ValidateNotNullOrEmpty()]
    [string] $OneFile,

    [Parameter(ParameterSetName = 'One')]
    [switch] $ForEditor,

    [Parameter(Mandatory = $true, Position = 1, ParameterSetName = 'Folder')]
    [Parameter(ParameterSetName = 'One')]
    [ValidateNotNullOrEmpty()]
    [string] $SignedFolder,

    [Parameter(Mandatory = $true)]
    [uri] $Server,

    [Parameter(Mandatory = $true)]
    [guid] $Organisation,

    [Parameter(Mandatory = $true)]
    [guid] $Project,

    [guid] $Application = [guid]::Empty,

    [ValidatePattern('^[A-Za-z0-9.-]*$')]
    [string] $Tenant = '',

    [ValidateLength(0, 100)]
    [string] $Ticket = '',

    [Parameter(ParameterSetName = 'Folder')]
    [ValidateRange(1, 1000)]
    [int] $BatchSize = 1000,

    # How often to look for results, in seconds.
    [ValidateRange(1, 600)]
    [int] $Every = 15
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$scriptTypes = '.ps1', '.psm1', '.psd1', '.ps1xml'
$sendTypes = $scriptTypes + @('.docm', '.dotm', '.xlsm', '.xltm', '.xlam', '.pptm', '.potm', '.ppam', '.ppsm')
# These can run things too, but can't be sent from here. Brigalow's report lists them, so nobody forgets them.
$listTypes = '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.reg', '.scr', '.com',
    '.doc', '.dot', '.xls', '.xlt', '.xla', '.xlsb', '.ppt', '.pot', '.pps', '.ppa', '.exe', '.dll', '.ocx', '.msi'
$biggest = 20MB
$busy = 'scanning', 'signing', 'gating'
$waiting = $busy + 'awaiting_approval'

class StopSending : Exception { StopSending([string] $why) : base($why) {} }

function Connect-Person {
    # Swaps the Azure CLI's proof of who you are for an ordinary Brigalow session, which lasts up to an hour.
    $az = @(Get-Command az -CommandType Application -ErrorAction SilentlyContinue)
    if (-not $az.Count) { throw [StopSending] 'Signing in as you needs the Azure CLI. Install it, or leave out -Application and use a token.' }
    $scope = "api://$Application/cli"
    $where = @(if ($Tenant) { '--tenant', $Tenant })
    if ($Tenant) {
        # Someone can be signed in to the Azure CLI with several accounts. On its own, a tenant doesn't choose between them.
        $known = & $az[0].Source account list --all --output json | Out-String | ConvertFrom-Json
        $mine = @($known | ForEach-Object { $_ } | Where-Object { $_ -and $_.tenantId -eq $Tenant })
        if ($mine.Count) { $where = '--subscription', $mine[0].id }
    }
    $proof = & $az[0].Source account get-access-token --scope $scope --query accessToken --output tsv @where
    if ($LASTEXITCODE -or -not $proof) { throw [StopSending] "The Azure CLI couldn't sign you in. Run this, then try again: az login --allow-no-subscriptions --scope $scope$(if ($Tenant) { " --tenant $Tenant" })" }
    $headers = $client.DefaultRequestHeaders
    foreach ($name in 'Cookie', 'X-CSRF-Token', 'Origin') { [void] $headers.Remove($name) }
    $request = New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Post, "$site/auth/$Organisation/entra/cli")
    $request.Headers.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', "$proof".Trim())
    $proof = $null
    try {
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        $status = [int] $response.StatusCode
        $said = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch {
        throw [StopSending] "Couldn't reach $site. $($_.Exception.GetBaseException().Message)"
    } finally {
        $request.Dispose()
    }
    if ($status -ne 200) { throw [StopSending] "Brigalow didn't let you in ($status). Check that you can sign in to the website, and that the application and organisation IDs are right." }
    $cookie = @($response.Headers.GetValues('Set-Cookie') | Where-Object { $_ -like '__Host-brigalow=*' })[0]
    $headers.Add('Cookie', $cookie.Split(';')[0])
    $headers.Add('X-CSRF-Token', [string] ($said | ConvertFrom-Json).csrf)
    $headers.Add('Origin', $site)
}
function Invoke-Brigalow {
    # One request. Waits while Brigalow is busy or the network is down, and stops for anything else.
    param([string] $Method, [string] $Path, [byte[]] $Body, [string] $Type = 'application/json', [int[]] $Expect = @(), [scriptblock] $WhileBusy)
    $failed = 0
    $signedInAgain = $false
    while ($true) {
        $request = New-Object Net.Http.HttpRequestMessage((New-Object Net.Http.HttpMethod($Method)), "$site/v1/orgs/$Organisation/$Path")
        if ($null -ne $Body) {
            $request.Content = New-Object Net.Http.ByteArrayContent(, $Body)
            $request.Content.Headers.ContentType = New-Object Net.Http.Headers.MediaTypeHeaderValue($Type)
        }
        $status = 0
        $bytes = [byte[]] @()
        try {
            $response = $client.SendAsync($request).GetAwaiter().GetResult()
            $status = [int] $response.StatusCode
            $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $response.Dispose()
        } catch {
            $why = $_.Exception.GetBaseException().Message
            $status = 0
        } finally {
            $request.Dispose()
        }
        if ($status -ge 200 -and $status -lt 300 -or $status -in $Expect) {
            return [pscustomobject] @{ Status = $status; Bytes = $bytes }
        }
        if ($status -eq 401 -and $asMe -and -not $signedInAgain) {
            # The session ended. The Azure CLI usually has a new proof ready without asking anyone anything.
            $signedInAgain = $true
            Connect-Person
        } elseif ($status -eq 429) {
            if ($WhileBusy) { & $WhileBusy } else { Start-Sleep -Seconds 10 }
        } elseif (($status -eq 0 -or $status -ge 500) -and $failed -lt 6) {
            $failed++
            Start-Sleep -Seconds (5 * $failed)
        } else {
            switch ($status) {
                0 { throw [StopSending] "Couldn't reach $site. $why" }
                401 {
                    if ($asMe) { throw [StopSending] 'Brigalow signed you out. An administrator may have changed your access.' }
                    throw [StopSending] 'Brigalow didn''t accept the token. It may have expired, or been turned off. Ask your administrator for a new one.'
                }
                403 { throw [StopSending] "$(if ($asMe) { 'Your account' } else { 'This token' }) isn't allowed to upload files. Ask your administrator." }
                404 { throw [StopSending] 'Brigalow doesn''t know that organisation or project, or you can''t use it. Check both IDs.' }
                default { throw [StopSending] "Brigalow stopped answering properly ($status)." }
            }
        }
    }
}
function ConvertTo-Body { param($Value) , [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Value -Compress)) }
function ConvertFrom-Answer { param($Answer) [Text.Encoding]::UTF8.GetString($Answer.Bytes) | ConvertFrom-Json }
function Get-Sha256 {
    param([byte[]] $Bytes)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $hasher.Dispose() }
}
function Save-State {
    # Written somewhere else first, so stopping half way through never loses it.
    [void] [IO.Directory]::CreateDirectory($target)
    $all = [ordered] @{ server = $site; organisation = "$Organisation"; project = "$Project"; folder = $source; batches = @($batches | ForEach-Object { $_.Id }) }
    [IO.File]::WriteAllText("$stateFile.new", (ConvertTo-Json $all))
    if ([IO.File]::Exists($stateFile)) { [IO.File]::Replace("$stateFile.new", $stateFile, [NullString]::Value) } else { [IO.File]::Move("$stateFile.new", $stateFile) }
}
function Protect-Cell {
    # Excel runs text that starts like a formula, and a file's name can be anything.
    param([string] $Text)
    '"' + $(if ($Text -match '^[=+\-@\t\r]') { "'" } else { '' }) + $Text.Replace('"', '""') + '"'
}
function Get-Place { param([string] $Path) [IO.Path]::Combine($target, $Path.Replace('/', $slash)) }

# Everything this run knows about each file: what's on this computer, and what Brigalow last said about it.
$files = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
$batches = New-Object Collections.Generic.List[object]
$missed = @()
# Signed copies saved by this run, and by earlier ones.
$saved = 0
$already = 0

function Update-Batch {
    # Asks what's happened to a batch, and saves any signed copies that are new. Gives back how many are still being checked.
    param($Batch)
    $answer = Invoke-Brigalow GET "folders/$($Batch.Id)" -Expect 404
    if ($answer.Status -eq 404) { $Batch.Gone = $true; return }
    $said = ConvertFrom-Answer $answer
    $Batch.Counts = $said.counts
    foreach ($one in $said.files) {
        # Only ever a file this computer has. An answer can't choose where anything is written.
        if (-not $files.ContainsKey($one.path)) { continue }
        $file = $files[$one.path]
        $file.Batch = $Batch
        $file.Answer = $one
        if ($one.status -ne 'signed' -or $file.Saved -or $one.sha256 -ne $file.Sha256) { continue }
        $place = Get-Place $file.Path
        $copy = Invoke-Brigalow GET "scripts/$($one.id)/signed" -Expect 404, 409, 410
        if ($copy.Status -ne 200) { continue }
        [void] [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($place))
        # A copy that was only half written is replaced next time, because it was never counted.
        [IO.File]::WriteAllBytes($place, $copy.Bytes)
        $file.Saved = $true
        $script:saved++
    }
}
function Show-Progress {
    param([string] $What)
    $done = $already + $saved
    Write-Progress -Activity "Signing $source" -Status "$What $done of $($files.Count) signed copies saved." -PercentComplete ([Math]::Min(100, 100 * $done / [Math]::Max(1, $files.Count)))
}
function Send-File {
    param($Batch, $File)
    $path = "folders/$($Batch.Id)/files?path=$([uri]::EscapeDataString($File.Path))"
    $body = [byte[]] @()
    if (-not $File.Send) { $path += '&skipped=not_sent' }
    elseif ($File.Size -gt $biggest) { $path += '&skipped=big' }
    else {
        try { $body = [IO.File]::ReadAllBytes($File.FullName) } catch { $path += '&skipped=unreadable' }
    }
    if ($body.Length) { $File.Sha256 = Get-Sha256 $body }
    # Brigalow only takes so many at a time. While it catches up, collect what's ready.
    $busyNow = { Update-Batch $Batch; Show-Progress 'Waiting for Brigalow to check earlier files.'; Start-Sleep -Seconds $Every }
    $answer = Invoke-Brigalow POST $path $body 'application/octet-stream' -Expect 413 -WhileBusy $busyNow
    if ($answer.Status -eq 413) {
        # Something between here and Brigalow has a lower limit.
        $answer = Invoke-Brigalow POST ($path + '&skipped=big') ([byte[]] @()) 'application/octet-stream' -WhileBusy $busyNow
    }
    $said = ConvertFrom-Answer $answer
    if ($said.result -eq 'kept') { $File.Note = $said.message }
    $File.Sent = $true
}

function Say { param([string] $Text) [Console]::Out.WriteLine($Text) }
$marked = @{}
function Write-Finding {
    # Each has to stay on one line, because Visual Studio Code turns a line into a mark in the script. It also keeps only
    # one for each place, so findings about the same line start a letter apart.
    param([string] $Path, $Line, [string] $Kind, [string] $Text)
    $at = [Math]::Max(1, [int] $Line)
    $code = if ($at -le $written.Count) { $written[$at - 1] } else { '' }
    $marked[$at] = 1 + $marked[$at]
    Say "${Path}($at,$($code.Length - $code.TrimStart().Length + $marked[$at])): ${Kind}: $(($Text -replace '\s+', ' ').Trim())"
}
function Send-OneFile {
    # Sends one file, or picks up where the last run left it. Gives back the exit code.
    param([string] $Path)
    if (-not [IO.File]::Exists($Path)) { throw [StopSending] "There's no file at $Path. Save it first." }
    $called = [IO.Path]::GetFileName($Path)
    if ([IO.Path]::GetExtension($Path) -notin $sendTypes) { throw [StopSending] "$called isn't a kind of file that can be sent from here. Use Brigalow's website for programs and installers." }
    if ((New-Object IO.FileInfo($Path)).Length -gt $biggest) { throw [StopSending] "$called is too big. The most is $($biggest / 1MB) MB." }
    $bytes = [IO.File]::ReadAllBytes($Path)
    $sha256 = Get-Sha256 $bytes
    # Its lines, to put each mark where the code starts. An Office file's lines are in its macros, not here.
    $isScript = [IO.Path]::GetExtension($Path) -in $scriptTypes
    $written = @(if ($isScript) { [IO.File]::ReadAllLines($Path) })
    # What was sent from here before, so that running this again collects a file a reviewer has approved. Each file has a
    # record of its own, because several can be sent at once.
    $record = [IO.Path]::Combine($target, '.sent', "$called.json")
    $place = Join-Path $target $called
    $last = @{ from = ''; id = ''; sha256 = ''; to = '' }
    if ([IO.File]::Exists($record)) {
        # One that's damaged says nothing, so the file is sent again.
        try { foreach ($one in ([IO.File]::ReadAllText($record) | ConvertFrom-Json).PSObject.Properties) { $last[$one.Name] = [string] $one.Value } } catch { $last.sha256 = '' }
    } elseif ([IO.File]::Exists($place)) {
        throw [StopSending] "There's already a file at $place, and it didn't come from here. Move it, then try again."
    }
    # In a folder of its own beside the original, it can only be about that one, even if someone moves them both.
    $from = if ($SignedFolder) { $Path } else { '..' }
    $to = "$site/$Organisation/$Project"
    if ($last.from -and $last.from -ne $from) { throw [StopSending] "$target already has a signed copy of $($last.from). Choose another folder with -SignedFolder." }
    $id = ''
    $said = $null
    if ($last.sha256 -eq $sha256 -and $last.to -eq $to -and $last.id -match '^[0-9a-f-]{36}$') {
        $answer = Invoke-Brigalow GET "scripts/$($last.id)" -Expect 400, 403, 404
        if ($answer.Status -eq 200) { $said = ConvertFrom-Answer $answer }
        # Some end without an answer, so it's worth asking again. And the record could be about another file altogether, if
        # it came with someone else's folder.
        if ($said -and $said.sha256 -eq $sha256 -and $said.status -notin 'failed', 'expired' -and -not $said.deleted_at) { $id = $last.id } else { $said = $null }
    }
    if (-not $id) {
        Say "Sending $called to $site"
        $query = "projects/$Project/scripts?name=$([uri]::EscapeDataString($called))"
        if ($Ticket) { $query += "&reference=$([uri]::EscapeDataString($Ticket))" }
        $answer = Invoke-Brigalow POST $query $bytes 'application/octet-stream' -Expect 413, 422
        if ($answer.Status -eq 413) { throw [StopSending] "$called is too big for Brigalow, or for something between here and there." }
        $made = ConvertFrom-Answer $answer
        if ($answer.Status -eq 422) {
            Write-Finding $Path 1 'error' $made.error
            return 3
        }
        $id = [string] [guid] $made.id
        foreach ($one in $made.warnings) { Write-Finding $Path 1 'info' $one.message }
        [void] [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($record))
        [IO.File]::WriteAllText($record, (ConvertTo-Json ([ordered] @{ from = $from; id = $id; sha256 = $sha256; to = $to })))
    }
    while (-not $said -or $said.status -in $busy) {
        if ($said) { Start-Sleep -Seconds $Every }
        $said = ConvertFrom-Answer (Invoke-Brigalow GET "scripts/$id")
    }
    $page = "$site/orgs/$Organisation/scripts/$id"
    foreach ($one in $(if ($said.verdict) { $said.verdict.reasons })) {
        # That a person has to decide isn't something the checks found.
        $kind = if ($one.rule -in 'macro-review', 'program-review', 'script-review', 'format-review') { 'info' } else { @{ high = 'error'; medium = 'warning' }[$one.severity] }
        if ($said.status -eq 'signed' -and $kind) { $kind = 'info' }
        Write-Finding $Path $(if ($isScript) { $one.line }) $(if ($kind) { $kind } else { 'info' }) $one.detail
    }
    if ($said.status -eq 'signed') {
        $copy = Invoke-Brigalow GET "scripts/$id/signed" -Expect 409, 410
        if ($copy.Status -ne 200) { throw [StopSending] "It was signed, but the copy can't be downloaded. See $page" }
        [IO.File]::WriteAllBytes($place, $copy.Bytes)
        Say "Signed. Use this copy, and keep changing your own: $place"
        if ($isScript -and (Get-Command Get-AuthenticodeSignature -ErrorAction Ignore)) {
            Say "Windows says the signature is: $((Get-AuthenticodeSignature -LiteralPath $place).Status)"
        }
        return 0
    }
    if ($said.status -eq 'awaiting_approval') {
        Say "A reviewer has to read it first. Run this again when they've decided. See $page"
        return 2
    }
    if ($said.status -eq 'rejected') {
        $no = @($said.decisions | Where-Object { $_ -and $_.decision -ne 'approve' })
        Write-Finding $Path 1 'error' "A reviewer said no. $(if ($no.Count) { $no[-1].reason })"
    }
    Say "It wasn't signed. See $page"
    3
}

$code = 1
$client = $null
$encoding = $null
$source = if ($OneFile) { $OneFile } else { $Folder }
try {
    if ($Server.Scheme -ne 'https' -and -not $Server.IsLoopback) { throw [StopSending] '-Server has to start with https://.' }
    $site = $Server.GetLeftPart([UriPartial]::Authority)
    $places = $ExecutionContext.SessionState.Path
    $source = $places.GetUnresolvedProviderPathFromPSPath($source).TrimEnd('\', '/')
    if ($OneFile) {
        $beside = [IO.Path]::GetDirectoryName($source)
        $target = if ($SignedFolder) { $places.GetUnresolvedProviderPathFromPSPath($SignedFolder).TrimEnd('\', '/') } else { Join-Path $beside 'Signed' }
        if ($target -eq $beside.TrimEnd('\', '/')) { throw [StopSending] 'Choose a -SignedFolder other than the one the file is in, or the signed copy would replace it.' }
        if ([IO.Directory]::Exists($target) -and -not $SignedFolder -and ([IO.File]::GetAttributes($target) -band [IO.FileAttributes]::ReparsePoint)) { throw [StopSending] "$target is a link to somewhere else. Remove it, then try again." }
    } else {
        if (-not [IO.Directory]::Exists($source)) { throw [StopSending] "$Folder isn't a folder." }
        $target = $places.GetUnresolvedProviderPathFromPSPath($SignedFolder).TrimEnd('\', '/')
    }
    $slash = [IO.Path]::DirectorySeparatorChar
    if (-not $OneFile) { foreach ($pair in @($source, $target), @($target, $source)) {
        if (($pair[0] + $slash).StartsWith($pair[1] + $slash, 'OrdinalIgnoreCase')) { throw [StopSending] 'Choose a -SignedFolder that isn''t inside -Folder, or around it.' }
    } }
    $stateFile = Join-Path $target 'brigalow.json'
    $report = Join-Path $target 'Signing results.csv'
    $state = $null
    if ($OneFile) {
        # Send-OneFile keeps its own record.
    } elseif ([IO.File]::Exists($stateFile)) {
        $state = [IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
        if ($state.server -ne $site -or $state.project -ne "$Project" -or $state.folder -ne $source) {
            throw [StopSending] "$target has the signed copies of $($state.folder), from $($state.server). Choose a new -SignedFolder."
        }
    } elseif ([IO.Directory]::Exists($target) -and @([IO.Directory]::GetFileSystemEntries($target)).Count) {
        throw [StopSending] "$target isn't empty. Choose a new folder with -SignedFolder."
    }

    $asMe = $Application -ne [guid]::Empty
    if (-not $asMe) {
        $token = $env:BRIGALOW_TOKEN
        if (-not $token) {
            $typed = Read-Host -Prompt 'API token' -AsSecureString
            $token = (New-Object Net.NetworkCredential('', $typed)).Password
        }
        $token = $token.Trim()
        if ($token -notmatch '^brg_[0-9a-f-]+\.\S+$') { throw [StopSending] 'That isn''t a Brigalow API token. It starts with brg_.' }
    }

    Add-Type -AssemblyName System.Net.Http
    if ($PSVersionTable.PSEdition -ne 'Core') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $handler = New-Object Net.Http.HttpClientHandler
    # Never sent on to another address, because the token would go with it.
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $client = New-Object Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromMinutes(5)
    if ($asMe) {
        Connect-Person
    } else {
        $client.DefaultRequestHeaders.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', $token)
        $token = $null
    }

    if ($OneFile) {
        # A path can have any letters in it, and Visual Studio Code has to recognise it.
        try { $encoding = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { $encoding = $null }
        $code = Send-OneFile $source
        exit $(if ($ForEditor) { 0 } else { $code })
    }

    # What's on this computer.
    $look = New-Object Collections.Generic.Stack[string]
    $look.Push($source)
    while ($look.Count) {
        $here = $look.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $here -Force -ErrorAction SilentlyContinue -ErrorVariable +missed) {
            if ($item.PSIsContainer) {
                # A link can lead back to where it started. Folders like these hold other people's code.
                if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Name -notin 'node_modules', '.git') { $look.Push($item.FullName) }
                continue
            }
            $type = $item.Extension.ToLowerInvariant()
            $send = $type -in $sendTypes
            if (-not ($send -or $type -in $listTypes) -or $item.Name.StartsWith('~$')) { continue }
            $path = $item.FullName.Substring($source.Length + 1).Replace('\', '/')
            $files[$path] = [pscustomobject] @{
                Path = $path; FullName = $item.FullName; Size = $item.Length; Send = $send
                Sha256 = ''; Batch = $null; Answer = $null; Saved = $false; Sent = $false; Note = ''
            }
        }
    }
    foreach ($one in $missed) { Write-Warning "Couldn't look in part of the folder: $($one.Exception.Message)" }
    if (-not @($files.Values | Where-Object { $_.Send }).Count) { throw [StopSending] "There's nothing in $source that Brigalow can sign." }

    # What was sent last time, and what's become of it.
    foreach ($id in $(if ($state) { $state.batches })) { $batches.Add([pscustomobject] @{ Id = $id; Gone = $false; Done = $false; Counts = $null }) }
    if ($batches.Count) {
        foreach ($file in $files.Values) {
            if (-not $file.Send -or $file.Size -gt $biggest) { continue }
            try { $file.Sha256 = Get-Sha256 ([IO.File]::ReadAllBytes($file.FullName)) } catch { continue }
        }
        # The last run may have saved a copy already. It's only worth having if the original hasn't changed since.
        if ([IO.File]::Exists($report)) {
            foreach ($row in Import-Csv -LiteralPath $report) {
                $path = $row.File -replace "^'(?=[=+\-@])"
                if ($files.ContainsKey($path) -and $row.Result -eq 'Signed' -and $row.'SHA-256 of the original' -eq $files[$path].Sha256 -and [IO.File]::Exists((Get-Place $path))) { $files[$path].Saved = $true; $already++ }
            }
        }
        foreach ($batch in $batches) { Show-Progress 'Looking at what was sent last time.'; Update-Batch $batch }
        # A new token can't see what an old one sent, so those start again.
        foreach ($batch in @($batches | Where-Object { $_.Gone })) { [void] $batches.Remove($batch) }
    }

    # Which files still have to go, and where.
    $isNew = @($files.Values | Where-Object { $_.Send -and -not $_.Saved -and -not $_.Batch } | Sort-Object Path)
    $listOnly = @(if (-not $batches.Count) { $files.Values | Where-Object { -not $_.Send } | Sort-Object Path })
    $go = @($isNew + $listOnly)
    $again = @($files.Values | Where-Object { $_.Send -and $_.Batch -and -not $_.Saved -and -not ($_.Answer.settled -and $_.Answer.sha256 -eq $_.Sha256) -and $_.Answer.status -notin $busy })
    $plan = New-Object Collections.Generic.List[object]
    foreach ($batch in $batches) {
        if (@($again | Where-Object { $_.Batch.Id -eq $batch.Id }).Count) {
            $plan.Add(@{ Batch = $batch; Files = @($files.Values | Where-Object { $_.Batch -and $_.Batch.Id -eq $batch.Id } | Sort-Object Path) })
        }
    }
    $many = [int] [Math]::Ceiling($go.Count / $BatchSize)
    $name = Split-Path -Leaf $source
    for ($n = 0; $n -lt $many; $n++) {
        $called = if ($many -eq 1) { $name } else { "$name, part $($n + 1) of $many" }
        $plan.Add(@{ Batch = $null; Name = $called; Files = @($go[($n * $BatchSize)..([Math]::Min($go.Count, ($n + 1) * $BatchSize) - 1)]) })
    }

    foreach ($step in $plan) {
        if ($step.Batch) {
            $batch = $step.Batch
            [void] (Invoke-Brigalow POST "folders/$($batch.Id)" (ConvertTo-Body @{ files = $step.Files.Count }))
        } else {
            $made = ConvertFrom-Answer (Invoke-Brigalow POST "projects/$Project/folders" (ConvertTo-Body @{ name = $step.Name; files = $step.Files.Count; reference = $Ticket }))
            $batch = [pscustomobject] @{ Id = [string] [guid] $made.id; Gone = $false; Done = $false; Counts = $null }
            $batches.Add($batch)
            Save-State
            "Sending $($step.Files.Count) files as `"$($step.Name)`". Watch it at $site/orgs/$Organisation/folders/$($batch.Id)"
        }
        $n = 0
        foreach ($file in $step.Files) {
            $n++
            Show-Progress "Sending $n of $($step.Files.Count)."
            if ($step.Batch -and ($file.Saved -or ($file.Answer.settled -and $file.Answer.sha256 -eq $file.Sha256) -or $file.Answer.status -in $busy)) { continue }
            Send-File $batch $file
        }
        [void] (Invoke-Brigalow POST "folders/$($batch.Id)" (ConvertTo-Body @{}))
        $batch.Done = $false
    }

    # Wait for the checks, but not for people.
    while ($true) {
        $left = 0
        foreach ($batch in $batches) {
            # One that's finished being checked only changes when a person decides something.
            if ($batch.Gone -or ($batch.Done -and $batch.Counts -and -not $batch.Counts.busy)) { continue }
            Update-Batch $batch
            $batch.Done = $true
            if (-not $batch.Gone) { $left += $batch.Counts.busy }
        }
        if (-not $left) { break }
        Show-Progress "Brigalow is checking $left files."
        Start-Sleep -Seconds $Every
    }

    $names = @{ scanning = 'Being checked'; signing = 'Being signed'; gating = 'Being signed'; awaiting_approval = 'Needs review'; signed = 'Signed'; blocked = 'Blocked'; rejected = 'Rejected'; expired = 'Not reviewed in time'; failed = 'Couldn''t finish'; left_out = 'Can''t be signed' }
    $counts = [ordered] @{}
    $rows = foreach ($file in $files.Values | Sort-Object Path) {
        $said = $file.Answer
        $result = if ($file.Send) { 'Not sent' } else { 'Can''t be signed' }
        $details = $file.Note
        $link = ''
        $trusted = ''
        if ($said) {
            $result = if ($names.ContainsKey($said.status)) { $names[$said.status] } else { $said.status }
            if (-not $details) { $details = $said.message }
            if ($said.id) { $link = "$site/orgs/$Organisation/scripts/$($said.id)" }
        }
        if ($file.Saved) {
            $result = 'Signed'
            if ([IO.Path]::GetExtension($file.Path) -in $scriptTypes -and (Get-Command Get-AuthenticodeSignature -ErrorAction Ignore)) {
                $trusted = [string] (Get-AuthenticodeSignature -LiteralPath (Get-Place $file.Path)).Status
            }
        } elseif ($result -eq 'Signed') {
            # Signed, but not here: it was changed after it was sent, or the copy couldn't be downloaded.
            $result = 'Couldn''t finish'
            $details = 'The signed copy couldn''t be downloaded. Run this again'
        }
        $counts[$result] = 1 + $counts[$result]
        ($file.Path, $result, $details, $trusted, $file.Sha256, $link | ForEach-Object { Protect-Cell $_ }) -join ','
    }
    $lines = @('"File","Result","Details","What Windows says here","SHA-256 of the original","Link"') + $rows
    [IO.File]::WriteAllLines($report, [string[]] $lines, (New-Object Text.UTF8Encoding($true)))

    Write-Progress -Activity "Signing $source" -Completed
    ''
    "$($files.Count) files. $saved new signed copies saved in $target"
    ''
    foreach ($result in $counts.Keys) { '{0,9:N0}  {1}' -f $counts[$result], $result }
    ''
    "Full report: $report"
    if ($counts['Needs review']) { "$($counts['Needs review']) need a reviewer. Run this again when they've decided." }
    $lost = @('Blocked', 'Rejected', 'Not reviewed in time', 'Couldn''t finish', 'Not sent' | Where-Object { $counts[$_] }).Count
    $code = if ($counts['Needs review']) { 2 } elseif ($lost) { 3 } else { 0 }
} catch [StopSending] {
    Write-Progress -Activity "Signing $source" -Completed
    Write-Host "$($_.Exception.Message)" -ForegroundColor Red
    if ($batches.Count) { Write-Host 'Nothing you sent is lost. Run the same command again to carry on.' }
} finally {
    if ($client) { $client.Dispose() }
    if ($encoding) { try { [Console]::OutputEncoding = $encoding } catch { $encoding = $null } }
}
exit $code
