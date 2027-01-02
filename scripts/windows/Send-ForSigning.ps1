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

With -Pipeline, it signs in as the build pipeline it's running in, with nothing to keep secret. Files that haven't changed
since they were last signed aren't sent again, so a person only approves each version once. It works in Azure DevOps, GitHub
Actions and GitLab, once your administrator has told Brigalow to trust the pipeline.

Without either, it needs an API token from your Brigalow administrator. Put the token in the BRIGALOW_TOKEN environment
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

.PARAMETER Pipeline
Signs in as the build pipeline this is running in. In Azure DevOps, the step also needs
SYSTEM_ACCESSTOKEN: $(System.AccessToken) under env. If the BRIGALOW_TOKEN environment variable has an API token, it uses that
instead, for build systems that can't say which pipeline is running.

.PARAMETER Exclude
Files to leave out, such as 'vendor/*' or 'tests/*'. With -Pipeline, every other PowerShell and Office file has to end up
signed by Brigalow, or the build fails.

.PARAMETER AllowWaiting
With -Pipeline, doesn't fail the build because a file is waiting for a reviewer. That file isn't in -SignedFolder yet. The
next build after it's approved collects it.

.PARAMETER Ticket
A change or ticket number to show with every file.

.PARAMETER RemoveSignatures
Takes the old signature off each script before sending it, for scripts you've signed before. Brigalow doesn't accept signed
ones, because a second signature would hide the first. Your own files don't change. Use it every time you send that folder.
Leave out a supplier's scripts with -Exclude, and trust the supplier's certificate instead. Office files don't need it.

.PARAMETER Patience
How many seconds to keep trying when Brigalow doesn't answer. It's 300, which is five minutes, unless you say otherwise.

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

    [Parameter(ParameterSetName = 'Folder')]
    [switch] $Pipeline,

    [Parameter(ParameterSetName = 'Folder')]
    [switch] $AllowWaiting,

    [Parameter(ParameterSetName = 'Folder')]
    [string[]] $Exclude = @(),

    [ValidateLength(0, 100)]
    [string] $Ticket = '',

    [switch] $RemoveSignatures,

    [Parameter(ParameterSetName = 'Folder')]
    [ValidateRange(1, 1000)]
    [int] $BatchSize = 1000,

    # How often to look for results, in seconds.
    [ValidateRange(1, 600)]
    [int] $Every = 15,

    [ValidateRange(0, 3600)]
    [int] $Patience = 300
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$scriptTypes = '.ps1', '.psm1', '.psd1', '.ps1xml'
$officeTypes = '.docm', '.dotm', '.xlsm', '.xltm', '.xlam', '.pptm', '.potm', '.ppam', '.ppsm'
$sendTypes = $scriptTypes + $officeTypes
# These can run things too, or hold something that can, but can't be sent from here. Brigalow's report lists them, so nobody
# forgets them. A test compares these lists with Brigalow's own.
$listTypes = '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.reg', '.scr', '.com',
    '.doc', '.dot', '.xls', '.xlt', '.xla', '.xlsb', '.ppt', '.pot', '.pps', '.ppa', '.exe', '.dll', '.ocx', '.msi',
    '.accdb', '.mdb', '.accde', '.mde', '.accda', '.otm', '.vsdm', '.vssm', '.vstm', '.mpp', '.mpt', '.py', '.pyw'
$biggest = 20MB
# That a person has to decide isn't something the checks found.
$reminders = 'macro-review', 'program-review', 'script-review', 'format-review'
$busy = 'scanning', 'signing', 'gating'
$waiting = $busy + 'awaiting_approval'
# A run that finds everything already signed sends nothing, so it says what it's for when it collects the copies.
$forTicket = if ($Ticket) { "?reference=$([uri]::EscapeDataString($Ticket))" } else { '' }

class StopSending : Exception { StopSending([string] $why) : base($why) {} }

# Which build system this is running in, if it's one that this knows how to talk to.
$system = if (-not $Pipeline) { '' } elseif ($env:TF_BUILD) { 'Azure' } elseif ($env:GITHUB_ACTIONS) { 'GitHub' } elseif ($env:GITLAB_CI) { 'GitLab' } else { 'Other' }
$identity = [pscustomobject] @{ Until = [DateTimeOffset]::MinValue; Facts = $null }

function Get-PipelineIdentity {
    # Proof from the build system of which pipeline this is. It lasts minutes, and isn't kept anywhere.
    if ($env:BRIGALOW_TOKEN -match '^brg_[0-9a-f-]+\.\S+$') { return $env:BRIGALOW_TOKEN }
    if ($env:SYSTEM_OIDCREQUESTURI) {
        if (-not $env:SYSTEM_ACCESSTOKEN) { throw [StopSending] 'This step can''t ask Azure DevOps who it is. Add this under the step''s env: SYSTEM_ACCESSTOKEN: $(System.AccessToken)' }
        return (Invoke-RestMethod -Method Post -Uri "$($env:SYSTEM_OIDCREQUESTURI)?api-version=7.1" -Headers @{ Authorization = "Bearer $env:SYSTEM_ACCESSTOKEN" } -ContentType 'application/json' -Body '' -UseBasicParsing).oidcToken
    }
    if ($env:ACTIONS_ID_TOKEN_REQUEST_URL) {
        return (Invoke-RestMethod -Uri "$($env:ACTIONS_ID_TOKEN_REQUEST_URL)&audience=brigalow:$Organisation" -Headers @{ Authorization = "Bearer $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN" } -UseBasicParsing).value
    }
    # GitLab puts it in a variable at the start of the job.
    if ($env:BRIGALOW_TOKEN -match '^[\w-]+\.[\w-]+\.[\w-]+$') { return $env:BRIGALOW_TOKEN }
    if ($env:GITHUB_ACTIONS) { throw [StopSending] 'This job can''t ask GitHub who it is. Add this to the job: permissions: id-token: write' }
    throw [StopSending] '-Pipeline works in Azure DevOps, GitHub Actions and GitLab. In GitLab, the job needs id_tokens, with one called BRIGALOW_TOKEN. Anywhere else, use a token instead.'
}
function Connect-Pipeline {
    # Gets a new one when the last is about to end.
    param([switch] $Now)
    if (-not $Now -and $identity.Until -gt [DateTimeOffset]::UtcNow.AddSeconds(90)) { return }
    for ($n = 1; $true; $n++) {
        try { $proof = [string] (Get-PipelineIdentity); break } catch [StopSending] { throw } catch {
            if ($n -eq 4) { throw [StopSending] "The build system didn't say who this pipeline is. $($_.Exception.GetBaseException().Message)" }
            Start-Sleep -Seconds (3 * $n)
        }
    }
    if ($proof.StartsWith('brg_')) {
        $identity.Until = [DateTimeOffset]::MaxValue
        $client.DefaultRequestHeaders.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', $proof)
        return
    }
    $part = $proof.Split('.')
    if ($part.Count -ne 3) { throw [StopSending] 'The build system didn''t say who this pipeline is.' }
    $middle = $part[1].Replace('-', '+').Replace('_', '/')
    $identity.Facts = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($middle.PadRight([int] ([Math]::Ceiling($middle.Length / 4) * 4), '='))) | ConvertFrom-Json
    $identity.Until = [DateTimeOffset]::FromUnixTimeSeconds([long] $identity.Facts.exp)
    $client.DefaultRequestHeaders.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', $proof)
}
function Get-Trust {
    # What an administrator adds to pipelines.json for this pipeline. None of it is secret.
    $names = switch ($system) {
        'Azure' { 'org_id', 'prj_id', 'def_id', 'rpo_id', 'rpo_ref' }
        'GitHub' { 'repository', 'repository_id', 'ref', 'workflow_ref', 'ref_protected' }
        default { 'project_path', 'project_id', 'ref', 'ref_type', 'ref_protected', 'pipeline_source' }
    }
    $trust = [ordered] @{}
    foreach ($name in $names) { if ($identity.Facts.PSObject.Properties[$name]) { $value = $identity.Facts.$name; $trust[$name] = if ($value -is [bool]) { ([string] $value).ToLowerInvariant() } else { [string] $value } } }
    "It says it's from $($identity.Facts.iss), and that these are its details:"
    ConvertTo-Json $trust
    if ($trust['ref_protected'] -eq 'false') { "$system says that nothing protects this branch or tag. Protect it first, and run this again." }
}
function Get-Number { param([int] $Count, [string] $Thing) "$Count $Thing$(if ($Count -ne 1) { 's' })" }
function Get-Field {
    param($Object, [string] $Name)
    if ($Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    $null
}
function Get-Detail {
    # What was found, and how to fix it if that's what blocked the file. Older versions of Brigalow don't say how.
    param($Said, $One)
    foreach ($fix in @(Get-Field $Said 'fixes')) {
        if ($fix -and $fix.rule -eq $One.rule -and $fix.line -eq $One.line) { return "$(([string] $One.detail).TrimEnd('.')). To fix it: $($fix.fix)" }
    }
    $One.detail
}
function Get-FailureText {
    # Stored failure codes in plain words, matching Brigalow's web pages.
    param([string] $Code)
    switch ($Code) {
        'scan_interrupted' { return 'The checks were interrupted.' }
        'antivirus_incomplete' { return 'The malware scan didn''t finish.' }
        { $_ -in 'scan_report_binding', 'scan_report_size', 'sandbox_report_invalid' } { return 'The sandbox sent back a result that couldn''t be trusted.' }
        { $_ -in 'signing_unavailable', 'store_unavailable', 'signing_request_failed', 'signing_or_timestamp_failed' } { return 'The signing service didn''t respond.' }
        { $_ -in 'signing_outcome_unknown', 'gate_interrupted' } { return 'Signing was interrupted.' }
        'macros_unreadable' { return 'The macros couldn''t be read.' }
        'program_unreadable' { return 'The file couldn''t be read.' }
        'threat_check_failed' { return 'The threat list check didn''t finish.' }
        'stopped_check_failed' { return 'Brigalow couldn''t find out whether this file was stopped before.' }
        'policy_changed' { return 'The signing policy changed while this was waiting.' }
        'gate_failed' { return 'A required automatic check failed.' }
        'release_window_required_or_exhausted' { return 'No release window was open.' }
        'withdrawn' { return 'Whoever sent it withdrew it in Brigalow, so it wasn''t signed.' }
        'key_off' {
            # A build's file can need two keys, and both end it the same way.
            if ($Pipeline) { return 'Your organisation has turned off the signing key, or the key for its build record. Its page in Brigalow says which.' }
            return 'Your organisation has turned off the signing key.'
        }
        'record_changed' { return 'What was waiting to be signed no longer matched what was uploaded and approved. Tell your administrator straight away.' }
        'approver_blocked' { return 'Someone who approved this is not an approver any more, so it needs a new decision.' }
        'certificate_expired' { return 'The signing certificate has expired.' }
        'certificate_revoked' { return 'The certificate authority has revoked the signing certificate.' }
        'revocation_unknown' { return 'Brigalow can''t tell whether the signing certificate was revoked.' }
        'timestamp_unavailable' { return 'The timestamp service isn''t available.' }
        'build_record_key_unavailable' { return 'The key for build records is off where your organisation keeps it, or can''t be reached.' }
        'timestamp_untrusted' { return 'The timestamp service sent an answer that couldn''t be trusted.' }
        { $_ -in 'intake_not_configured', 'intake_policy_invalid', 'key_binding', 'algorithm', 'unknown_policy_or_project' } { return 'The signing key or policy isn''t set up correctly.' }
        'role' { return 'This account isn''t allowed to use the signing policy.' }
        'scope' { return 'This build is set up for a signing policy that uploads don''t use now. That happens when the signing key is replaced. An administrator has to give it a new API token, or put the new policy in pipelines.json.' }
        { $_ -like 'claim:*' -or $_ -like '*_required' } { return 'This account isn''t allowed to use the signing policy.' }
        { $_ -like 'sandbox*' } { return 'The sandbox didn''t start, or stopped early.' }
        default { return 'Something went wrong before it could be signed.' }
    }
}
function Get-Plain {
    # Build systems obey some of what a step prints, wherever it is in a line. Nothing from a file's name, or from inside
    # one, may ever look like that. So in a build, only letters, numbers and ordinary punctuation are printed as they are.
    param([string] $Text)
    if (-not $Pipeline) { return $Text }
    # Curly quotes and long dashes become plain ones first, so Brigalow's own sentences stay readable.
    $Text = $Text -replace '[\u2018\u2019]', "'" -replace '[\u201c\u201d]', '"' -replace '[\u2013\u2014]', '-'
    $Text = $Text.Normalize([Text.NormalizationForm]::FormKC) -replace '[^\x20-\x7e\p{L}\p{N}\p{M}]', '?'
    $Text.Replace('##', '# #') -replace '^(\s*)::', '$1: :'
}
# Everything this prints goes through one of these two. Only the second can give a build system an order.
function Say { param([string] $Text) foreach ($line in $Text -split "`r?`n") { [Console]::Out.WriteLine((Get-Plain $line)) } }
function Send-Order { param([string] $Text) [Console]::Out.WriteLine($Text) }
function Wait-ForServer {
    # Waits a little after Brigalow didn't answer, which is usually over in a minute. Gives back nothing once it's been
    # long enough.
    param([Diagnostics.Stopwatch] $Away, [int] $Tries)
    $pause = [Math]::Min(30, 5 * $Tries)
    if ($Away.Elapsed.TotalSeconds + $pause -gt $Patience) { return $false }
    if ($Tries -eq 1) { Say 'Brigalow isn''t answering properly. Still trying.' }
    Start-Sleep -Seconds $pause
    $true
}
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
    $away = [Diagnostics.Stopwatch]::StartNew()
    for ($tries = 1; $true; $tries++) {
        $request = New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Post, "$site/auth/$Organisation/entra/cli")
        $request.Headers.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', "$proof".Trim())
        $status = 0
        try {
            $response = $client.SendAsync($request).GetAwaiter().GetResult()
            $said = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $status = [int] $response.StatusCode
        } catch {
            $why = $_.Exception.GetBaseException().Message
        } finally {
            $request.Dispose()
        }
        if (($status -ne 0 -and $status -lt 500) -or -not (Wait-ForServer $away $tries)) { break }
    }
    $proof = $null
    if ($status -eq 0) { throw [StopSending] "Couldn't reach $site. $why" }
    if ($status -ge 500) { throw [StopSending] "Brigalow isn't available just now ($status), so it couldn't sign you in. Nothing is wrong with your account. Try again in a few minutes, and tell your administrator if it keeps happening." }
    if ($status -ne 200) { throw [StopSending] "Brigalow didn't let you in ($status). Check that you can sign in to the website, and that the application and organisation IDs are right." }
    $cookie = @($response.Headers.GetValues('Set-Cookie') | Where-Object { $_ -like '__Host-brigalow=*' })[0]
    $headers.Add('Cookie', $cookie.Split(';')[0])
    $headers.Add('X-CSRF-Token', [string] ($said | ConvertFrom-Json).csrf)
    $headers.Add('Origin', $site)
}
function Invoke-Brigalow {
    # One request. Waits while Brigalow is busy or the network is down, and stops for anything else. Something can arrive
    # and only the answer be lost, so anything that mustn't be sent twice needs -Arrived, which gives back that answer.
    param([string] $Method, [string] $Path, [byte[]] $Body, [string] $Type = 'application/json', [int[]] $Expect = @(), [scriptblock] $WhileBusy, [scriptblock] $Arrived)
    $failed = 0
    $away = $null
    $signedInAgain = $false
    while ($true) {
        if ($Pipeline) { Connect-Pipeline }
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
        if ($status -eq 401 -and ($asMe -or $Pipeline) -and -not $signedInAgain) {
            # The session ended. The Azure CLI usually has a new proof ready without asking anyone anything.
            $signedInAgain = $true
            if ($Pipeline) { Connect-Pipeline -Now } else { Connect-Person }
        } elseif ($status -eq 429) {
            # It answered, so it's back.
            $failed = 0
            $away = $null
            if ($WhileBusy) { & $WhileBusy } else { Start-Sleep -Seconds 10 }
        } elseif (($status -eq 0 -or $status -ge 500) -and (Wait-ForServer $(if ($away) { $away } else { ($away = [Diagnostics.Stopwatch]::StartNew()) }) (++$failed))) {
            if ($Arrived) {
                $answer = & $Arrived
                if ($answer) { return $answer }
            }
        } else {
            switch ($status) {
                0 { throw [StopSending] "Couldn't reach $site. $why" }
                401 {
                    # An API token doesn't say which pipeline it's for, so there's nothing to give an administrator.
                    if ($Pipeline -and -not $identity.Facts) { throw [StopSending] 'Brigalow didn''t accept the token in BRIGALOW_TOKEN. It may have expired, or been turned off. Ask your administrator for a new one, and put it where your build system keeps this one.' }
                    if ($Pipeline) { throw [StopSending] "Brigalow doesn't trust this pipeline. Give your administrator what's below, so they can add it.`n$((Get-Trust) -join "`n")" }
                    if ($asMe) { throw [StopSending] 'Brigalow signed you out. An administrator may have changed your access.' }
                    throw [StopSending] 'Brigalow didn''t accept the token. It may have expired, or been turned off. Ask your administrator for a new one.'
                }
                403 { throw [StopSending] "$(if ($Pipeline) { 'This pipeline' } elseif ($asMe) { 'Your account' } else { 'This token' }) isn't allowed to upload files. Ask your administrator." }
                404 { throw [StopSending] 'Brigalow doesn''t know that organisation or project, or you can''t use it. Check both IDs.' }
                { $_ -ge 500 } { throw [StopSending] "Brigalow isn't answering properly ($status). Try again in a few minutes." }
                default { throw [StopSending] "Brigalow stopped answering properly ($status)." }
            }
        }
    }
}
function ConvertTo-Body { param($Value) , [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Value -Compress)) }
function ConvertFrom-Answer { param($Answer) [Text.Encoding]::UTF8.GetString($Answer.Bytes) | ConvertFrom-Json }
function Get-Unsigned {
    # A script without the signature at its end, or nothing if there isn't one. Only a whole signature is taken off, with
    # nothing else in it and nothing after it. Brigalow refuses anything else, and somebody should look at it.
    param([string] $Path, [byte[]] $Bytes)
    $type = [IO.Path]::GetExtension($Path)
    if ($type -notin $scriptTypes) { return }
    # Each byte or pair of bytes becomes one letter, so a place in the text is a place in the file.
    $wide = $Bytes.Length -ge 2 -and $Bytes[0] -eq 0xff -and $Bytes[1] -eq 0xfe
    $text = $(if ($wide) { [Text.Encoding]::Unicode } else { [Text.Encoding]::GetEncoding(28591) }).GetString($Bytes)
    $open, $shut = if ($type -eq '.ps1xml') { '<!-- ', ' -->' } else { '# ', '' }
    $at = $text.IndexOf("`n${open}SIG # Begin signature block", [StringComparison]::Ordinal)
    if ($at -lt 0) { return }
    # The line break before it was added with it.
    if ($at -gt 0 -and $text[$at - 1] -eq "`r") { $at-- }
    $whole = '\A\r?\n{0}SIG # Begin signature block{1}\r?\n(?:{0}[A-Za-z0-9+/=]+{1}\r?\n)+{0}SIG # End signature block{1}(?:\r?\n)?\z' -f $open, $shut
    if (-not [regex]::IsMatch($text.Substring($at), $whole)) { return }
    $left = New-Object byte[] $(if ($wide) { 2 * $at } else { $at })
    [Array]::Copy($Bytes, $left, $left.Length)
    , $left
}
function Test-SignedCopy {
    # Stops if a "signed copy" isn't the script that was sent, with a signature at its end. Something may be standing in for
    # Brigalow, or the address may be wrong. It could even be another script that really was signed, which Windows would run.
    # Brigalow rebuilds the macros in an Office file, so there's nothing here to compare one with. Windows checks those.
    param([string] $Path, [byte[]] $Bytes, [string] $Sha256)
    if ([IO.Path]::GetExtension($Path) -notin $scriptTypes) { return }
    $left = Get-Unsigned $Path $Bytes
    if ($left -and (Get-Sha256 $left) -eq $Sha256) { return }
    throw [StopSending] "What came back for $Path isn't the script that was sent, so it wasn't saved. Something may be standing in for Brigalow. Don't use any copies from this run. Check -Server, and tell your security team."
}
function Get-Signer {
    # Whose certificate an old signature was made with, where Windows can say.
    param([string] $Path)
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction Ignore)) { return '' }
    try { $by = (Get-AuthenticodeSignature -LiteralPath $Path).SignerCertificate } catch { return '' }
    if ($by) { $by.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) } else { '' }
}
function Show-Signers {
    # Somebody else's scripts are easy to miss in a big folder.
    param($These)
    $who = @{}
    foreach ($file in $These) { $by = Get-Signer $file.FullName; if ($by) { $who[$by] = 1 + $who[$by] } }
    if ($who.Count) { Say 'The old signatures are from:' }
    foreach ($by in $who.Keys | Sort-Object) { Say ('{0,9:N0}  {1}' -f $who[$by], $by) }
    Say 'Leave a supplier''s scripts out, with -Exclude. Trust the supplier''s certificate instead, so people can still see who wrote them.'
}
function Read-File {
    # What to send for a file, which is all of it unless its old signature is coming off.
    param([string] $Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($RemoveSignatures) {
        $left = Get-Unsigned $Path $bytes
        if ($null -ne $left) { $unsigned[$Path] = $true; $bytes = $left }
    }
    , $bytes
}
function Get-Sha256 {
    param([byte[]] $Bytes)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $hasher.Dispose() }
}
function Save-State {
    # A pipeline starts with nothing each time, and asks Brigalow what it knows instead.
    if ($Pipeline) { return }
    # Written somewhere else first, so stopping half way through never loses it.
    [void] [IO.Directory]::CreateDirectory($target)
    $all = [ordered] @{ server = $site; organisation = "$Organisation"; project = "$Project"; folder = $source; batches = @($batches | ForEach-Object { $_.Id }) }
    [IO.File]::WriteAllText("$stateFile.new", (ConvertTo-Json $all))
    if ([IO.File]::Exists($stateFile)) { [IO.File]::Replace("$stateFile.new", $stateFile, [NullString]::Value) } else { [IO.File]::Move("$stateFile.new", $stateFile) }
}
function Protect-Cell {
    # Excel runs text that starts like a formula, and a file's name can be anything.
    param([string] $Text)
    '"' + $(if ($Text -match '\A(\s*[=+\-@]|[\t\r\n])') { "'" } else { '' }) + $Text.Replace('"', '""') + '"'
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
        $copy = Invoke-Brigalow GET "scripts/$($one.id)/signed$forTicket" -Expect 404, 409, 410
        if ($copy.Status -ne 200) { continue }
        Test-SignedCopy $file.Path $copy.Bytes $file.Sha256
        [void] [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($place))
        # A copy that was only half written is replaced next time, because it was never counted.
        [IO.File]::WriteAllBytes($place, $copy.Bytes)
        $file.Saved = $true
        $script:saved++
    }
}
function Update-Known {
    # Asks what's become of files this pipeline has sent before, by what's in them, and saves the signed copies.
    param($Some)
    for ($n = 0; $n -lt $Some.Count; $n += 500) {
        $part = @($Some[$n..([Math]::Min($Some.Count, $n + 500) - 1)])
        $ask = @($part | ForEach-Object { @{ name = [IO.Path]::GetFileName($_.FullName); sha256 = $_.Sha256 } })
        $said = @((ConvertFrom-Answer (Invoke-Brigalow POST "projects/$Project/scripts/known" (ConvertTo-Body @{ files = $ask }))).files)
        $known = @{}
        foreach ($one in $said) { $known["$($one.name)|$($one.sha256)"] = $one }
        foreach ($file in $part) {
            $file.Answer = $known["$([IO.Path]::GetFileName($file.FullName))|$($file.Sha256)"]
            if (-not $file.Answer -or $file.Answer.status -ne 'signed' -or $file.Saved) { continue }
            $place = Get-Place $file.Path
            $copy = Invoke-Brigalow GET "scripts/$([guid] $file.Answer.id)/signed$forTicket" -Expect 404, 409, 410
            if ($copy.Status -ne 200) {
                if ($copy.Status -eq 409) {
                    $check = Invoke-Brigalow GET "scripts/$([guid] $file.Answer.id)" -Expect 400, 403, 404
                    if ($check.Status -eq 200) {
                        $latest = ConvertFrom-Answer $check
                        if ((Get-Field $latest 'blocked_since_signed') -eq $true -or $latest.status -eq 'blocked') {
                            $file.Answer.status = 'blocked'
                            continue
                        }
                    }
                }
                $file.Answer = $null
                continue
            }
            Test-SignedCopy $file.Path $copy.Bytes $file.Sha256
            [void] [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($place))
            [IO.File]::WriteAllBytes($place, $copy.Bytes)
            $file.Saved = $true
            $script:already++
        }
    }
}
function Write-Issue {
    # Puts a finding in the build's own list of errors and warnings, on the line it's about.
    param([string] $Path, $Line, [string] $Kind, [string] $Text)
    $top = if ($env:BUILD_SOURCESDIRECTORY) { $env:BUILD_SOURCESDIRECTORY } elseif ($env:GITHUB_WORKSPACE) { $env:GITHUB_WORKSPACE } elseif ($env:CI_PROJECT_DIR) { $env:CI_PROJECT_DIR } else { $source }
    $top = $top.TrimEnd('\', '/') + $slash
    if ($Path.StartsWith($top, 'OrdinalIgnoreCase')) { $Path = $Path.Substring($top.Length) }
    $Path = Get-Plain $Path.Replace('\', '/')
    $Text = Get-Plain ($Text -replace '\s+', ' ').Trim()
    $at = [Math]::Max(1, [int] $Line)
    if ($system -eq 'Azure') {
        $safe = { param($One) $One.Replace('%', '%AZP25').Replace(';', '%3B').Replace(']', '%5D') }
        Send-Order "##vso[task.logissue type=$Kind;sourcepath=$(& $safe $Path);linenumber=$at;columnnumber=1;]$(& $safe $Text)"
    } elseif ($system -eq 'GitHub') {
        Send-Order "::$Kind file=$($Path.Replace('%', '%25').Replace(':', '%3A').Replace(',', '%2C')),line=$at::$($Text.Replace('%', '%25'))"
    } else {
        Say "$Path($at): ${Kind}: $Text"
    }
}
function Show-Findings {
    # Why each file wasn't signed. Beyond the first 50, the report has them.
    foreach ($file in @($files.Values | Where-Object { $_.Answer -and $_.Answer.id -and -not $_.Saved } | Sort-Object Path | Select-Object -First 50)) {
        $said = ConvertFrom-Answer (Invoke-Brigalow GET "scripts/$([guid] $file.Answer.id)")
        if ((Get-Field $said 'blocked_since_signed') -eq $true) {
            Write-Issue $file.FullName 1 'error' 'This file was blocked after it was signed. Don''t use it.'
            continue
        }
        $verdict = Get-Field $said 'verdict'
        $found = @(if ($verdict) { $verdict.reasons | Where-Object { $_.rule -notin $reminders -and $_.severity -in 'high', 'medium' } })
        foreach ($one in $found) { Write-Issue $file.FullName $(if ($scriptTypes -contains [IO.Path]::GetExtension($file.Path)) { $one.line }) $(if ($one.severity -eq 'high') { 'error' } else { 'warning' }) (Get-Detail $said $one) }
        $no = @((Get-Field $said 'decisions') | Where-Object { $_ -and $_.decision -ne 'approve' })
        if ($said.status -eq 'rejected' -and $no.Count) { Write-Issue $file.FullName 1 'error' "A reviewer said no. $($no[-1].reason)" }
        elseif ($said.status -eq 'failed' -or ($said.status -eq 'rejected' -and -not $no.Count)) { Write-Issue $file.FullName 1 'error' (Get-FailureText ([string] (Get-Field $said 'failure'))) }
        elseif ($said.status -eq 'expired') { Write-Issue $file.FullName 1 'error' 'Nobody made a decision in time.' }
        elseif ($said.status -eq 'awaiting_approval' -and (Get-Field $said 'waiting_for')) { Write-Issue $file.FullName 1 'warning' (Get-WaitText $said.waiting_for) }
        elseif ($said.status -eq 'awaiting_approval' -and -not $found.Count) { Write-Issue $file.FullName 1 'warning' 'A reviewer has to read this file' }
        elseif ($said.status -eq 'blocked' -and -not @($found | Where-Object { $_.severity -eq 'high' }).Count) { Write-Issue $file.FullName 1 'error' 'Brigalow blocked this file.' }
        elseif ($said.status -eq 'signed' -and $file.Answer.status -eq 'awaiting_approval') { Write-Issue $file.FullName 1 'warning' 'A reviewer has just approved this. Run the build again to collect the signed copy.' }
        elseif ($said.status -eq 'signed' -and $said.sha256 -ne $file.Sha256 -and -not $file.Note) { Write-Issue $file.FullName 1 'error' 'Something else has been sent in this file''s place, so it wasn''t collected. Run the build again. If this keeps happening, tell your administrator, because someone else may be using this pipeline''s identity.' }
        elseif ($said.status -eq 'signed') { Write-Issue $file.FullName 1 'error' 'The signed copy couldn''t be downloaded.' }
    }
}
function Get-WaitText {
    # An approved file that can't be signed yet, because Brigalow can't reach a service.
    param([string] $For)
    "$For Brigalow keeps trying by itself for 24 hours, and nobody has to approve it again. Run this again later to collect it."
}
function Write-Summary {
    # A page of results, shown with the build.
    param($Rows)
    $plain = { param($One) (Get-Plain $One) -replace '([\\`*_{}\[\]<>()#|!])', '\$1' }
    $lines = @('## Scripts signed by Brigalow', '', '| Result | Files |', '| --- | --- |') + @($counts.Keys | ForEach-Object { "| $_ | $($counts[$_]) |" })
    $rest = @($Rows | Where-Object { $_.Result -ne 'Signed' })
    if ($rest.Count) { $lines += @('', '| File | Result | |', '| --- | --- | --- |') + @($rest | Select-Object -First 200 | ForEach-Object { "| $(& $plain $_.Path) | $($_.Result) | $(if ($_.Link) { "[Open it in Brigalow]($($_.Link))" }) |" }) }
    $text = ($lines -join "`n") + "`n"
    if ($system -eq 'GitHub' -and $env:GITHUB_STEP_SUMMARY) { [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, $text) }
    if ($system -eq 'Azure') {
        $page = Join-Path $(if ($env:AGENT_TEMPDIRECTORY) { $env:AGENT_TEMPDIRECTORY } else { [IO.Path]::GetTempPath() }) 'Brigalow.md'
        [IO.File]::WriteAllText($page, $text)
        Send-Order "##vso[task.uploadsummary]$page"
    }
}
function Show-Progress {
    param([string] $What)
    # Nobody's watching a build, and its log would fill up.
    if ($Pipeline) { return }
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
        try { $body = Read-File $File.FullName } catch { $path += '&skipped=unreadable' }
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

$marked = @{}
# Files sent without the signature they had.
$unsigned = @{}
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
    $bytes = Read-File $Path
    if ($unsigned.Count) { Say "Sending $called without its old signature. Your own file hasn't changed." }
    $sha256 = Get-Sha256 $bytes
    # Its lines, to put each mark where the code starts. An Office file's lines are in its macros, not here.
    $isScript = [IO.Path]::GetExtension($Path) -in $scriptTypes
    $written = @(if ($isScript) { [IO.File]::ReadAllLines($Path) })
    # What was sent from here before, so that running this again collects a file a reviewer has approved. Each file has a
    # record of its own, because several can be sent at once.
    $record = [IO.Path]::Combine($target, '.sent', "$called.json")
    $place = Join-Path $target $called
    $last = @{ from = ''; id = ''; sha256 = ''; to = ''; before = '' }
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
    $reused = $false
    if ($last.sha256 -eq $sha256 -and $last.to -eq $to -and $last.id -match '^[0-9a-f-]{36}$') {
        $answer = Invoke-Brigalow GET "scripts/$($last.id)" -Expect 400, 403, 404
        if ($answer.Status -eq 200) { $said = ConvertFrom-Answer $answer }
        # Some end without an answer, so it's worth asking again. And the record could be about another file altogether, if
        # it came with someone else's folder.
        if ($said -and $said.sha256 -eq $sha256 -and ((Get-Field $said 'blocked_since_signed') -eq $true -or ($said.status -notin 'failed', 'expired' -and -not (Get-Field $said 'deleted_at')))) {
            $id = $last.id
            $reused = $true
        } else {
            $said = $null
        }
    }
    $copy = $null
    # What Brigalow has of this file already, by its name and what's in it, and only what this account sent.
    $known = {
        $asked = Invoke-Brigalow POST "projects/$Project/scripts/known" (ConvertTo-Body @{ files = @(@{ name = $called; sha256 = $sha256 }) }) -Expect 404
        if ($asked.Status -ne 404) { (ConvertFrom-Answer $asked).files | Where-Object { $_ } | ForEach-Object { [string] $_.id } }
    }
    # Whether it has a new one, for when the answer to sending it was lost. An older one had a reason to be sent again.
    $before = @(([string] $last.before).Split(' ') | Where-Object { $_ })
    $arrived = {
        $new = @(& $known | Where-Object { $_ -notin $before })
        if ($new.Count) { [pscustomobject] @{ Status = 202; Bytes = (ConvertTo-Body @{ id = $new[0]; warnings = @() }) } }
    }
    $remember = {
        param([string] $Id)
        [void] [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($record))
        [IO.File]::WriteAllText($record, (ConvertTo-Json ([ordered] @{ from = $from; id = $Id; sha256 = $sha256; to = $to; before = $before -join ' ' })))
    }
    if (-not $id -and $last.sha256 -eq $sha256 -and $last.to -eq $to -and -not $last.id) {
        # The last run stopped without hearing whether it arrived.
        $answer = & $arrived
        if ($answer) { $id = [string] [guid] (ConvertFrom-Answer $answer).id; & $remember $id }
    }
    while ($true) {
        if (-not $id) {
            Say "Sending $called to $site"
            $before = @(& $known)
            & $remember ''
            $query = "projects/$Project/scripts?name=$([uri]::EscapeDataString($called))"
            if ($Ticket) { $query += "&reference=$([uri]::EscapeDataString($Ticket))" }
            $answer = Invoke-Brigalow POST $query $bytes 'application/octet-stream' -Expect 413, 422 -Arrived $arrived
            if ($answer.Status -eq 413) { throw [StopSending] "$called is too big for Brigalow, or for something between here and there." }
            $made = ConvertFrom-Answer $answer
            if ($answer.Status -eq 422) {
                Write-Finding $Path 1 'error' $made.error
                return 3
            }
            $id = [string] [guid] $made.id
            foreach ($one in $made.warnings) { Write-Finding $Path 1 'info' $one.message }
            & $remember $id
        }
        while (-not $said -or $said.status -in $busy) {
            if ($said) { Start-Sleep -Seconds $Every }
            $said = ConvertFrom-Answer (Invoke-Brigalow GET "scripts/$id")
        }
        if ($said.status -eq 'signed' -and -not ((Get-Field $said 'blocked_since_signed') -eq $true)) {
            $copy = Invoke-Brigalow GET "scripts/$id/signed$forTicket" -Expect 409, 410
            if ($copy.Status -eq 200) { break }
            # A 409 can mean the key that signed this copy was turned off, or that the file was blocked since.
            if ($copy.Status -eq 409) {
                $check = Invoke-Brigalow GET "scripts/$id" -Expect 400, 403, 404
                if ($check.Status -eq 200) {
                    $said = ConvertFrom-Answer $check
                    if ($reused -and $said.status -eq 'signed' -and -not ((Get-Field $said 'blocked_since_signed') -eq $true)) {
                        $id = ''
                        $said = $null
                        $copy = $null
                        $reused = $false
                        continue
                    }
                }
            }
        }
        break
    }
    $page = "$site/orgs/$Organisation/scripts/$id"
    $blockedSince = (Get-Field $said 'blocked_since_signed') -eq $true
    $verdict = Get-Field $said 'verdict'
    foreach ($one in $(if ($verdict) { $verdict.reasons })) {
        $kind = if ($one.rule -in $reminders) { 'info' } else { @{ high = 'error'; medium = 'warning' }[$one.severity] }
        if (($said.status -eq 'signed' -or $blockedSince) -and $kind) { $kind = 'info' }
        Write-Finding $Path $(if ($isScript) { $one.line }) $(if ($kind) { $kind } else { 'info' }) (Get-Detail $said $one)
    }
    if ($blockedSince) {
        Write-Finding $Path 1 'error' 'This file was blocked after it was signed. Don''t use it.'
        Say "This file was blocked after it was signed. Don't use it. See $page"
        return 3
    }
    if ($said.status -eq 'signed') {
        if (-not $copy -or $copy.Status -ne 200) { throw [StopSending] "It was signed, but the copy can't be downloaded. See $page" }
        Test-SignedCopy $called $copy.Bytes $sha256
        [void] [IO.Directory]::CreateDirectory($target)
        [IO.File]::WriteAllBytes($place, $copy.Bytes)
        Say "Signed. Use this copy, and keep changing your own: $place"
        if ($isScript -and (Get-Command Get-AuthenticodeSignature -ErrorAction Ignore)) {
            Say "Windows says the signature is: $((Get-AuthenticodeSignature -LiteralPath $place).Status)"
        }
        return 0
    }
    if ($said.status -eq 'awaiting_approval' -and (Get-Field $said 'waiting_for')) {
        Say "$(Get-WaitText $said.waiting_for) See $page"
        return 2
    }
    if ($said.status -eq 'awaiting_approval') {
        Say "A reviewer has to read it first. Run this again when they've decided. See $page"
        return 2
    }
    $no = @((Get-Field $said 'decisions') | Where-Object { $_ -and $_.decision -ne 'approve' })
    if ($said.status -eq 'rejected' -and $no.Count) {
        Write-Finding $Path 1 'error' "A reviewer said no. $($no[-1].reason)"
    } elseif ($said.status -eq 'failed' -or ($said.status -eq 'rejected' -and -not $no.Count)) {
        Write-Finding $Path 1 'error' (Get-FailureText ([string] (Get-Field $said 'failure')))
    } elseif ($said.status -eq 'expired') {
        Write-Finding $Path 1 'error' 'Nobody made a decision in time.'
    } elseif ($said.status -eq 'blocked' -and -not @(if ($verdict) { $verdict.reasons | Where-Object { $_.rule -notin $reminders -and $_.severity -eq 'high' } }).Count) {
        Write-Finding $Path 1 'error' 'Brigalow blocked this file.'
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
    if ($asMe -and $Pipeline) { throw [StopSending] 'Use -Pipeline or -Application, not both.' }
    if (-not $asMe -and -not $Pipeline) {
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
    if ($Pipeline) {
        Connect-Pipeline
    } elseif ($asMe) {
        Connect-Person
    } else {
        $client.DefaultRequestHeaders.Authorization = New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer', $token)
        $token = $null
    }

    if ($OneFile -or $Pipeline) {
        # A path can have any letters in it, and an editor or a build system has to recognise it.
        try { $encoding = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { $encoding = $null }
    }
    if ($OneFile) {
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
            # A pipeline keeps this script beside the ones it signs.
            if ($Pipeline -and $item.FullName -eq $PSCommandPath) { continue }
            $path = $item.FullName.Substring($source.Length + 1).Replace('\', '/')
            if (@($Exclude | ForEach-Object { $_ -split ',' } | Where-Object { $_.Trim() -and $path -like $_.Trim() }).Count) { continue }
            if ($files.ContainsKey($path)) { throw [StopSending] "Two files have names that Windows can't tell apart: $path. Rename one of them." }
            # A link could lead to anything on the build agent.
            $link = $Pipeline -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
            $files[$path] = [pscustomobject] @{
                Path = $path; FullName = $item.FullName; Size = $item.Length; Send = $send -and -not $link; Type = $send
                Sha256 = ''; Batch = $null; Answer = $null; Saved = $false; Sent = $false; Note = $(if ($link) { 'It''s a link to another file.' } else { '' })
            }
        }
    }
    foreach ($one in $missed) {
        if ($Pipeline) { Write-Issue $source 1 'error' "Couldn't look in part of the folder: $($one.Exception.Message)" } else { Write-Warning "Couldn't look in part of the folder: $($one.Exception.Message)" }
    }
    if (-not @($files.Values | Where-Object { $_.Send }).Count) { throw [StopSending] "There's nothing in $source that Brigalow can sign." }

    # What was sent last time, and what's become of it.
    foreach ($id in $(if ($state) { $state.batches })) { $batches.Add([pscustomobject] @{ Id = $id; Gone = $false; Done = $false; Counts = $null }) }
    if ($batches.Count) {
        foreach ($file in $files.Values) {
            if (-not $file.Send -or $file.Size -gt $biggest) { continue }
            try { $file.Sha256 = Get-Sha256 (Read-File $file.FullName) } catch { continue }
        }
        # The last run may have saved a copy already. It's only worth having if the original hasn't changed since.
        if ([IO.File]::Exists($report)) {
            foreach ($row in Import-Csv -LiteralPath $report) {
                $path = if ($files.ContainsKey($row.File)) { $row.File } else { $row.File -replace "\A'(?=\s*[=+\-@]|[\t\r\n])" }
                if ($files.ContainsKey($path) -and $row.Result -eq 'Signed' -and $row.'SHA-256 of the original' -eq $files[$path].Sha256 -and [IO.File]::Exists((Get-Place $path))) { $files[$path].Saved = $true; $already++ }
            }
        }
        foreach ($batch in $batches) { Show-Progress 'Looking at what was sent last time.'; Update-Batch $batch }
        # A new token can't see what an old one sent, so those start again.
        foreach ($batch in @($batches | Where-Object { $_.Gone })) { [void] $batches.Remove($batch) }
    }

    if ($Pipeline) {
        foreach ($file in $files.Values) {
            if (-not $file.Send -or $file.Size -gt $biggest) { continue }
            try { $file.Sha256 = Get-Sha256 (Read-File $file.FullName) } catch { continue }
        }
        Update-Known @($files.Values | Where-Object { $_.Sha256 })
        Say "Already signed, and not changed since: $already of $(Get-Number @($files.Values | Where-Object { $_.Send }).Count 'file')."
    }

    # Which files still have to go, and where.
    $isNew = @($files.Values | Where-Object { $_.Send -and -not $_.Saved -and -not $_.Batch -and -not $_.Answer } | Sort-Object Path)
    $listOnly = @(if (-not $batches.Count -and -not $Pipeline) { $files.Values | Where-Object { -not $_.Send } | Sort-Object Path })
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
    # The folder a build checks files out to has a name like "s", which tells a reviewer nothing.
    if ($system -eq 'Azure') { $name = "$env:BUILD_REPOSITORY_NAME, build $env:BUILD_BUILDNUMBER" }
    if ($system -eq 'GitHub') { $name = "$env:GITHUB_REPOSITORY, run $env:GITHUB_RUN_NUMBER" }
    if ($system -eq 'GitLab' -and $env:CI_PROJECT_PATH) { $name = if ($env:CI_PIPELINE_ID) { "$env:CI_PROJECT_PATH, pipeline $env:CI_PIPELINE_ID" } else { $env:CI_PROJECT_PATH } }
    $name = ($name -replace '[^\w .,()-]', ' ').Trim()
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
            Say "Sending $(Get-Number $step.Files.Count 'file') as `"$($step.Name)`". Watch it at $site/orgs/$Organisation/folders/$($batch.Id)"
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
    $looked = $false
    while ($true) {
        $left = 0
        foreach ($batch in $batches) {
            # One that's finished being checked only changes when a person decides something.
            if ($batch.Gone -or ($batch.Done -and $batch.Counts -and -not $batch.Counts.busy)) { continue }
            Update-Batch $batch
            $batch.Done = $true
            if (-not $batch.Gone) { $left += $batch.Counts.busy }
        }
        # Files an earlier build sent, that were still being checked.
        $old = @($files.Values | Where-Object { $_.Answer -and -not $_.Batch -and $_.Answer.status -in $busy })
        if ($old.Count) { Update-Known $old; $left += @($old | Where-Object { $_.Answer -and $_.Answer.status -in $busy }).Count }
        if (-not $left) {
            if ($looked) { break }
            $looked = $true
            # A reviewer may have decided while the others were being checked, so this looks once more before it says how it
            # went. One that's been approved this second is still being signed, and that's worth waiting for.
            $undecided = @($files.Values | Where-Object { $_.Answer -and -not $_.Saved -and $_.Answer.status -eq 'awaiting_approval' })
            $old = @($undecided | Where-Object { -not $_.Batch })
            if ($old.Count) { Update-Known $old }
            foreach ($id in @($undecided | Where-Object { $_.Batch } | ForEach-Object { $_.Batch.Id } | Select-Object -Unique)) {
                Update-Batch @($batches | Where-Object { $_.Id -eq $id })[0]
            }
            $left = @($undecided | Where-Object { $_.Answer -and $_.Answer.status -in $busy }).Count
            if (-not $left) { break }
        }
        Show-Progress "Brigalow is checking $left files."
        Start-Sleep -Seconds $Every
    }

    $names = @{ scanning = 'Being checked'; signing = 'Being signed'; gating = 'Being signed'; awaiting_approval = 'Needs review'; signed = 'Signed'; blocked = 'Blocked'; rejected = 'Rejected'; expired = 'Not reviewed in time'; failed = 'Couldn''t finish'; left_out = 'Can''t be signed' }
    # Scripts that would go if their old signatures came off, or did last time.
    $held = New-Object Collections.Generic.List[object]
    $counts = [ordered] @{}
    $all = New-Object Collections.Generic.List[object]
    $rows = foreach ($file in $files.Values | Sort-Object Path) {
        $said = $file.Answer
        $result = if ($file.Send) { 'Not sent' } else { 'Can''t be signed' }
        $details = $file.Note
        $link = ''
        $trusted = ''
        if ($said) {
            $result = if ($names.ContainsKey($said.status)) { $names[$said.status] } else { $said.status }
            if ($said.status -eq 'awaiting_approval' -and (Get-Field $said 'waiting_for')) { $result = 'Waiting for a service' }
            if (-not $details) { $details = $said.message }
            if ($said.id) { $link = "$site/orgs/$Organisation/scripts/$($said.id)" }
        } elseif (-not $file.Send -and -not $details) {
            # Only the first run tells Brigalow about these, and a build never does.
            $details = 'This tool doesn''t send this kind of file. Brigalow didn''t check it'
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
        if (-not $RemoveSignatures -and -not $file.Saved -and $said -and $file.Size -le $biggest -and ($said.status -eq 'left_out' -or $said.sha256 -ne $file.Sha256)) {
            try { $isOld = $null -ne (Get-Unsigned $file.FullName ([IO.File]::ReadAllBytes($file.FullName))) } catch { $isOld = $false }
            if ($isOld) {
                $held.Add($file)
                if ($said.status -ne 'left_out') { $details = 'It was sent without its old signature last time. Add -RemoveSignatures again' }
            }
        }
        if ($unsigned.ContainsKey($file.FullName) -and $said) {
            $by = Get-Signer $file.FullName
            $details = (@($details, "Sent without its old signature$(if ($by) { " from $by" })") | Where-Object { $_ }) -join '. '
        }
        $counts[$result] = 1 + $counts[$result]
        $all.Add([pscustomobject] @{ Path = $file.Path; Result = $result; Link = $link })
        ($file.Path, $result, $details, $trusted, $file.Sha256, $link | ForEach-Object { Protect-Cell $_ }) -join ','
    }
    $lines = @('"File","Result","Details","What Windows says here","SHA-256 of the original","Link"') + $rows
    [void] [IO.Directory]::CreateDirectory($target)
    [IO.File]::WriteAllLines($report, [string[]] $lines, (New-Object Text.UTF8Encoding($true)))

    Write-Progress -Activity "Signing $source" -Completed
    Say ''
    if (-not $Pipeline) { Say "$(Get-Number $files.Count 'file'). $saved new signed $(if ($saved -eq 1) { 'copy' } else { 'copies' }) saved in $target" }
    elseif ($counts['Signed']) { Say "$($counts['Signed']) of $(Get-Number $files.Count 'file') signed. The signed copies are in $target" }
    else { Say "None of the $(Get-Number $files.Count 'file') could be signed yet." }
    Say ''
    foreach ($result in $counts.Keys) { Say ('{0,9:N0}  {1}' -f $counts[$result], $result) }
    Say ''
    Say "Full report: $report"
    if ($counts['Needs review']) { Say "$($counts['Needs review']) $(if ($counts['Needs review'] -eq 1) { 'needs' } else { 'need' }) a reviewer. Run this again when they've decided." }
    if ($counts['Waiting for a service']) { Say "$(Get-Number $counts['Waiting for a service'] 'file') can't be signed yet, because Brigalow can't reach a service it needs. It keeps trying for 24 hours, and nobody has to approve anything again. Run this again later." }
    $took = @($files.Values | Where-Object { $_.Sent -and $unsigned.ContainsKey($_.FullName) })
    if ($took.Count) {
        Say "$(Get-Number $took.Count 'script') went without $(if ($took.Count -eq 1) { 'its old signature' } else { 'their old signatures' }). Your own files haven't changed."
        Show-Signers $took
    }
    if ($held.Count) {
        Say "$(Get-Number $held.Count 'script') couldn't be sent because of an old signature. If your organisation wrote $(if ($held.Count -eq 1) { 'it' } else { 'them all' }), run this again with -RemoveSignatures."
        Show-Signers $held
    }
    if ($Pipeline) { Show-Findings; Write-Summary $all }
    $lost = @('Blocked', 'Rejected', 'Not reviewed in time', 'Couldn''t finish', 'Not sent' | Where-Object { $counts[$_] }).Count
    if ($Pipeline) {
        # Whatever's published next has to have every script in it, or somebody has to have said which ones to leave out.
        foreach ($file in @($files.Values | Where-Object { $_.Type -and -not $_.Saved -and -not ($_.Answer -and $_.Answer.id) } | Sort-Object Path)) {
            $why = if ($file.Note) { $file.Note } elseif ($file.Answer -and $file.Answer.message) { $file.Answer.message } else { 'It couldn''t be sent.' }
            Write-Issue $file.FullName 1 'error' "Not signed. $why To leave it out on purpose, add it to -Exclude."
            $lost++
        }
        if ($missed.Count) { $lost++ }
    }
    $code = if ($counts['Needs review'] -or $counts['Waiting for a service']) { 2 } elseif ($lost) { 3 } else { 0 }
    if ($AllowWaiting -and $code -eq 2 -and -not $lost) {
        $code = 0
        if ($system -eq 'Azure') { Send-Order '##vso[task.complete result=SucceededWithIssues;]Some files are waiting for a reviewer, or for a service' }
    }
} catch {
    # Whatever went wrong, it never looks as if it worked.
    $code = 1
    Write-Progress -Activity "Signing $source" -Completed
    $why = if ($_.Exception -is [StopSending]) { $_.Exception.Message } else { "Something went wrong at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.GetBaseException().Message)" }
    foreach ($line in $why -split "`r?`n") { Write-Host (Get-Plain $line) -ForegroundColor Red }
    if ($batches.Count) { Write-Host 'Nothing you sent is lost. Run the same command again to carry on.' }
} finally {
    if ($client) { $client.Dispose() }
    if ($encoding) { try { [Console]::OutputEncoding = $encoding } catch { $encoding = $null } }
}
exit $code
