# Reads many scripts with the same rules, one after another. The scripts are parsed, never run.
param([Parameter(Mandatory)][string]$Folder)
foreach ($file in [IO.Directory]::GetFiles($Folder) | Sort-Object) {
    if ([IO.Path]::GetExtension($file) -notin '.ps1', '.psm1', '.psd1', '.ps1xml') { continue }
    # One that can't be read says nothing, and Brigalow takes that as "not checked".
    try { $answer = & "$PSScriptRoot/analyse.ps1" $file } catch { continue }
    [Console]::Out.WriteLine("$([IO.Path]::GetFileName($file))`t$answer")
    [Console]::Out.Flush()
}
