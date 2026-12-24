# Adds up the sizes of the files in a folder. Sent by a build pipeline that signed in without a password.
param([string]$Folder = '.')
$files = Get-ChildItem -Path $Folder -File
$total = ($files | Measure-Object -Property Length -Sum).Sum
Write-Output "$($files.Count) files, $total bytes"
