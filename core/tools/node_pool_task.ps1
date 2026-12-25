# Build a definition for the current interactive user. Registration is a separate release step.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$QueueDirectory,
    [Parameter(Mandatory)][string]$Database
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.User.Value -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') {
    throw 'Expected an interactive Windows user'
}
function Resolve-OperatorItem([string]$Path, [bool]$Directory = $false) {
    $item = Get-Item -Force -LiteralPath $Path
    if ($item.PSIsContainer -ne $Directory -or $item.FullName -notmatch '^[A-Za-z]:\\' -or
        $item.FullName -match '[%"\r\n]' -or $item.FullName.Substring(2).Contains(':')) {
        throw 'Expected a fixed local path'
    }
    for ($at = $item; $null -ne $at; $at = $(if ($at.PSIsContainer) {$at.Parent} else {$at.Directory})) {
        if ($at.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
    }
    $item.FullName
}
$exe = Resolve-OperatorItem $Python
if ([IO.Path]::GetFileName($exe) -notin @('python.exe','pythonw.exe')) { throw 'Expected installed Python' }
$folder = Resolve-OperatorItem $QueueDirectory $true
$worker = Resolve-OperatorItem (Join-Path $PSScriptRoot 'node_pool.py')
$db = Resolve-OperatorItem $Database
$policy = Resolve-OperatorItem (Join-Path $folder 'policy.json')
$profile = Resolve-OperatorItem (Join-Path $folder 'ssh_config')
$status = Resolve-OperatorItem (Join-Path $folder 'status') $true
if ($db -in @($policy,$profile,$worker,$exe,"$folder\drain","$status\trial-status.json")) {
    throw 'Database path conflict'
}
$arguments = '-I -B "{0}" --db "{1}" --auto-policy "{2}" --profile "{3}" --drain-file "{4}\drain" --status-dir "{5}"' -f $worker,$db,$policy,$profile,$folder,$status
$action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $folder
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings
