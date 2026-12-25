# Stage a boot-time health check only. No registration and no computation.
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'AnotherNode1'
$exe = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$account = ([Security.Principal.SecurityIdentifier]'S-1-5-19').Translate([Security.Principal.NTAccount]).Value
$action = New-ScheduledTaskAction -Execute $exe -Argument (
    '-F "{0}\ssh_config" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ClearAllForwardings=yes -o ForwardAgent=no -o IdentitiesOnly=yes -T another-node1-health hostname' -f $dir)
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings
