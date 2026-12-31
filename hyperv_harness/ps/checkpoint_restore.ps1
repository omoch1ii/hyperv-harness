param([string]$Name, [string]$VmName = 'HVLab-L2')
$ErrorActionPreference='Stop'
$vm = Get-VM -Name $VmName
if ([string]$vm.State -ne 'Off') {
  Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2
}
Restore-VMCheckpoint -VMName $VmName -Name $Name -Confirm:$false
Start-VM -Name $VmName
$deadline = (Get-Date).AddSeconds(120)
do {
  Start-Sleep -Seconds 2
  $vm = Get-VM -Name $VmName
} while ([string]$vm.State -ne 'Running' -and (Get-Date) -lt $deadline)
[pscustomobject]@{ok=([string]$vm.State -eq 'Running'); action='restore'; vm_name=$VmName; name=$Name; state=[string]$vm.State; ts=(Get-Date).ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
