param([string]$Name, [string]$VmName = 'HVLab-L2')
$ErrorActionPreference='Stop'
$cp = Get-VMCheckpoint -VMName $VmName -Name $Name -ErrorAction SilentlyContinue
$changed = $false
if (-not $cp) {
  $vm = Get-VM -Name $VmName
  if ([string]$vm.CheckpointType -ne 'Standard') {
    Set-VM -Name $VmName -CheckpointType Standard
  }
  Checkpoint-VM -Name $VmName -SnapshotName $Name
  $changed = $true
}
$cp2 = $null
$attempts = 0
$deadline = (Get-Date).AddSeconds(60)
do {
  $attempts++
  $cp2 = Get-VMCheckpoint -VMName $VmName -Name $Name -ErrorAction SilentlyContinue
  if (-not $cp2) { Start-Sleep -Seconds 2 }
} while (-not $cp2 -and (Get-Date) -lt $deadline)
[pscustomobject]@{ok=[bool]$cp2; resource='checkpoint'; vm_name=$VmName; name=$Name; changed=$changed; attempts=$attempts; ts=(Get-Date).ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
