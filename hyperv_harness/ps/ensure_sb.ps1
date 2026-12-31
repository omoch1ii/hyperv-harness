param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('on', 'off')]
  [string]$Mode,
  [string]$VmName = 'HVLab-L2'
)
$ErrorActionPreference='Stop'
$fw = Get-VMFirmware -VMName $VmName
$prev = [string]$fw.SecureBoot
if ($Mode -eq 'off') {
  if ($prev -ne 'Off') { Set-VMFirmware -VMName $VmName -EnableSecureBoot Off }
  $cur = [string](Get-VMFirmware -VMName $VmName).SecureBoot
  [pscustomobject]@{ok=($cur -eq 'Off'); resource='secureboot-off'; vm_name=$VmName; previous=$prev; current=$cur; changed=($prev -ne $cur); ts=(Get-Date).ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
} else {
  if ($prev -ne 'On') { Set-VMFirmware -VMName $VmName -EnableSecureBoot On }
  $cur = [string](Get-VMFirmware -VMName $VmName).SecureBoot
  [pscustomobject]@{ok=($cur -eq 'On'); resource='secureboot-on'; vm_name=$VmName; previous=$prev; current=$cur; changed=($prev -ne $cur); ts=(Get-Date).ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
}
