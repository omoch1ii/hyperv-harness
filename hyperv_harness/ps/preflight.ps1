param([string]$VmName = 'HVLab-L2')
$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
$fw = Get-VMFirmware -VMName $VmName -ErrorAction SilentlyContinue
$sec = Get-VMSecurity -VMName $VmName -ErrorAction SilentlyContinue
$vmms = @(Get-Process -Name vmms -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{id=$_.Id; start=$_.StartTime.ToUniversalTime().ToString('o'); responding=$_.Responding} })
$vmwp = @(Get-Process -Name vmwp -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{id=$_.Id; start=$_.StartTime.ToUniversalTime().ToString('o'); ws=$_.WorkingSet64} })
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build = if ($cv) { "$($cv.CurrentBuildNumber).$($cv.UBR)" } else { '' }
$buildLabEx = if ($cv) { [string]$cv.BuildLabEx } else { '' }
$d = Get-PSDrive C -ErrorAction SilentlyContinue
$dd = Get-PSDrive D -ErrorAction SilentlyContinue
$cps = @(Get-VMCheckpoint -VMName $VmName -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$ifeo = @{}
foreach ($exe in @('vmwp.exe','vmms.exe','vmcompute.exe')) {
  $p = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
  $item = Get-ItemProperty $p -ErrorAction SilentlyContinue
  if ($item) {
    $ifeo[$exe] = [pscustomobject]@{GlobalFlag=[string]$item.GlobalFlag; PageHeapFlags=[string]$item.PageHeapFlags}
  } else {
    $ifeo[$exe] = $null
  }
}
$mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
$sens = [pscustomobject]@{
  verifier_query = ''
  ifeo = $ifeo
  verify_drivers = [string]$mm.VerifyDrivers
  verify_driver_level = [string]$mm.VerifyDriverLevel
}
$bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"
$dbgSet = (bcdedit /dbgsettings 2>&1) -join "`n"
$kdEnabled = ($bcd -match '(?m)^debug\s+Yes\s*$')
$kdType = if ($dbgSet -match '(?m)^debugtype\s+(\S+)') { $Matches[1] } else { '' }
$feat = Get-WindowsFeature -Name Containers -ErrorAction SilentlyContinue
$dockerSvc = Get-Service -Name docker -ErrorAction SilentlyContinue
$pf = Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object -First 1
$out = [pscustomobject]@{
  ts = (Get-Date).ToUniversalTime().ToString('o')
  epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  vm_name = $VmName
  vm_state = if ($vm) { [string]$vm.State } else { 'missing' }
  vm_status = if ($vm) { [string]$vm.Status } else { 'missing' }
  vm_tpm_enabled = if ($sec) { [bool]$sec.TpmEnabled } else { $false }
  vm_dynamic_memory = if ($vm) { [bool]$vm.DynamicMemoryEnabled } else { $false }
  secureboot = if ($fw) { [string]$fw.SecureBoot } else { 'unknown' }
  vmms = $vmms
  vmwp = $vmwp
  build = $build
  build_lab_ex = $buildLabEx
  disk_free_gb = if ($d) { [math]::Round($d.Free / 1GB, 2) } else { -1 }
  data_disk_free_gb = if ($dd) { [math]::Round($dd.Free / 1GB, 2) } else { -1 }
  pagefile_mb = if ($pf) { [int]$pf.AllocatedBaseSize } else { 0 }
  kernel_debug = [pscustomobject]@{ enabled = [bool]$kdEnabled; type = $kdType }
  containers = [pscustomobject]@{
    installed = ($feat -and [string]$feat.InstallState -eq 'Installed')
    docker_running = ($dockerSvc -and [string]$dockerSvc.Status -eq 'Running')
  }
  tools = [pscustomobject]@{
    ttd = (Test-Path -LiteralPath 'C:\Tools\TTD\TTD.exe')
    procdump = (Test-Path -LiteralPath 'C:\Tools\Sysinternals\ProcDump\procdump64.exe')
    livekd = (Test-Path -LiteralPath 'C:\Tools\Sysinternals\LiveKd\livekd64.exe')
    docker = (Test-Path -LiteralPath 'C:\Tools\docker\docker.exe')
  }
  checkpoints = $cps
  sensitivity_raw = $sens
}
$out | ConvertTo-Json -Compress -Depth 6
