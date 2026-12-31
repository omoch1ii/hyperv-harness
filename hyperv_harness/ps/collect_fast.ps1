param([string]$VmName = 'HVLab-L2', [string]$CursorsJson = '{}', [string]$SinceIso = '', [string]$ProcCacheJson = '{}')
$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$cursors = @{}
try {
  $parsed = $CursorsJson | ConvertFrom-Json
  if ($parsed) {
    foreach ($prop in $parsed.PSObject.Properties) {
      $cursors[$prop.Name] = [int64]$prop.Value
    }
  }
} catch {}
$procCache = @{}
try {
  $pc = $ProcCacheJson | ConvertFrom-Json
  if ($pc) {
    foreach ($prop in $pc.PSObject.Properties) { $procCache[[string]$prop.Name] = [string]$prop.Value }
  }
} catch {}
$hasSince = $false
$since = [datetime]::UtcNow.AddMinutes(-5)
if ($SinceIso) {
  try {
    $since = [datetime]::Parse($SinceIso).ToUniversalTime()
    $hasSince = $true
  } catch {}
}
$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
$vmGuid = if ($vm -and $vm.Id) { ([string]$vm.Id.Guid).Trim('{}').ToLowerInvariant() } else { '' }
$logs = @(
  'System',
  'Microsoft-Windows-Hyper-V-Worker-Admin',
  'Microsoft-Windows-Hyper-V-VMMS-Admin',
  'Microsoft-Windows-Hyper-V-Compute-Admin',
  'Microsoft-Windows-Hyper-V-Hypervisor-Admin',
  'Application'
)
$latestIds = @{}
$dirtyLogs = @()
$resetLogs = @()
foreach ($lg in $logs) {
  $ev = Get-WinEvent -LogName $lg -MaxEvents 1 -ErrorAction SilentlyContinue
  $rid = if ($ev) { [int64]$ev.RecordId } else { [int64]0 }
  $latestIds[$lg] = $rid
  if ($cursors.ContainsKey($lg)) {
    $cur = [int64]$cursors[$lg]
    if ($rid -lt $cur) {
      # Log was cleared or rotated: rewind the cursor to 0 and resync by time.
      $resetLogs += $lg
      $latestIds[$lg] = 0
      $dirtyLogs += $lg
    } elseif ($rid -gt $cur) {
      $dirtyLogs += $lg
    }
  }
}
$vmms = @()
$vmwp = @()
$vmwpUnscoped = @()
$vmcompute = @()
$cimPrivilegeLimited = $false
foreach ($p in @(Get-Process -Name vmms,vmwp,vmcompute -ErrorAction SilentlyContinue)) {
  $obj = [pscustomobject]@{
    id = $p.Id
    start = if ($p.StartTime) { $p.StartTime.ToUniversalTime().ToString('o') } else { '' }
    responding = $p.Responding
    working_set64 = [int64]$p.WorkingSet64
    handle_count = [int]$p.HandleCount
    thread_count = [int]$p.Threads.Count
  }
  switch ($p.ProcessName.ToLowerInvariant()) {
    'vmms' { $vmms += $obj }
    'vmcompute' { $vmcompute += $obj }
    'vmwp' {
      $pidKey = [string]$p.Id
      $guid = ''
      if ($procCache.ContainsKey($pidKey)) {
        $guid = [string]$procCache[$pidKey]
      } else {
        # Only query CIM for an unseen PID (one call per process).
        $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue
        if ($ci) {
          $cl = [string]$ci.CommandLine
          if (-not $cl) {
            $cimPrivilegeLimited = $true
            $obj | Add-Member -NotePropertyName commandline_null -NotePropertyValue $true
          } elseif ($cl -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
            $guid = $Matches[1].ToLowerInvariant()
          }
          $procCache[$pidKey] = $guid
        } else {
          $procCache[$pidKey] = ''
        }
      }
      if (-not $guid -and $vmGuid) {
        $cimPrivilegeLimited = $true
      }
      $obj | Add-Member -NotePropertyName vm_guid -NotePropertyValue $guid
      if ($vmGuid -and -not $guid) {
        # Keep unattributable vmwp out of every guest's scoped list (no cross-talk).
        $cimPrivilegeLimited = $true
        $vmwpUnscoped += $obj
      } elseif ($vmGuid -and $guid -eq $vmGuid) { $vmwp += $obj }
      elseif (-not $vmGuid) { $vmwp += $obj }
    }
  }
}
$aliveVmwpPids = @(Get-Process -Name vmwp -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Id })
foreach ($oldKey in @($procCache.Keys)) { if ($aliveVmwpPids -notcontains [string]$oldKey) { $procCache.Remove($oldKey) } }
$newDumpCount = 0
if ($hasSince) {
  foreach ($dp in @('C:\CrashDumps','C:\Windows\Minidump','C:\Windows\LiveKernelReports')) {
    if (Test-Path $dp) {
      $found = @(Get-ChildItem -Path $dp -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $since } | Select-Object -First 5)
      $newDumpCount += $found.Count
    }
  }
  $mem = Get-Item 'C:\Windows\MEMORY.DMP' -ErrorAction SilentlyContinue
  if ($mem -and $mem.LastWriteTimeUtc -ge $since) { $newDumpCount += 1 }
}
[pscustomobject]@{
  ts = (Get-Date).ToUniversalTime().ToString('o')
  epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  vm_name = $VmName
  vm_guid = $vmGuid
  vm_state = if ($vm) { [string]$vm.State } else { 'missing' }
  vmms = $vmms
  vmwp = $vmwp
  vmwp_unscoped = $vmwpUnscoped
  vmcompute = $vmcompute
  latest_record_ids = $latestIds
  dirty_logs = $dirtyLogs
  reset_logs = $resetLogs
  new_dump_count = $newDumpCount
  vmwp_cache = $procCache
  cim_privilege_limited = $cimPrivilegeLimited
} | ConvertTo-Json -Compress -Depth 5
