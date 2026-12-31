param([string]$SinceIso, [string]$IncludeThreads = '1', [string]$VmName = 'HVLab-L2', [string]$CursorsJson = '{}', [string]$ProcCacheJson = '{}')
$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$since = [datetime]::UtcNow.AddMinutes(-5)
if ($SinceIso) { try { $since = [datetime]::Parse($SinceIso).ToUniversalTime() } catch {} }
$cursors = @{}
try {
  $parsed = $CursorsJson | ConvertFrom-Json
  if ($parsed) { foreach ($prop in $parsed.PSObject.Properties) { $cursors[$prop.Name] = [int64]$prop.Value } }
} catch {}
$procCache = @{}
try {
  $pc = $ProcCacheJson | ConvertFrom-Json
  if ($pc) { foreach ($prop in $pc.PSObject.Properties) { $procCache[[string]$prop.Name] = [string]$prop.Value } }
} catch {}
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
$maxEventsPerLog = 200
$events = @()
$truncated = $false
$truncatedLogs = @()
$nextCursors = @{}
$resetLogs = @()
foreach ($lg in $logs) {
  $cur = $null
  if ($cursors.ContainsKey($lg)) {
    $cur = [int64]$cursors[$lg]
    $latestEv = Get-WinEvent -LogName $lg -MaxEvents 1 -ErrorAction SilentlyContinue
    $latestId = if ($latestEv) { [int64]$latestEv.RecordId } else { [int64]0 }
    if ($latestId -lt $cur) {
      $resetLogs += $lg
      $cur = $null
    } elseif ($cur -le 0) {
      $cur = $null
    }
  }
  $evs = @()
  if ($null -ne $cur) {
    # Cursor-based incremental read: ALWAYS oldest-first so a burst never drops
    # the trigger event. FilterXPath applies EventRecordID before MaxEvents.
    $xpath = "*[System[EventRecordID > $cur]]"
    if ($lg -eq 'Application') { $xpath = "*[System[EventRecordID > $cur and (EventID=1000 or EventID=1001)]]" }
    $evs = @(Get-WinEvent -LogName $lg -FilterXPath $xpath -Oldest -MaxEvents ($maxEventsPerLog + 1) -ErrorAction SilentlyContinue)
  } else {
    $filter = @{LogName=$lg; StartTime=$since}
    if ($lg -eq 'Application') { $filter.Id = @(1000, 1001) }
    $evs = @(Get-WinEvent -FilterHashtable $filter -Oldest -MaxEvents ($maxEventsPerLog + 1) -ErrorAction SilentlyContinue)
  }
  if ($evs.Count -gt $maxEventsPerLog) {
    $truncated = $true
    $truncatedLogs += $lg
    $evs = $evs[0..($maxEventsPerLog - 1)]
  }
  $lastId = $cur
  foreach ($e in $evs) {
    $rid = [int64]$e.RecordId
    if ($null -ne $lastId -and $rid -le $lastId) { continue }
    # Advance the cursor over EVERY inspected record (even filtered ones) so a
    # burst of peer-guest events can never starve this guest forever.
    $lastId = $rid
    $xml = ''
    try { $xml = $e.ToXml() } catch {}
    $msg = [string]$e.Message
    # Named XML EventData parsing (language-independent; no positional P1 mapping).
    $dataMap = [ordered]@{}
    $dataList = @()
    if ($xml) {
      try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.LoadXml($xml)
        $nodes = @($doc.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))
        foreach ($d in $nodes) {
          $name = $d.GetAttribute('Name')
          $val = [string]$d.InnerText
          if ($name) { $dataMap[$name] = $val }
          elseif ($val -ne '') { $dataList += $val }
        }
      } catch {}
    }
    $prov = [string]$e.ProviderName
    if ($lg -eq 'Application') {
      if (($prov + ' ' + $msg) -notmatch 'vmwp|vmms|vmcompute|hyper-v|vmbus|vmswitch|storvsp|vpcivsp|vid\.sys|hvix64|hvax64|hvsocket') { continue }
    }
    # VM GUID scoping: drop events explicitly attributed to a different VM.
    if ($lg -notin @('System','Application')) {
      $evVmId = ''
      foreach ($k in @('VmId','VMId','VirtualMachineId','VmGuid')) {
        if ($dataMap.Contains($k) -and $dataMap[$k]) { $evVmId = ([string]$dataMap[$k]).ToLowerInvariant(); break }
      }
      $evVmName = ''
      foreach ($k in @('VmName','VMName')) { if ($dataMap.Contains($k) -and $dataMap[$k]) { $evVmName = [string]$dataMap[$k]; break } }
      $evVmId = $evVmId.Trim('{}').ToLowerInvariant()
      if ($vmGuid -and $evVmId -and $evVmId -ne $vmGuid) { continue }
      if ($VmName -and $evVmName -and $evVmName -ne $VmName) { continue }
      if ($vmGuid -and -not $evVmId -and $evVmName) {
        $hay = $xml + ' ' + $msg
        if ($hay -notmatch [regex]::Escape($vmGuid) -and $hay -notmatch [regex]::Escape($VmName)) { continue }
      }
    }
    $events += [pscustomobject]@{
      log = $lg
      record_id = $rid
      time = $e.TimeCreated.ToUniversalTime().ToString('o')
      id = [int]$e.Id
      provider = $prov
      level = [string]$e.LevelDisplayName
      message = $msg.Substring(0, [Math]::Min(512, $msg.Length))
      event_data_map = [pscustomobject]$dataMap
      event_data_list = @($dataList)
    }
  }
  if ($null -ne $lastId -and [int64]$lastId -gt 0) {
    $nextCursors[$lg] = [int64]$lastId
  } elseif (-not $truncated) {
    $le = Get-WinEvent -LogName $lg -MaxEvents 1 -ErrorAction SilentlyContinue
    $nextCursors[$lg] = if ($le) { [int64]$le.RecordId } else { [int64]0 }
  } else {
    $nextCursors[$lg] = if ($null -ne $cur) { [int64]$cur } else { [int64]0 }
  }
}
function FileHeadSha256([string]$FilePath) {
  try {
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
      $buf = New-Object byte[] 65536
      $n = $fs.Read($buf, 0, $buf.Length)
      $sha = [System.Security.Cryptography.SHA256]::Create()
      try {
        $hash = $sha.ComputeHash($buf, 0, $n)
        return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant().Substring(0, 16)
      } finally { $sha.Dispose() }
    } finally { $fs.Dispose() }
  } catch { return '' }
}
$vmms = @(Get-Process -Name vmms -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ id=$_.Id; start=$_.StartTime.ToUniversalTime().ToString('o'); responding=$_.Responding; working_set64=[int64]$_.WorkingSet64; handle_count=[int]$_.HandleCount; thread_count=[int]$_.Threads.Count }
})
$vmwpAll = @(Get-Process -Name vmwp -ErrorAction SilentlyContinue)
$vmwp = @()
$vmwpUnscoped = @()
$cimPrivilegeLimited = $false
$aliveVmwpPids = @($vmwpAll | ForEach-Object { [string]$_.Id })
foreach ($oldKey in @($procCache.Keys)) { if ($aliveVmwpPids -notcontains [string]$oldKey) { $procCache.Remove($oldKey) } }
foreach ($p in $vmwpAll) {
  $pidKey = [string]$p.Id
  $guid = ''
  if ($procCache.ContainsKey($pidKey)) { $guid = [string]$procCache[$pidKey] }
  else {
    $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue
    if ($ci) {
      $cl = [string]$ci.CommandLine
      if (-not $cl) { $cimPrivilegeLimited = $true }
      if ($cl -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $guid = $Matches[1].ToLowerInvariant()
      }
      $procCache[$pidKey] = $guid
    }
  }
  if ($vmGuid -and $guid -and $guid -ne $vmGuid) { continue }
  $entry = [pscustomobject]@{
    id = $p.Id
    start = $p.StartTime.ToUniversalTime().ToString('o')
    working_set64 = [int64]$p.WorkingSet64
    handle_count = [int]$p.HandleCount
    thread_count = [int]$p.Threads.Count
    vm_guid = $guid
    guid_unknown = if ($guid) { $false } else { $true }
  }
  if ($vmGuid -and -not $guid) {
    # Unattributable vmwp (null CommandLine / CIM denied): record flag and
    # keep it OUT of every guest's scoped vmwp list to prevent cross-talk.
    $cimPrivilegeLimited = $true
    $vmwpUnscoped += $entry
  } else {
    $vmwp += $entry
  }
}
$vmcompute = @(Get-Process -Name vmcompute -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ id=$_.Id; start=$_.StartTime.ToUniversalTime().ToString('o'); working_set64=[int64]$_.WorkingSet64; handle_count=[int]$_.HandleCount; thread_count=[int]$_.Threads.Count }
})
$dumps = @()
$flatPaths = @('C:\CrashDumps','C:\Windows\Minidump')
foreach ($p in $flatPaths) {
  if (Test-Path $p) {
    Get-ChildItem -Path $p -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $since } |
      Select-Object -First 20 | ForEach-Object {
        $src = if ($_.Extension -eq '.run') { 'ttd_trace' } else { 'dump' }
        $dumps += [pscustomobject]@{ path=$_.FullName; length=[int64]$_.Length; last_write=$_.LastWriteTimeUtc.ToString('o'); sha256_head=(FileHeadSha256 $_.FullName); source=$src }
      }
  }
}
$lkrPath = 'C:\Windows\LiveKernelReports'
if (Test-Path $lkrPath) {
  Get-ChildItem -Path $lkrPath -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $since } |
    Select-Object -First 20 | ForEach-Object {
      $dumps += [pscustomobject]@{ path=$_.FullName; length=[int64]$_.Length; last_write=$_.LastWriteTimeUtc.ToString('o'); sha256_head=(FileHeadSha256 $_.FullName); source='live_kernel_report' }
    }
}
$mem = Get-Item 'C:\Windows\MEMORY.DMP' -ErrorAction SilentlyContinue
if ($mem -and $mem.LastWriteTimeUtc -ge $since) {
  $dumps += [pscustomobject]@{ path=$mem.FullName; length=[int64]$mem.Length; last_write=$mem.LastWriteTimeUtc.ToString('o'); sha256_head=(FileHeadSha256 $mem.FullName); source='memory_dmp' }
}
function ThreadSnap([string]$ProcName, [int[]]$OnlyIds) {
  $snaps = @()
  foreach ($proc in @(Get-Process -Name $ProcName -ErrorAction SilentlyContinue)) {
    if ($OnlyIds -and ($OnlyIds -notcontains $proc.Id)) { continue }
    $threads = @()
    foreach ($t in @($proc.Threads)) {
      $wait = ''
      try { if ([string]$t.ThreadState -eq 'Wait') { $wait = [string]$t.WaitReason } } catch {}
      $cpu = $null; try { $cpu = [Math]::Round($t.TotalProcessorTime.TotalSeconds, 3) } catch {}
      $started = ''; try { $started = $t.StartTime.ToUniversalTime().ToString('o') } catch {}
      $threads += [pscustomobject]@{tid=$t.Id; state=[string]$t.ThreadState; wait=$wait; cpu_s=$cpu; started=$started}
    }
    $pcpu = $null; try { $pcpu = [Math]::Round($proc.TotalProcessorTime.TotalSeconds, 3) } catch {}
    $snaps += [pscustomobject]@{id=$proc.Id; responding=$proc.Responding; cpu_s=$pcpu; ws_mb=[Math]::Round($proc.WorkingSet64/1MB,1); handle_count=[int]$proc.HandleCount; thread_count=$threads.Count; threads=$threads}
  }
  return $snaps
}
$vmwpIds = @($vmwp | ForEach-Object { [int]$_.id })
$vmwpThreads = if ($IncludeThreads -eq '1') { @(ThreadSnap 'vmwp' $vmwpIds) } else { @() }
$vmmsThreads = if ($IncludeThreads -eq '1') { @(ThreadSnap 'vmms' $null) } else { @() }
$vmcomputeThreads = if ($IncludeThreads -eq '1') { @(ThreadSnap 'vmcompute' $null) } else { @() }
$out = [pscustomobject]@{
  ts = (Get-Date).ToUniversalTime().ToString('o')
  epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  vm_name = $VmName
  vm_guid = $vmGuid
  vm_state = if ($vm) { [string]$vm.State } else { 'missing' }
  vmms = $vmms
  vmwp = $vmwp
  vmcompute = $vmcompute
  vmwp_threads = $vmwpThreads
  vmms_threads = $vmmsThreads
  vmcompute_threads = $vmcomputeThreads
  events = $events
  truncated = $truncated
  truncated_logs = $truncatedLogs
  next_cursors = $nextCursors
  reset_logs = $resetLogs
  vmwp_cache = $procCache
  vmwp_unscoped = $vmwpUnscoped
  cim_privilege_limited = $cimPrivilegeLimited
  dump_files = $dumps
}
$out | ConvertTo-Json -Compress -Depth 7
