param(
  [string]$Reason = 'wedge',
  [string]$VmName = 'HVLab-L2',
  [string]$SoftFirst = '1',
  [string]$AllowHostWideRecovery = '0',
  [string]$MaxStage1S = '20'
)
$ErrorActionPreference='SilentlyContinue'
$uuidRe = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$allowHostWide = ($AllowHostWideRecovery -eq '1')
$stage1Cap = 20
try { $stage1Cap = [int]$MaxStage1S } catch {}
if ($stage1Cap -lt 5) { $stage1Cap = 5 }

$result = [ordered]@{
  ok = $false
  action = 'recover'
  vm_name = $VmName
  reason = $Reason
  mode = ''
  stages = @()
  reached_off = $false
  vmwp_killed_pids = @()
  vmwp_zombie_pids = @()
  peer_guests = @()
  insufficient_privilege = $false
  recovery_blocked_by_peer_guest = $false
  l1_reboot_required = $false
  errors = @()
  before = $null
  after = $null
  ts = (Get-Date).ToUniversalTime().ToString('o')
}

function Get-PeerGuests {
  $peers = @()
  foreach ($g in @(Get-VM -ErrorAction SilentlyContinue)) {
    if ($g.Name -ne $VmName -and [string]$g.State -eq 'Running') { $peers += [string]$g.Name }
  }
  return $peers
}

function Test-VmRunning {
  $v = Get-VM -Name $VmName -ErrorAction SilentlyContinue
  return ($v -and [string]$v.State -eq 'Running')
}

$vmBefore = Get-VM -Name $VmName -ErrorAction SilentlyContinue
$result.before = [pscustomobject]@{
  state = if ($vmBefore) { [string]$vmBefore.State } else { 'missing' }
  vmms = @(Get-Process -Name vmms -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
}
$result.peer_guests = @(Get-PeerGuests)

# ---------------------------------------------------------------------------
# Stage 1: target-VM-only stop/start (never touches sibling guests; <=20s)
# ---------------------------------------------------------------------------
$result.stages += 'stage1_vm_only'
$stage1Deadline = (Get-Date).AddSeconds($stage1Cap)
$offDeadline = $stage1Deadline
$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
while ($vm -and [string]$vm.State -ne 'Off' -and (Get-Date) -lt $offDeadline) {
  Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 400
  $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
}
if ($vm -and [string]$vm.State -eq 'Off') {
  $result.reached_off = $true
  Start-VM -Name $VmName -ErrorAction SilentlyContinue
  $runDeadline = $stage1Deadline
  while ((Get-Date) -lt $runDeadline) {
    if (Test-VmRunning) { break }
    Start-Sleep -Milliseconds 400
  }
  if (Test-VmRunning) {
    $result.ok = $true
    $result.mode = 'vm_only'
    $result.stages += 'stage1_recovered'
  }
}

# ---------------------------------------------------------------------------
# Stage 2: target-GUID vmwp.exe kill BEFORE any vmms restart.
# Requires UUID-format validation and non-null CommandLine; otherwise returns
# insufficient_privilege instead of blindly killing every vmwp.exe.
# ---------------------------------------------------------------------------
$zombiePids = @()
if (-not $result.ok) {
  $result.stages += 'stage2_vmwp_kill'
  $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
  $vmGuid = if ($vm -and $vm.Id) { ([string]$vm.Id.Guid).Trim('{}').ToLowerInvariant() } else { '' }
  if ($vmGuid -and $vmGuid -match $uuidRe) {
    $cim = @(Get-CimInstance Win32_Process -Filter "Name='vmwp.exe'" -ErrorAction SilentlyContinue)
    $nullCmd = @($cim | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.CommandLine) })
    $targets = @($cim | Where-Object { $_.CommandLine -and ([string]$_.CommandLine).ToLowerInvariant().Contains($vmGuid) })
    if ($cim.Count -gt 0 -and $nullCmd.Count -gt 0 -and $targets.Count -eq 0) {
      $result.insufficient_privilege = $true
      $result.errors += 'insufficient_privilege: vmwp CommandLine unavailable; refusing blind kill'
    } elseif ($targets.Count -gt 0) {
      foreach ($p in $targets) {
        $pidVal = [int]$p.ProcessId
        $result.vmwp_killed_pids += $pidVal
        Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue
      }
      Start-Sleep -Seconds 2
      foreach ($p in $targets) {
        $pidVal = [int]$p.ProcessId
        if (Get-Process -Id $pidVal -ErrorAction SilentlyContinue) {
          $zombiePids += $pidVal
        }
      }
      $result.vmwp_zombie_pids = @($zombiePids)
      $result.stages += 'stage2_vmwp_kill_done'
    }
  } else {
    $result.errors += 'invalid or missing VM GUID for vmwp scoping'
  }
}

# Stage 2 recovery: after killing only the target vmwp, start the target VM
# alone. This must succeed even while peer guests are running.
if (-not $result.ok -and $result.vmwp_killed_pids.Count -gt 0 -and $zombiePids.Count -eq 0) {
  $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
  if ($vm -and [string]$vm.State -eq 'Off') { $result.reached_off = $true }
  Start-VM -Name $VmName -ErrorAction SilentlyContinue
  $runDeadline = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $runDeadline) {
    if (Test-VmRunning) { break }
    Start-Sleep -Milliseconds 500
  }
  if (Test-VmRunning) {
    $result.ok = $true
    $result.mode = 'vmwp_kill'
    $result.stages += 'stage2_recovered'
  }
}

if ($result.insufficient_privilege) {
  $result.blocked_reason = 'insufficient_privilege'
  $vmAfter = Get-VM -Name $VmName -ErrorAction SilentlyContinue
  $result.after = [pscustomobject]@{ state = if ($vmAfter) { [string]$vmAfter.State } else { 'missing' } }
  [pscustomobject]$result | ConvertTo-Json -Compress -Depth 6
  exit 0
}

# ---------------------------------------------------------------------------
# Stage 4 check: after Stop-Process -Force the target PID is still alive
# (kernel IRP / GPADL leak zombie) => vmms restart cannot fix it. Escalate to
# L1 host reboot only when no peer guests run (or host-wide is explicitly allowed).
# ---------------------------------------------------------------------------
if (-not $result.ok -and $zombiePids.Count -gt 0) {
  $result.stages += 'stage4_zombie_escalation'
  $peers = @(Get-PeerGuests)
  $result.peer_guests = $peers
  if ($peers.Count -gt 0 -and -not $allowHostWide) {
    $result.recovery_blocked_by_peer_guest = $true
    $result.blocked_reason = 'recovery_blocked_by_peer_guest'
    $result.errors += 'zombie vmwp remains but peer guests are running; L1 reboot blocked'
  } else {
    $result.l1_reboot_required = $true
    $result.ok = $false
    $result.blocked_reason = 'l1_reboot_escalation'
  }
  $vmAfter = Get-VM -Name $VmName -ErrorAction SilentlyContinue
  $result.after = [pscustomobject]@{ state = if ($vmAfter) { [string]$vmAfter.State } else { 'missing' } }
  [pscustomobject]$result | ConvertTo-Json -Compress -Depth 6
  exit 0
}

# ---------------------------------------------------------------------------
# Stage 3: host-wide vmms restart. Only when no other guest is Running, or
# allow_host_wide_recovery=true was explicitly passed.
# ---------------------------------------------------------------------------
if (-not $result.ok) {
  $result.stages += 'stage3_vmms_restart'
  $peers = @(Get-PeerGuests)
  $result.peer_guests = $peers
  if ($peers.Count -gt 0 -and -not $allowHostWide) {
    $result.recovery_blocked_by_peer_guest = $true
    $result.blocked_reason = 'recovery_blocked_by_peer_guest'
    $result.errors += ('peer guests running: ' + ($peers -join ','))
  } else {
    Stop-Process -Name vmms -Force -ErrorAction SilentlyContinue
    $svcDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $svcDeadline -and (Get-Process -Name vmms -ErrorAction SilentlyContinue)) {
      Start-Sleep -Milliseconds 250
    }
    Start-Service vmms -ErrorAction SilentlyContinue
    $svcDeadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $svcDeadline) {
      $svc = Get-Service vmms -ErrorAction SilentlyContinue
      $v = Get-VM -Name $VmName -ErrorAction SilentlyContinue
      if ($svc -and [string]$svc.Status -eq 'Running' -and $v) { break }
      Start-Sleep -Milliseconds 500
    }
    $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
    if ($vm -and [string]$vm.State -eq 'Off') {
      $result.reached_off = $true
    } elseif ($vm) {
      $offDeadline = (Get-Date).AddSeconds(20)
      while ((Get-Date) -lt $offDeadline) {
        Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
        if ($vm -and [string]$vm.State -eq 'Off') { $result.reached_off = $true; break }
      }
    }
    if ($result.reached_off) {
      Start-VM -Name $VmName -ErrorAction SilentlyContinue
      $deadline = (Get-Date).AddSeconds(60)
      while ((Get-Date) -lt $deadline) {
        if (Test-VmRunning) { break }
        Start-Sleep -Milliseconds 500
      }
      if (Test-VmRunning) {
        $result.ok = $true
        $result.mode = 'vmms_restart'
      }
    }
  }
}

$vmAfter = Get-VM -Name $VmName -ErrorAction SilentlyContinue
$result.after = [pscustomobject]@{
  state = if ($vmAfter) { [string]$vmAfter.State } else { 'missing' }
  vmms = @(Get-Process -Name vmms -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
}
$result.ts = (Get-Date).ToUniversalTime().ToString('o')
[pscustomobject]$result | ConvertTo-Json -Compress -Depth 6
