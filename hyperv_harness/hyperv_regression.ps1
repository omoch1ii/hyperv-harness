[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('preflight', 'state', 'start', 'stop', 'restore', 'restored')]
    [string]$Operation,
    [Parameter(Mandatory = $true)]
    [string]$ComputerName,
    [Parameter(Mandatory = $true)]
    [guid]$VmId,
    [Parameter(Mandatory = $true)]
    [guid]$CheckpointId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Import-Module Hyper-V -ErrorAction Stop
$vm = Get-VM -Id $VmId -ComputerName $ComputerName
if (-not $vm -or [guid]$vm.Id -ne $VmId) {
    throw 'The requested VM ID was not returned'
}

function Get-SelectedCheckpoint {
    $matches = @(Get-VMSnapshot -VM $vm | Where-Object { [guid]$_.Id -eq $CheckpointId })
    if ($matches.Count -ne 1) {
        throw 'The checkpoint ID must resolve to one checkpoint on the selected VM'
    }
    return $matches[0]
}

function Request-GracefulShutdown {
    $namespace = 'root/virtualization/v2'
    $scope = @{}
    $session = $null
    try {
        if ($ComputerName -notin @('.', 'localhost', $env:COMPUTERNAME)) {
            $session = New-CimSession -ComputerName $ComputerName
            $scope.CimSession = $session
        }
        $systems = @(Get-CimInstance -Namespace $namespace -ClassName Msvm_ComputerSystem -Filter "Name='$VmId'" @scope)
        if ($systems.Count -ne 1) {
            throw 'The VM ID must resolve to one Hyper-V computer system'
        }
        $services = @(Get-CimAssociatedInstance -InputObject $systems[0] -ResultClassName Msvm_ShutdownComponent @scope)
        if ($services.Count -eq 0) {
            return @{ completed = $false; waiting_for = 'shutdown_integration' }
        }
        if ($services.Count -ne 1) {
            throw 'The VM has an ambiguous shutdown integration component'
        }
        $service = $services[0]
        if ($service.EnabledState -eq 3) {
            throw 'The guest shutdown integration service is disabled'
        }
        # OperationalStatus[0] 2 and 3 both allow shutdown according to the provider contract.
        $operationalStatus = @($service.OperationalStatus)
        if ($operationalStatus.Count -eq 0 -or $operationalStatus[0] -notin @(2, 3)) {
            return @{ completed = $false; waiting_for = 'shutdown_integration' }
        }
        $request = Invoke-CimMethod -InputObject $service -MethodName InitiateShutdown @scope -Arguments @{
            Force = $false
            Reason = 'Hyper-V lifecycle regression'
        }
        if ($null -eq $request.ReturnValue -or $request.ReturnValue -ne 0) {
            throw ('Guest shutdown request failed, return value: ' + $request.ReturnValue)
        }
        return @{ completed = $true }
    } finally {
        if ($session) {
            Remove-CimSession -CimSession $session
        }
    }
}

$result = switch ($Operation) {
    'preflight' {
        $checkpoint = Get-SelectedCheckpoint
        @{ state = [string]$vm.State; checkpoint_id = ([guid]$checkpoint.Id).ToString() }
    }
    'state' {
        @{ state = [string]$vm.State }
    }
    'start' {
        if ($vm.State -notin @('Off', 'Saved')) {
            @{ refused = $true; state = [string]$vm.State }
        } else {
            Start-VM -VM $vm -Confirm:$false
            @{ completed = $true }
        }
    }
    'stop' {
        if ($vm.State -ne 'Running') {
            throw 'Graceful shutdown requires a running VM'
        }
        Request-GracefulShutdown
    }
    'restore' {
        if ($vm.State -ne 'Off') {
            @{ refused = $true; state = [string]$vm.State }
        } else {
            $checkpoint = Get-SelectedCheckpoint
            $restored = Restore-VMSnapshot -VMSnapshot $checkpoint -PassThru -Confirm:$false
            @{ checkpoint_id = ([guid]$restored.Id).ToString() }
        }
    }
    'restored' {
        $parent = Get-VMSnapshot -ParentOf $vm
        $parentId = if ($parent) { ([guid]$parent.Id).ToString() } else { $null }
        @{ state = [string]$vm.State; checkpoint_id = $parentId }
    }
}
$result | ConvertTo-Json -Compress
