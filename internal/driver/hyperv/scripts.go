package hyperv

// PowerShell scripts. They are constants: all values arrive in the $A
// object (see Runner). Hyper-V cmdlets are used as documented in
// https://learn.microsoft.com/powershell/module/hyper-v/ .

// infoFn describes a VM as JSON: state, resources, IP (integration
// services first, then the host's neighbor cache by MAC) and system disk.
const infoFn = `function Info($vm) {
  $ip = $null; $mac = $null
  $nic = $vm.NetworkAdapters | Select-Object -First 1
  if ($nic) {
    $mac = $nic.MacAddress
    $ip = $nic.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '169.254.*' } | Select-Object -First 1
  }
  if (-not $ip -and $mac -and $vm.State -eq 'Running') {
    $m = $mac -replace '(..)(?!$)', '$1-'
    $n = Get-NetNeighbor -LinkLayerAddress $m -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object { [string]$_.State -notin 'Unreachable', 'Incomplete' } | Select-Object -First 1
    if ($n) { $ip = $n.IPAddress }
  }
  $dd = $vm.HardDrives | Where-Object { $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 0 } | Select-Object -First 1
  $disk = ''; $file = 0; $size = 0
  if ($dd) {
    $disk = $dd.Path
    $v = Get-VHD -Path $dd.Path -ErrorAction SilentlyContinue
    if ($v) { $file = [int64]$v.FileSize; $size = [int64]$v.Size }
  }
  [pscustomobject]@{
    name = $vm.Name; notes = $vm.Notes; state = [string]$vm.State; cpu = [int]$vm.CPUUsage
    vcpus = [int]$vm.ProcessorCount; ramMb = [int64]($vm.MemoryStartup / 1MB); memMb = [int64]($vm.MemoryAssigned / 1MB)
    ip = [string]$ip; disk = $disk; fileSize = $file; size = $size
  }
}
`

// scriptProbe checks the Hyper-V role, the rights and the cmdlets used.
const scriptProbe = `$h = Get-VMHost
[pscustomobject]@{
  cores = [int]$h.LogicalProcessorCount
  windows = [string][Environment]::OSVersion.Version
  acl = [bool](Get-Command Add-VMNetworkAdapterExtendedAcl -ErrorAction SilentlyContinue)
  tpm = [bool](Get-Command Enable-VMTPM -ErrorAction SilentlyContinue)
  switchExists = [bool](Get-VMSwitch -Name $A.switch -ErrorAction SilentlyContinue)
} | ConvertTo-Json -Compress
`

// scriptSwitch creates the managed internal switch with a NAT network.
const scriptSwitch = `if (-not (Get-VMSwitch -Name $A.switch -ErrorAction SilentlyContinue)) {
  New-VMSwitch -Name $A.switch -SwitchType Internal | Out-Null
  $ifa = Get-NetAdapter | Where-Object { $_.Name -eq ('vEthernet (' + $A.switch + ')') } | Select-Object -First 1
  New-NetIPAddress -InterfaceIndex $ifa.ifIndex -IPAddress $A.gateway -PrefixLength $A.prefix | Out-Null
}
if (-not (Get-NetNat -Name $A.switch -ErrorAction SilentlyContinue)) {
  New-NetNat -Name $A.switch -InternalIPInterfaceAddressPrefix $A.subnet | Out-Null
}
`

const scriptGet = infoFn + `$vm = Get-VM -Name $A.name -ErrorAction SilentlyContinue
if ($vm) { Info $vm | ConvertTo-Json -Compress } else { 'null' }
`

// scriptList returns every VM whose name starts with tb- and whose notes
// carry the Tossbox marker.
const scriptList = infoFn + `$r = @(Get-VM | Where-Object { $_.Name -like 'tb-*' -and $_.Notes -like 'tossbox:*' } | ForEach-Object { Info $_ })
ConvertTo-Json -InputObject $r -Compress -Depth 4
`

// scriptCreate builds a Gen 2 VM: system disk (differencing disk on the
// cached base image, or a moved backup disk), firmware, vTPM, seed ISO.
const scriptCreate = infoFn + `New-Item -ItemType Directory -Force -Path $A.dir | Out-Null
if ($A.importFrom) {
  Move-Item -LiteralPath $A.importFrom -Destination $A.disk -Force
} else {
  if (Test-Path -LiteralPath $A.disk) { Remove-Item -LiteralPath $A.disk -Force }
  New-VHD -Path $A.disk -ParentPath $A.parent -Differencing | Out-Null
}
if ($A.sizeBytes -gt 0 -and $A.sizeBytes -gt (Get-VHD -Path $A.disk).Size) { Resize-VHD -Path $A.disk -SizeBytes ([uint64]$A.sizeBytes) }
$vm = New-VM -Name $A.name -Generation 2 -MemoryStartupBytes ([uint64]$A.ramBytes) -VHDPath $A.disk -SwitchName $A.switch -Path $A.dir
Set-VM -VM $vm -Notes $A.notes -ProcessorCount ([int]$A.vcpus) -StaticMemory -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
if ($A.capMax -gt 0 -and $A.capMax -lt 100) { Set-VMProcessor -VM $vm -Maximum ([int]$A.capMax) }
if ($A.secureBoot -eq 'off') {
  Set-VMFirmware -VM $vm -EnableSecureBoot Off
} else {
  Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $A.secureBoot
}
if ($A.tpm) {
  Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
  Enable-VMTPM -VM $vm
}
if ($A.iso) { Add-VMDvdDrive -VM $vm -Path $A.iso }
$hd = Get-VMHardDiskDrive -VM $vm | Select-Object -First 1
Set-VMFirmware -VM $vm -FirstBootDevice $hd
Info (Get-VM -Name $A.name) | ConvertTo-Json -Compress
`

const scriptSetNotes = `Set-VM -Name $A.name -Notes $A.notes
`

// scriptPower: start (or resume), graceful stop through the shutdown
// integration service, or turn off.
const scriptPower = `switch ($A.action) {
  'start' {
    $vm = Get-VM -Name $A.name
    if ($vm.State -eq 'Paused') { Resume-VM -VM $vm } elseif ($vm.State -ne 'Running') { Start-VM -VM $vm }
  }
  'stop' { Stop-VM -Name $A.name -Confirm:$false }
  'off' { Stop-VM -Name $A.name -TurnOff -Force -Confirm:$false }
  default { throw 'unknown action' }
}
`

// scriptDestroy removes the VM (checkpoints with it) and its directory.
const scriptDestroy = `$vm = Get-VM -Name $A.name -ErrorAction SilentlyContinue
if ($vm) {
  if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force -Confirm:$false -ErrorAction SilentlyContinue }
  Remove-VM -VM $vm -Force
}
if (Test-Path -LiteralPath $A.dir) { Remove-Item -LiteralPath $A.dir -Recurse -Force }
`

// scriptACL replaces the VM's extended port ACLs.
const scriptACL = `Get-VMNetworkAdapterExtendedAcl -VMName $A.name -ErrorAction SilentlyContinue | Remove-VMNetworkAdapterExtendedAcl -ErrorAction SilentlyContinue
foreach ($r in $A.rules) {
  $p = @{ VMName = $A.name; Action = $r.action; Direction = $r.direction; Weight = [int]$r.weight }
  if ($r.protocol) { $p.Protocol = $r.protocol; $p.Stateful = [bool]$r.stateful }
  if ($r.remoteIP) { $p.RemoteIPAddress = $r.remoteIP }
  if ($r.remotePort) { $p.RemotePort = [string]$r.remotePort }
  if ($r.localPort) { $p.LocalPort = [string]$r.localPort }
  Add-VMNetworkAdapterExtendedAcl @p | Out-Null
}
`

// scriptBackup writes a standalone dynamic VHDX of the disk to $A.dest. A
// running VM gets a temporary checkpoint with a unique name (a stale one
// from a crashed run must not make Get-VMSnapshot return an array): the
// frozen parent disk is the point-in-time state, so the VM keeps running
// while it is copied. Checkpoints of earlier, interrupted backups (older
// than 12 hours, so a long running backup of another process is spared)
// are merged away first.
const scriptBackup = `$vm = Get-VM -Name $A.name
Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -like 'tb-backup*' -and $_.CreationTime -lt (Get-Date).AddHours(-12) } |
  Remove-VMSnapshot -ErrorAction SilentlyContinue
$src = ($vm.HardDrives | Where-Object { $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 0 } | Select-Object -First 1).Path
$snap = $null
try {
  if ($vm.State -ne 'Off') {
    $snapName = 'tb-backup-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $snap = Checkpoint-VM -VM $vm -SnapshotName $snapName -Passthru
    $src = ($snap.HardDrives | Where-Object { $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 0 } | Select-Object -First 1).Path
  }
  if (Test-Path -LiteralPath $A.dest) { Remove-Item -LiteralPath $A.dest -Force }
  Convert-VHD -Path $src -DestinationPath $A.dest -VHDType Dynamic
} finally {
  if ($snap) {
    Remove-VMSnapshot -VMSnapshot $snap
    $t = 0
    while ((Get-VM -Name $A.name).Status -like '*Merging*' -and $t -lt 600) { Start-Sleep -Seconds 1; $t++ }
  }
}
(Get-VHD -Path $A.dest) | Select-Object @{n='size';e={[int64]$_.Size}} | ConvertTo-Json -Compress
`

// scriptRestore replaces the system disk with a backup's VHDX (VM off). The
// backup is copied next to the disk first (free space checked, result
// verified); only then are the disks swapped, and the old disk is deleted
// last, so a failed copy never costs the existing disk.
const scriptRestore = `$vm = Get-VM -Name $A.name
if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force -Confirm:$false }
Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue | Remove-VMSnapshot -ErrorAction SilentlyContinue
$t = 0
while ((Get-VM -Name $A.name).Status -like '*Merging*' -and $t -lt 600) { Start-Sleep -Seconds 1; $t++ }
$old = $vm.HardDrives | Where-Object { $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 0 } | Select-Object -First 1
$new = $A.disk + '.restore'
$need = (Get-Item -LiteralPath $A.src).Length
$free = (Get-PSDrive -Name (Split-Path -Qualifier $A.disk).TrimEnd(':')).Free
if ($free -lt $need) { throw ('not enough free space to restore: need ' + $need + ' bytes, have ' + $free) }
if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Force }
try {
  Copy-Item -LiteralPath $A.src -Destination $new -Force
  if ((Get-Item -LiteralPath $new).Length -ne $need) { throw 'restored disk has the wrong size' }
  $v = Get-VHD -Path $new
  if ($A.sizeBytes -gt 0 -and $A.sizeBytes -gt $v.Size) { Resize-VHD -Path $new -SizeBytes ([uint64]$A.sizeBytes) }
} catch {
  Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
  throw
}
$bak = $null
if ($old) {
  Remove-VMHardDiskDrive -VMHardDiskDrive $old
  if (Test-Path -LiteralPath $old.Path) {
    $bak = $old.Path + '.old'
    if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force }
    Move-Item -LiteralPath $old.Path -Destination $bak -Force
  }
}
try {
  Move-Item -LiteralPath $new -Destination $A.disk -Force
  $dd = Add-VMHardDiskDrive -VM $vm -Path $A.disk -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Passthru
  Set-VMFirmware -VM $vm -FirstBootDevice $dd
} catch {
  # roll back to the old disk
  if ($bak) {
    Remove-Item -LiteralPath $A.disk -Force -ErrorAction SilentlyContinue
    Move-Item -LiteralPath $bak -Destination $A.disk -Force
    $dd = Add-VMHardDiskDrive -VM $vm -Path $A.disk -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Passthru
    Set-VMFirmware -VM $vm -FirstBootDevice $dd
  }
  throw
}
if ($bak) { Remove-Item -LiteralPath $bak -Force }
`

// scriptResize changes vCPUs/RAM (stopped) and grows the disk.
const scriptResize = `$vm = Get-VM -Name $A.name
if ($A.cpuRam) {
  if ($vm.State -ne 'Off') { throw 'vCPUs and RAM can only change while the VM is stopped' }
  Set-VM -VM $vm -ProcessorCount ([int]$A.vcpus) -MemoryStartupBytes ([uint64]$A.ramBytes)
  if ($A.capMax -gt 0 -and $A.capMax -lt 100) { Set-VMProcessor -VM $vm -Maximum ([int]$A.capMax) } else { Set-VMProcessor -VM $vm -Maximum 100 }
  Set-VM -VM $vm -Notes $A.notes
}
if ($A.disk -and $A.sizeBytes -gt 0) {
  $dd = $vm.HardDrives | Where-Object { $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 0 } | Select-Object -First 1
  if ($dd -and $A.sizeBytes -gt (Get-VHD -Path $dd.Path).Size) { Resize-VHD -Path $dd.Path -SizeBytes ([uint64]$A.sizeBytes) }
}
`

// scriptCopy copies one file (backup to staging).
const scriptCopy = `Copy-Item -LiteralPath $A.src -Destination $A.dest -Force
(Get-VHD -Path $A.dest) | Select-Object @{n='size';e={[int64]$_.Size}} | ConvertTo-Json -Compress
`

// scriptVHDSize returns the virtual size of a VHD(X).
const scriptVHDSize = `(Get-VHD -Path $A.path) | Select-Object @{n='size';e={[int64]$_.Size}} | ConvertTo-Json -Compress
`
