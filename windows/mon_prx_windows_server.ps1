<#
  Script version: 2026-12-29 (security mode also reads the age of the Kaspersky signatures; Hyper-V mode also reports the age of the newest checkpoint (newest_days); driver paths that start with \SystemRoot\ are resolved, so their signer is read; members added to security groups are checked against whitelist.csv (type group, name 'member -> group'); login history lists the failure reason, logon method and source computer of failed logins; Kaspersky Endpoint Security recognised by its service name AVP.KES.*; new scheduled tasks/services checked against whitelist.csv, -Mode newitems; earlier: 2026-12-09 failed-login count and history ignore the Remote Desktop Connection Broker knocking on its own server; earlier: scheduled task audit state, Windows Server Backup status, Hyper-V checkpoints, shadow copies, antivirus and firewall, domain controller GPO and logon script)
  MON-PRX-WINDOWS-SERVER agent script for Windows Server (Zabbix agent 2 UserParameters, integrit s.r.o.).
  Runs as the agent service account (LocalSystem). Read-only. PowerShell 5.1+.
  Output: one line of compact JSON (UTF-8).

  -Mode updates : pending updates from the last Windows Update scan stored on the machine (offline search, fast),
                  reboot flag, days since last installed update
  -Mode tasks   : enabled scheduled tasks outside \Microsoft\ with last result and time since last run
  -Mode time    : w32tm source, synchronised flag, offset to source (or to -Ref host)
  -Mode hyperv  : Hyper-V virtual machines of this host with state (empty list [] when Hyper-V is not installed)
  -Mode logins  : login history from the Security log (read only): last real logins/logoffs as text, failed logins in the
                  last 15 minutes with the top source address, distinct remote desktop logins in the last 24 hours
  -Mode audit   : is the scheduled task auditing on (Security events 4698/4699) and is the Task Scheduler log on (106/141);
                  1 = on, 0 = off, -1 = could not be read
  -Mode newitems: new/deleted scheduled tasks, new services and members added to security groups since the last run that are NOT on
                  whitelist.csv (type task/service: exact name, path and signer; type group: name 'member -> group', * matches any text); one text line per unknown event, 'none' when nothing. Keeps a small state file next to the script.
                  -DryRun = do not change the state (tests); -SinceMin = how far back the first run looks (default 6 minutes).
  -Mode ad      : domain controller only (read-only): state of the GPO list (count, newest change) and of the logon script
                  (NETLOGON files with hash, script settings inside GPOs, accounts with a logon script). Empty on other servers.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('updates', 'tasks', 'time', 'hyperv', 'logins', 'backup', 'shadow', 'security', 'ad', 'audit', 'newitems')][string]$Mode,
    [string]$Ref = '',
    [switch]$DryRun,
    [int]$SinceMin = 6,
    [string]$Whitelist = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

function Out-Json($obj) {
    ConvertTo-Json -InputObject $obj -Compress -Depth 4
}

function Get-UpdateStatus {
    # Classification IDs are language independent.
    $secClass = @('0fa1201d-4330-4fa8-8ae9-b877473b6441',  # Security Updates
                  'e6cf1350-c01b-414d-a61f-263d14d133b4')  # Critical Updates
    # Defender definitions/platform and MSRT install daily/monthly and must not count as "patched".
    $ignoreKb = 'KB2267602|KB4052623|KB2310138|KB915597'

    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    # Offline search = the result of the last scan Windows made itself. Fast (no network, no 30 s limit problem).
    $searcher.Online = $false
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")

    $now = Get-Date
    $total = 0; $security = 0; $oldest = 0
    foreach ($u in $result.Updates) {
        $total++
        $isSec = $false
        foreach ($c in $u.Categories) {
            if ($secClass -contains $c.CategoryID.ToLower()) { $isSec = $true }
        }
        if ($isSec) {
            $security++
            $age = [int][math]::Floor(($now - $u.LastDeploymentChangeTime).TotalDays)
            if ($age -gt $oldest) { $oldest = $age }
        }
    }

    $lastInstall = $null
    $count = $searcher.GetTotalHistoryCount()
    if ($count -gt 0) {
        foreach ($h in $searcher.QueryHistory(0, $count)) {
            # Operation 1 = installation, ResultCode 2 = succeeded / 3 = succeeded with errors
            if ($h.Operation -eq 1 -and ($h.ResultCode -eq 2 -or $h.ResultCode -eq 3) -and $h.Title -notmatch $ignoreKb) {
                if ($null -eq $lastInstall -or $h.Date -gt $lastInstall) { $lastInstall = $h.Date }
            }
        }
    }
    if ($null -eq $lastInstall) {
        $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($hf) { $lastInstall = $hf.InstalledOn.ToUniversalTime() }
    }
    # History dates are UTC.
    $lastDays = if ($lastInstall) { [int][math]::Floor(((Get-Date).ToUniversalTime() - $lastInstall).TotalDays) } else { 9999 }
    if ($lastDays -lt 0) { $lastDays = 0 }

    $reboot = 0
    if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { $reboot = 1 }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reboot = 1 }

    [ordered]@{
        total                = $total
        security             = $security
        security_oldest_days = $oldest
        reboot_required      = $reboot
        last_patch_days      = $lastDays
    }
}

function Get-TaskStatus {
    $now = Get-Date
    $list = @()
    foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
        $info = $t | Get-ScheduledTaskInfo
        # Never-run tasks report LastRunTime 1999-11-30 or empty.
        $age = -1
        if ($info.LastRunTime -and $info.LastRunTime.Year -ge 2000) {
            $age = [int][math]::Floor(($now - $info.LastRunTime).TotalSeconds)
        }
        $list += [ordered]@{
            key          = (($t.TaskPath + $t.TaskName) -replace '[^A-Za-z0-9._-]', '_')
            path         = $t.TaskPath
            name         = $t.TaskName
            state        = [string]$t.State
            last_result  = [uint32]$info.LastTaskResult
            last_run_age = $age
        }
    }
    , $list
}

function Get-TimeStatus([string]$ref) {
    $source = ((& w32tm /query /source) | Out-String).Trim() -replace ',0x[0-9a-fA-F]+$', ''
    $synced = 1
    # w32tm failed (e.g. Windows Time service stopped): report not synchronised, not the error text as source.
    if ($LASTEXITCODE -ne 0 -or $source -match 'error occurred|0x[0-9a-fA-F]{8}') { $source = 'unavailable'; $synced = 0 }
    if ($source -match 'Local CMOS Clock|Free-running System Clock') { $synced = 0 }

    $target = $ref
    if (-not $target -and $synced -eq 1 -and $source -notmatch 'VM IC Time Synchronization Provider') { $target = $source }

    $offset = $null
    if ($target) {
        $out = & w32tm /stripchart /computer:$target /samples:1 /dataonly 2>&1
        foreach ($line in $out) {
            if ("$line" -match '([+-]\d+[.,]\d+)s\s*$') {
                $offset = [double]::Parse(($Matches[1] -replace ',', '.'), [Globalization.CultureInfo]::InvariantCulture)
            }
        }
    }
    $o = [ordered]@{ source = $source; synced = $synced }
    # Offset only when it could be measured, so the item stays empty instead of failing.
    if ($null -ne $offset) { $o['offset'] = $offset }
    $o
}

function Get-HyperVStatus {
    # WMI of the Hyper-V role (no PowerShell module needed). No Hyper-V role = namespace missing = empty list, not an error.
    $list = @()
    try {
        $vms = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter "Caption='Virtual Machine'" -ErrorAction Stop
    } catch {
        $vms = @()
    }
    foreach ($v in $vms) {
        # Checkpoints (snapshots) of this VM: count and age of the oldest and the newest one in days (-1 = none).
        $cnt = 0; $oldest = -1; $newest = -1
        try {
            $snaps = @(Get-CimAssociatedInstance -InputObject $v -Association Msvm_SnapshotOfVirtualSystem -ErrorAction Stop)
            $cnt = $snaps.Count
            $times = @($snaps | Where-Object { $_.CreationTime } | ForEach-Object { $_.CreationTime })
            if ($times.Count -gt 0) {
                $oldest = [math]::Round(((Get-Date) - ($times | Sort-Object | Select-Object -First 1)).TotalDays, 1)
                $newest = [math]::Round(((Get-Date) - ($times | Sort-Object | Select-Object -Last 1)).TotalDays, 1)
            }
        } catch { }
        $list += [ordered]@{
            key         = [string]$v.Name
            name        = [string]$v.ElementName
            state       = [int]$v.EnabledState
            health      = [int]$v.HealthState
            checkpoints = $cnt
            oldest_days = $oldest
            newest_days = $newest
        }
    }
    , $list
}

function Test-SelfKnock($d) {
    # The server knocking on itself: the Remote Desktop Connection Broker (tssdis.exe) tries NTLM network logons as the server's own
    # name from ::1 on every user login, "user name does not exist" (0xc000006d / 0xc0000064); the Kerberos logon right after succeeds.
    # Proven on SRV-RDH-V01-BRN, 9 Dec 2026. Only this exact pattern; it is neither counted nor listed (raw events stay in the Security log).
    return ($d['TargetUserName'] -ieq $env:COMPUTERNAME -and $d['LogonType'] -eq '3' -and $d['AuthenticationPackageName'] -eq 'NTLM' -and $d['IpAddress'] -eq '::1' -and $d['Status'] -eq '0xc000006d' -and $d['SubStatus'] -eq '0xc0000064')
}

function Get-LoginStatus {
    # Security log, language independent (event data names and SIDs, not texts). Read only.
    # Listed: console (2), unlock (7), remote desktop (10) and cached (11) logins, RDP reconnect/disconnect (4778/4779) and logoffs
    # of the same kinds. Not listed: services (5), batch (4), machine accounts ($), DWM/UMFD and network logons (3, share access
    # is too noisy on file servers). Failed logins (4625) of every type are listed too, grouped per minute, user, type and address.
    $typeName = @{ '2' = 'console'; '7' = 'unlock'; '10' = 'RDP'; '11' = 'cached' }
    $now = Get-Date
    # History window: 14 days (the Zabbix item keeps it 90 days). The logon types are filtered inside the log query, so the
    # many network/service logons are never read.
    $events = @()
    $c = $now.AddDays(-14).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $q1 = "*[System[(EventID=4624 or EventID=4634) and TimeCreated[@SystemTime>='$c']] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
    $q2 = "*[System[(EventID=4647 or EventID=4778 or EventID=4779) and TimeCreated[@SystemTime>='$c']]]"
    $q3 = "*[System[(EventID=4625) and TimeCreated[@SystemTime>='$c']]]"
    foreach ($q in $q1, $q2, $q3) {
        try { $events += @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 5000 -ErrorAction Stop) } catch { }   # "No events were found" is not an error for us
    }
    $events = @($events | Sort-Object TimeCreated -Descending)

    $seen = @{}; $rows = @(); $rdp = @{}; $fail = @{}
    $failType = @{ '2' = 'console'; '3' = 'network'; '4' = 'batch'; '5' = 'service'; '7' = 'unlock'; '8' = 'network'; '9' = 'new credentials'; '10' = 'RDP'; '11' = 'cached' }
    $thisMinute = $now.ToString('MM-dd HH:mm')
    foreach ($e in $events) {
        $d = @{}
        foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
        if ($e.Id -eq 4625) {
            # Failed login: grouped per minute, user, type and address. The minute in progress is not listed yet.
            if (Test-SelfKnock $d) { continue }
            $fu = $d['TargetUserName']
            if (-not $fu -or $fu -eq '-') { continue }
            $fm = $e.TimeCreated.ToString('MM-dd HH:mm')
            if ($fm -eq $thisMinute) { continue }
            $fip = $d['IpAddress']; if ($fip -match '^(-|::1|127\.0\.0\.1)?$') { $fip = '' }
            $ft = $failType[[string]$d['LogonType']]; if (-not $ft) { $ft = 'type ' + $d['LogonType'] }
            $fk = "$fm|$fu|$ft|$fip"
            if ($fail.ContainsKey($fk)) { $fail[$fk].N++ } else { $fail[$fk] = @{ T = [datetime]($e.TimeCreated.Date.AddHours($e.TimeCreated.Hour).AddMinutes($e.TimeCreated.Minute)); U = $fu; Y = $ft; I = $fip; N = 1; W = $d['WorkstationName']; P = $d['AuthenticationPackageName']; R = $(if ($d['SubStatus'] -and $d['SubStatus'] -ne '0x0') { $d['SubStatus'] } else { $d['Status'] }) } }
            continue
        }
        $user = if ($d['TargetUserName']) { $d['TargetUserName'] } else { $d['AccountName'] }
        if (-not $user -or $user -match '\$$|^(DWM|UMFD)-\d+$') { continue }
        if ($d['TargetUserSid'] -match '^S-1-5-(18|19|20|7)$') { continue }
        $ip = if ($d['IpAddress']) { $d['IpAddress'] } else { $d['ClientAddress'] }
        if ($ip -match '^(-|::1|127\.0\.0\.1)?$') { $ip = '' }
        switch ($e.Id) {
            4624 { $type = $typeName[[string]$d['LogonType']]; $what = 'login' }
            4634 { $type = $typeName[[string]$d['LogonType']]; $what = 'logoff' }
            4647 { $type = ''; $what = 'logoff (user)' }
            4778 { $type = 'RDP'; $what = 'reconnect' }
            4779 { $type = 'RDP'; $what = 'disconnect' }
        }
        if ($e.Id -in 4624, 4634 -and -not $type) { continue }
        $t = $e.TimeCreated.ToString('MM-dd HH:mm:ss')
        $key = "$t|$what|$user|$type|$ip"
        if ($seen.ContainsKey($key)) { continue }   # one logon often writes two identical events
        $seen[$key] = 1
        if ($e.Id -eq 4624 -and $type -eq 'RDP' -and $e.TimeCreated -ge $now.AddHours(-24)) { $rdp[$key] = 1 }
        $rows += [pscustomobject]@{ T = $e.TimeCreated; S = ('{0} {1} {2}{3}{4}' -f $t, $what, $user, $(if ($type) { " ($type)" } else { '' }), $(if ($ip) { " from $ip" } else { '' })) }
    }
    foreach ($v in $fail.Values) {
        $why = @{ '0xc000006a' = 'wrong password'; '0xc0000064' = 'unknown user'; '0xc0000234' = 'account locked'; '0xc0000072' = 'account disabled'; '0xc0000071' = 'password expired'; '0xc0000070' = 'not allowed from this computer'; '0xc000006f' = 'outside allowed hours'; '0xc000015b' = 'logon type not allowed' }[[string]$v.R]
        $bits = @(); if ($why) { $bits += $why } elseif ($v.R) { $bits += "code $($v.R)" }; if ($v.P) { $bits += $v.P }; if ($v.W -and $v.W -ne '-') { $bits += "computer $($v.W)" }
        $extra = if ($bits.Count) { ' [' + ($bits -join ', ') + ']' } else { '' }
        $rows += [pscustomobject]@{ T = $v.T; S = ('{0} failed login {1} ({2}){3}{4}{5}' -f $v.T.ToString('MM-dd HH:mm:ss'), $v.U, $v.Y, $(if ($v.I) { " from $($v.I)" } else { '' }), $(if ($v.N -gt 1) { " x$($v.N)" } else { '' }), $extra) }
    }
    $rows = @($rows | Sort-Object T -Descending | ForEach-Object { $_.S })

    $failed = 0; $top = ''
    try {
        $f = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $now.AddMinutes(-15) } -ErrorAction Stop)
        $ips = @{}
        foreach ($e in $f) {
            $d = @{}
            foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            if (Test-SelfKnock $d) { continue }
            $failed++
            if ($d['IpAddress'] -and $d['IpAddress'] -ne '-') { $ips[$d['IpAddress']] = 1 + [int]$ips[$d['IpAddress']] }
        }
        if ($ips.Count -gt 0) { $b = $ips.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1; $top = "$($b.Key) ($($b.Value))" }
    } catch { }

    [ordered]@{
        failed_15m = $failed
        failed_top = $top
        rdp_24h    = $rdp.Count
        history    = (($rows | Select-Object -First 300) -join "`n")
    }
}

function Get-BackupStatus {
    # Windows Server Backup: age of the last successful backup, last result, schedule.
    $r = [ordered]@{
        installed = 0; active = 0; scheduled = 0; hours_since_success = -1
        last_result = ''; last_target = ''; versions = 0; error = ''
    }
    try {
        if (-not (Get-Service -Name wbengine -ErrorAction SilentlyContinue) -or -not (Get-Command Get-WBSummary -ErrorAction SilentlyContinue)) {
            return $r
        }
        $r.installed = 1
        $sum = Get-WBSummary -ErrorAction Stop
        if ($sum) {
            $last = $sum.LastSuccessfulBackupTime
            if ($last -and $last.Year -gt 2000) {
                $r.hours_since_success = [math]::Round(((Get-Date) - $last).TotalHours, 1)
            }
            $r.last_result = ('0x{0:X8}' -f [uint32]$sum.LastBackupResultHR)
            $r.last_target = [string]$sum.LastBackupTarget
            $r.versions    = [int]$sum.NumberOfVersions
            if ($sum.NextBackupTime -and $sum.NextBackupTime.Year -gt 2000) { $r.scheduled = 1 }
        }
        if ($r.scheduled -eq 0) {
            $pol = Get-WBPolicy -ErrorAction SilentlyContinue
            if ($pol -and $pol.Schedule -and @($pol.Schedule).Count -gt 0) { $r.scheduled = 1 }
        }
        if ($r.hours_since_success -ge 0 -or $r.scheduled -eq 1) { $r.active = 1 }
    } catch {
        $r.error = $_.Exception.Message
    }
    $r
}

function Get-ShadowStatus {
    # Shadow copies (VSS): number, age of the newest one in hours (-1 = none), highest use of a shadow storage in percent.
    $r = [ordered]@{ count = 0; newest_hours = -1; used_pct_max = 0; details = ''; error = '' }
    try {
        $copies = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop)
        $r.count = $copies.Count
        $times = @($copies | Where-Object { $_.InstallDate } | ForEach-Object { $_.InstallDate })
        if ($times.Count -gt 0) {
            $r.newest_hours = [math]::Round(((Get-Date) - ($times | Sort-Object -Descending | Select-Object -First 1)).TotalHours, 1)
        }
        $letters = @{}
        Get-CimInstance -ClassName Win32_Volume -ErrorAction SilentlyContinue | ForEach-Object { $letters[$_.DeviceID] = $_.DriveLetter }
        $lines = @()
        foreach ($st in @(Get-CimInstance -ClassName Win32_ShadowStorage -ErrorAction Stop)) {
            $id = [string]$st.Volume.DeviceID
            $vol = if ($letters[$id]) { $letters[$id] } else { $id }
            $n = @($copies | Where-Object { $_.VolumeName -eq $id }).Count
            $used = [double]$st.UsedSpace
            $max = [double]$st.MaxSpace
            $pct = -1
            if ($max -gt 0 -and $max -lt 1e15) {
                $pct = [math]::Round(100 * $used / $max, 1)
                if ($pct -gt $r.used_pct_max) { $r.used_pct_max = $pct }
            }
            $lines += ('{0} {1} copies, storage {2} GB of {3} GB' -f $vol, $n, [math]::Round($used / 1GB, 2), $(if ($max -lt 1e15) { [math]::Round($max / 1GB, 2) } else { 'unlimited' }))
        }
        $r.details = ($lines -join '; ')
    } catch {
        $r.error = $_.Exception.Message
    }
    $r
}

function Get-KasperskySignatureAge {
    # Date of the Kaspersky databases as stored in the registry by the Kaspersky Security Center Network Agent (read-only),
    # for example Protection_BasesDate = 29-12-2026 09-30-00. Read as UTC. Returns the age in days, -1 = not found or not readable.
    $age = -1
    foreach ($path in @('HKLM:\SOFTWARE\WOW6432Node\KasperskyLab\Components\34\*\*\Statistics\AVState',
                        'HKLM:\SOFTWARE\KasperskyLab\Components\34\*\*\Statistics\AVState')) {
        foreach ($k in @(Get-ItemProperty -Path $path -Name Protection_BasesDate -ErrorAction SilentlyContinue)) {
            $d = [datetime]::MinValue
            $styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
            if ([datetime]::TryParseExact([string]$k.Protection_BasesDate, 'dd-MM-yyyy HH-mm-ss', [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) {
                $days = [math]::Max([double]0, [math]::Round(([datetime]::UtcNow - $d).TotalDays, 1))
                if ($age -lt 0 -or $days -lt $age) { $age = $days }
            }
        }
    }
    $age
}

function Get-SecurityStatus {
    # Antivirus (Defender and Kaspersky with signature age; other products by running service only) and Windows Firewall profiles.
    $r = [ordered]@{ av_product = 'none'; av_running = 0; realtime = -1; signature_age_days = -1; firewall_off = 0; firewall = ''; error = '' }
    try {
        # Third-party antivirus: detected by its service name.
        $products = [ordered]@{
            'ekrn' = 'ESET'; 'SophosMcsAgent' = 'Sophos'; 'SAVService' = 'Sophos'; 'avp' = 'Kaspersky'; 'AVP.*' = 'Kaspersky'
            'masvc' = 'McAfee'; 'mfemms' = 'McAfee'; 'SepMasterService' = 'Symantec'; 'CSFalconService' = 'CrowdStrike'
            'SentinelAgent' = 'SentinelOne'; 'TmListen' = 'Trend Micro'; 'EPSecurityService' = 'Bitdefender'
            'AvastSvc' = 'Avast'; 'MBAMService' = 'Malwarebytes'
        }
        $found = @()
        $running = $false
        foreach ($k in $products.Keys) {
            $svc = Get-Service -Name $k -ErrorAction SilentlyContinue
            if ($svc) {
                $found += $products[$k]
                if ($svc.Status -eq 'Running') { $running = $true }
            }
        }
        $mp = $null
        try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
        if ($found.Count -gt 0) {
            $r.av_product = (($found | Select-Object -Unique) -join ', ')
            $r.av_running = [int]$running
            if ($found -contains 'Kaspersky') { $r.signature_age_days = Get-KasperskySignatureAge }
        } elseif ($mp -and $mp.AMServiceEnabled -and $mp.AntivirusEnabled) {
            $r.av_product = 'Microsoft Defender'
            $r.realtime = [int][bool]$mp.RealTimeProtectionEnabled
            $r.av_running = $r.realtime
            # 65535 = Defender reports no signature age (never updated): not a real age
            if ([int]$mp.AntivirusSignatureAge -lt 65535) { $r.signature_age_days = [int]$mp.AntivirusSignatureAge }
        }
        $fw = @(Get-NetFirewallProfile -ErrorAction Stop)
        $r.firewall_off = @($fw | Where-Object { -not $_.Enabled }).Count
        $r.firewall = (($fw | ForEach-Object { '{0} {1}' -f $_.Name, $(if ($_.Enabled) { 'on' } else { 'OFF' }) }) -join ', ')
    } catch {
        $r.error = $_.Exception.Message
    }
    $r
}

function Get-AdStatus {
    # Domain controller only (DomainRole 4 or 5). Read-only: LDAP reads and the NETLOGON/SYSVOL files.
    # A part that cannot be read is left out of the output (the item then keeps no new value) so a read problem never looks like a change.
    $r = [ordered]@{ is_dc = 0; error = '' }
    try {
        $role = [int](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole
        if ($role -lt 4) { return $r }
        $r.is_dc = 1
        $dn = [string]@(([adsi]'LDAP://RootDSE').Properties['defaultNamingContext'])[0]
    } catch {
        $r.error = $_.Exception.Message
        return $r
    }
    # GPO list: group policy containers in AD (name, last change, version).
    try {
        $s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=Policies,CN=System,$dn")
        $s.Filter = '(objectClass=groupPolicyContainer)'
        $s.PageSize = 500
        [void]$s.PropertiesToLoad.AddRange(@('displayname', 'whenchanged', 'versionnumber'))
        $found = $s.FindAll()
        $gpos = @($found | ForEach-Object {
            [pscustomobject]@{ Name = [string]@($_.Properties['displayname'])[0]; When = [datetime]@($_.Properties['whenchanged'])[0]; Ver = @($_.Properties['versionnumber'])[0] }
        })
        $found.Dispose()
        $newest = $gpos | Sort-Object When, Name | Select-Object -Last 1
        if ($newest) {
            $r.gpo_state = '{0} GPOs; last changed: {1} (version {2}) at {3} UTC' -f $gpos.Count, $newest.Name, $newest.Ver, $newest.When.ToString('yyyy-MM-dd HH:mm')
        }
    } catch { $r.error += ' GPO: ' + $_.Exception.Message }
    # Logon script: NETLOGON files, script settings inside GPOs, accounts that have a logon script.
    try {
        $parts = @()
        $root = '\\localhost\NETLOGON'
        $files = @(Get-ChildItem $root -Recurse -File -ErrorAction Stop | Sort-Object FullName)
        $fl = @($files | ForEach-Object { '{0} {1} B {2} sha256 {3}' -f $_.FullName.Substring($root.Length + 1), $_.Length, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.Substring(0, 12) })
        $parts += 'NETLOGON: ' + $(if ($fl.Count) { $fl -join '; ' } else { 'empty' })
        $dom = Get-ChildItem '\\localhost\SYSVOL' -Directory -ErrorAction Stop | Select-Object -First 1
        $ini = @(Get-ChildItem "\\localhost\SYSVOL\$($dom.Name)\Policies" -Recurse -Include scripts.ini, psscripts.ini -Force -ErrorAction Stop | Sort-Object FullName)
        $il = @($ini | ForEach-Object { '{0}\{1} sha256 {2}' -f $_.Directory.Parent.Parent.Name, $_.Name, (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.Substring(0, 12) })
        $parts += 'GPO scripts: ' + $(if ($il.Count) { $il -join '; ' } else { 'none' })
        $u = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn")
        $u.Filter = '(&(objectCategory=person)(objectClass=user)(scriptPath=*))'
        $u.PageSize = 500
        [void]$u.PropertiesToLoad.Add('scriptpath')
        $ufound = $u.FindAll()
        $paths = @($ufound | ForEach-Object { [string]@($_.Properties['scriptpath'])[0] })
        $ufound.Dispose()
        $grp = @($paths | Group-Object | Sort-Object Name | ForEach-Object { '{0} x{1}' -f $_.Name, $_.Count })
        $parts += 'accounts with a logon script: ' + $paths.Count + $(if ($grp.Count) { ' (' + ($grp -join ', ') + ')' } else { '' })
        $r.logon_state = $parts -join '; '
    } catch { $r.error += ' Logon script: ' + $_.Exception.Message }
    # Diagnostics for the GPO audit alert (read-only): which servers are domain controllers, who is the PDC emulator,
    # whether the audit rule exists on the Policies container, and how many GPO change events the Security log holds.
    try {
        $d = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $dcs = @($d.DomainControllers | ForEach-Object { $_.Name }) -join ', '
        $p = @()
        $p += 'DCs: ' + $dcs + '; PDC emulator: ' + $d.PdcRoleOwner.Name
        try {
            $pol = [adsi]"LDAP://CN=Policies,CN=System,$dn"
            $pol.psbase.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Sacl
            $aud = @($pol.psbase.ObjectSecurity.GetAuditRules($true, $true, [System.Security.Principal.NTAccount]) | ForEach-Object { '{0} {1} {2}' -f $_.IdentityReference, $_.AuditFlags, $_.ActiveDirectoryRights })
            $p += 'audit rules on Policies container: ' + $(if ($aud.Count) { $aud -join ' | ' } else { 'none' })
        } catch { $p += 'audit rules on Policies container: not readable (' + $_.Exception.Message + ')' }
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5136, 5137, 5141 } -MaxEvents 1000 -ErrorAction SilentlyContinue)
        $p += 'GPO change events in Security log: ' + $ev.Count + $(if ($ev.Count) { ' (newest ' + $ev[0].TimeCreated.ToString('yyyy-MM-dd HH:mm') + ')' } else { '' })
        # Newest example of each event kind (text shortened), to see the real message layout of this server.
        foreach ($id in 5137, 5141, 5136) {
            $e = $ev | Where-Object { $_.Id -eq $id } | Select-Object -First 1
            if ($e) { $m = ($e.Message -replace '\s+', ' '); $p += 'example ' + $id + ' (' + $e.TimeCreated.ToString('yyyy-MM-dd HH:mm') + '): ' + $m.Substring(0, [Math]::Min(700, $m.Length)) }
        }
        $r.diag = $p -join ' || '
    } catch { $r.error += ' Diag: ' + $_.Exception.Message }
    $r.error = $r.error.Trim()
    $r
}

function Resolve-ExePath([string]$raw) {
    # Program file of a command line or service image path: quotes, arguments and environment variables handled; relative = under Windows.
    if (-not $raw) { return '' }
    $s = [Environment]::ExpandEnvironmentVariables($raw.Trim())
    $s = $s -replace '^\\\?\?\\', ''
    $s = $s -replace '^("?)\\SystemRoot\\', ('$1' + $env:SystemRoot + '\')   # driver paths in event 7045 start with \SystemRoot\
    if ($s.StartsWith('"')) {
        $q = $s.IndexOf('"', 1)
        if ($q -gt 0) { $s = $s.Substring(1, $q - 1) }
    } else {
        $m = [regex]::Match($s, '^(.+?\.(?:exe|sys|dll|bat|cmd|ps1|vbs))(?=\s|$)', 'IgnoreCase')
        if ($m.Success) { $s = $m.Groups[1].Value }
    }
    if ($s -and -not [IO.Path]::IsPathRooted($s)) {
        # Bare program name or path relative to Windows: Windows folder, then System32, then the search path.
        $found = ''
        foreach ($base in $env:SystemRoot, (Join-Path $env:SystemRoot 'System32')) {
            $c = Join-Path $base $s
            if (-not $found -and (Test-Path -LiteralPath $c)) { $found = $c }
        }
        if (-not $found) { $g = Get-Command $s -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { $found = $g.Source } }
        if (-not $found) { $found = Join-Path $env:SystemRoot $s }
        $s = $found
    }
    return $s
}

function Get-FileSigner([string]$file) {
    $r = [pscustomobject]@{ Status = 'missing'; Signer = '' }
    if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $r }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
        $r.Status = [string]$s.Status
        if ($s.SignerCertificate) {
            $m = [regex]::Match($s.SignerCertificate.Subject, 'CN=(?:"([^"]+)"|([^,]+))')
            $r.Signer = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value.Trim() }
        }
    } catch { $r.Status = 'error' }
    $r
}

function Test-Known($list, [string]$kind, [string]$type, [string]$name, [string]$file) {
    # Whitelist rule: name equal (case-insensitive; a * in the list name matches any text, nothing else is a wildcard); path must equal the registered program when the list gives one; when the list
    # gives a signer the file must carry a valid signature of exactly that signer. A deleted task has no path: judged by name only.
    foreach ($w in $list) {
        if ($w.type -ne $type -or -not $w.name -or $name -inotmatch ('^' + [regex]::Escape($w.name).Replace('\*', '.*') + '$')) { continue }
        if ($w.scope -and $w.scope -ne 'all' -and $w.scope -ine $env:COMPUTERNAME) { continue }
        if ($kind -eq 'deleted') { return $true }
        if ($w.path) {
            $wp = Resolve-ExePath $w.path
            if (-not $file -or $wp -ine $file) { continue }
        }
        if ($w.signer) {
            $sg = Get-FileSigner $file
            if ($sg.Status -ne 'Valid' -or $sg.Signer -ine $w.signer) { continue }
        }
        return $true
    }
    return $false
}

function Get-NewItems([bool]$dry, [int]$sinceMin, [string]$wlPath) {
    # New/deleted scheduled tasks (Task Scheduler 106/141, Security 4698/4699) and new services (System 7045) since the last run that are
    # NOT on the whitelist. Prints one line per unknown event, or 'none'. The last handled record number of each log is kept in a small
    # state file, so no event is missed or reported twice. -DryRun does not touch the state (for tests).
    # No list on this server (yet) = one clear error line, never a flood of 'unknown' events.
    if (-not (Test-Path -LiteralPath $wlPath)) { return 'ERROR whitelist.csv is missing on this server' }
    $list = @(Import-Csv -LiteralPath $wlPath -Encoding UTF8)
    $stateFile = Join-Path $PSScriptRoot 'mon_prx_newitems.state'
    $state = @{}
    if (Test-Path -LiteralPath $stateFile) {
        try { $o = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json; foreach ($p in $o.PSObject.Properties) { $state[$p.Name] = [int64]$p.Value } } catch { }
    }
    $sources = @(
        @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Key = 'Microsoft-Windows-TaskScheduler/Operational'; Ids = '(EventID=106 or EventID=141)'; Prov = '' },
        @{ Log = 'Security'; Key = 'Security'; Ids = '(EventID=4698 or EventID=4699)'; Prov = '' },
        @{ Log = 'System'; Key = 'System'; Ids = '(EventID=7045)'; Prov = "Provider[@Name='Service Control Manager'] and " },
        @{ Log = 'Security'; Key = 'Security-groups'; Ids = '(EventID=4728 or EventID=4732 or EventID=4756)'; Prov = '' }
    )
    $newState = @{}
    foreach ($k in $state.Keys) { $newState[$k] = $state[$k] }
    $known = @{}; $unknown = [ordered]@{}; $errs = @()
    foreach ($s in $sources) {
        try {
            $last = -1
            if ($state.ContainsKey($s.Key)) { $last = [int64]$state[$s.Key] }
            $newest = Get-WinEvent -LogName $s.Log -MaxEvents 1 -ErrorAction SilentlyContinue
            if ($newest -and $last -gt [int64]$newest.RecordId) { $last = -1 }   # log was cleared: start again
            if ($last -lt 0) {
                $c = (Get-Date).AddMinutes(-$sinceMin).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
                $cond = "TimeCreated[@SystemTime>='$c']"
            } else { $cond = "EventRecordID>$last" }
            $q = '*[System[' + $s.Prov + $s.Ids + ' and ' + $cond + ']]'
            $ev = @()
            try { $ev = @(Get-WinEvent -LogName $s.Log -FilterXPath $q -ErrorAction Stop) }
            catch { if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') { throw } }
            $ev = @($ev | Sort-Object RecordId)
            $max = $last
            if ($last -lt 0 -and $newest) { $max = [int64]$newest.RecordId }
            foreach ($e in $ev) {
                if ([int64]$e.RecordId -gt $max) { $max = [int64]$e.RecordId }
                $d = @{}
                foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
                $kind = 'created'; $type = 'task'; $name = ''; $user = ''; $file = ''; $disp = ''
                switch ($e.Id) {
                    106 {
                        $name = [string]$d['TaskName']; $user = [string]$d['UserContext']
                        try {
                            $i = $name.LastIndexOf('\')
                            $t = Get-ScheduledTask -TaskPath $name.Substring(0, $i + 1) -TaskName $name.Substring($i + 1) -ErrorAction Stop
                            $file = Resolve-ExePath ([string]@($t.Actions)[0].Execute)
                        } catch { }
                    }
                    141 { $kind = 'deleted'; $name = [string]$d['TaskName']; $user = [string]$d['UserName'] }
                    4698 {
                        $name = [string]$d['TaskName']; $user = [string]$d['SubjectUserName']
                        $m = [regex]::Match([string]$d['TaskContent'], '<Command>(.*?)</Command>')
                        if ($m.Success) { $file = Resolve-ExePath $m.Groups[1].Value }
                    }
                    4699 { $kind = 'deleted'; $name = [string]$d['TaskName']; $user = [string]$d['SubjectUserName'] }
                    7045 { $type = 'service'; $name = [string]$d['ServiceName']; $user = [string]$d['AccountName']; $file = Resolve-ExePath ([string]$d['ImagePath']) }
                    { $_ -in 4728, 4732, 4756 } {
                        # Member added to a security group: whitelist name is 'member -> group' (a * matches any text)
                        $kind = 'added'; $type = 'group'
                        $mem = [string]$d['MemberSid']
                        try { $mem = ([Security.Principal.SecurityIdentifier]$mem).Translate([Security.Principal.NTAccount]).Value } catch {
                            if ($d['MemberName'] -and $d['MemberName'] -ne '-') { $mem = [string]$d['MemberName'] }
                        }
                        $grp = [string]$d['TargetUserName']
                        if ($mem -and $grp) { $name = $mem + ' -> ' + $grp; $disp = $mem + ' added to ' + $grp }
                        $user = [string]$d['SubjectUserName']
                    }
                }
                if (-not $name) { continue }
                $key = ($kind + '|' + $type + '|' + $name).ToLower()
                if (Test-Known $list $kind $type $name $file) { $known[$key] = 1; continue }
                if ($unknown.Contains($key) -and -not $file) { continue }
                $line = if ($type -eq 'group') { '{0} member added to a group: {1}' -f $e.TimeCreated.ToString('MM-dd HH:mm'), $disp } else { '{0} {1} {2} {3}' -f $e.TimeCreated.ToString('MM-dd HH:mm'), $kind, $type, $name }
                if ($kind -eq 'created') {
                    $sg = Get-FileSigner $file
                    $line += ' | file: ' + $(if ($file) { $file } else { 'unknown' }) + ' | signer: ' + $(if ($sg.Signer) { $sg.Signer } else { 'none' }) + ' (' + $sg.Status + ')'
                }
                if ($user) { $line += ' | by: ' + $user }
                $unknown[$key] = $line
            }
            $newState[$s.Key] = $max
        } catch { $errs += ('ERROR ' + $s.Key + ': ' + $_.Exception.Message) }
    }
    if (-not $dry) {
        try {
            $tmp = $stateFile + '.new'
            [IO.File]::WriteAllText($tmp, ($newState | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $tmp -Destination $stateFile -Force
        } catch { $errs += ('ERROR state file: ' + $_.Exception.Message) }
    }
    $out = @($unknown.Keys | Where-Object { -not $known.ContainsKey($_) } | ForEach-Object { $unknown[$_] }) + $errs
    if ($out.Count -eq 0) { return 'none' }
    return ($out -join "`n")
}

function Get-AuditStatus {
    $audit = -1
    $taskLog = -1
    # auditpol /backup is language independent: the line is found by the subcategory GUID and the last column is the number
    # (0 = no auditing, 1 = success, 2 = failure, 3 = both). Tested on SRV-FG-HV with auditing switched off and on.
    $f = Join-Path $env:TEMP "mon-prx-audit-$PID.csv"
    try {
        & auditpol.exe /backup "/file:$f" | Out-Null
        $line = Get-Content $f | Where-Object { $_ -like '*{0CCE9227-69AE-11D9-BED3-505054503030}*' } | Select-Object -First 1
        if ($line) { $audit = [int](([int]($line.Split(',')[-1]) -band 1) -eq 1) }
    } catch { }
    finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
    try {
        $cfg = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Microsoft-Windows-TaskScheduler/Operational'
        $taskLog = [int]$cfg.IsEnabled
        $cfg.Dispose()
    } catch { }
    [pscustomobject]@{ task_audit = $audit; task_log = $taskLog }
}

switch ($Mode) {
    'updates' { Out-Json (Get-UpdateStatus) }
    'tasks'   { Out-Json (Get-TaskStatus) }
    'time'    { Out-Json (Get-TimeStatus $Ref) }
    'hyperv'  { Out-Json (Get-HyperVStatus) }
    'logins'  { Out-Json (Get-LoginStatus) }
    'backup'  { Out-Json (Get-BackupStatus) }
    'shadow'  { Out-Json (Get-ShadowStatus) }
    'security' { Out-Json (Get-SecurityStatus) }
    'ad'      { Out-Json (Get-AdStatus) }
    'audit'   { Out-Json (Get-AuditStatus) }
    'newitems' { if (-not $Whitelist) { $Whitelist = Join-Path $PSScriptRoot 'whitelist.csv' }; Get-NewItems $DryRun.IsPresent $SinceMin $Whitelist }
}
