<#
  Script version: 2026-12-09 (failed-login count and history ignore the Remote Desktop Connection Broker knocking on its own server; earlier: scheduled task audit state, Windows Server Backup status, Hyper-V checkpoints, shadow copies, antivirus and firewall, domain controller GPO and logon script)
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
  -Mode ad      : domain controller only (read-only): state of the GPO list (count, newest change) and of the logon script
                  (NETLOGON files with hash, script settings inside GPOs, accounts with a logon script). Empty on other servers.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('updates', 'tasks', 'time', 'hyperv', 'logins', 'backup', 'shadow', 'security', 'ad', 'audit')][string]$Mode,
    [string]$Ref = ''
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
        # Checkpoints (snapshots) of this VM: count and age of the oldest one in days (-1 = none).
        $cnt = 0; $oldest = -1
        try {
            $snaps = @(Get-CimAssociatedInstance -InputObject $v -Association Msvm_SnapshotOfVirtualSystem -ErrorAction Stop)
            $cnt = $snaps.Count
            $times = @($snaps | Where-Object { $_.CreationTime } | ForEach-Object { $_.CreationTime })
            if ($times.Count -gt 0) {
                $oldest = [math]::Round(((Get-Date) - ($times | Sort-Object | Select-Object -First 1)).TotalDays, 1)
            }
        } catch { }
        $list += [ordered]@{
            key         = [string]$v.Name
            name        = [string]$v.ElementName
            state       = [int]$v.EnabledState
            health      = [int]$v.HealthState
            checkpoints = $cnt
            oldest_days = $oldest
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
            if ($fail.ContainsKey($fk)) { $fail[$fk].N++ } else { $fail[$fk] = @{ T = [datetime]($e.TimeCreated.Date.AddHours($e.TimeCreated.Hour).AddMinutes($e.TimeCreated.Minute)); U = $fu; Y = $ft; I = $fip; N = 1 } }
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
        $rows += [pscustomobject]@{ T = $v.T; S = ('{0} failed login {1} ({2}){3}{4}' -f $v.T.ToString('MM-dd HH:mm:ss'), $v.U, $v.Y, $(if ($v.I) { " from $($v.I)" } else { '' }), $(if ($v.N -gt 1) { " x$($v.N)" } else { '' })) }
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

function Get-SecurityStatus {
    # Antivirus (Microsoft Defender proven; other products by running service only) and Windows Firewall profiles.
    $r = [ordered]@{ av_product = 'none'; av_running = 0; realtime = -1; signature_age_days = -1; firewall_off = 0; firewall = ''; error = '' }
    try {
        # Third-party antivirus: detected by its service name.
        $products = [ordered]@{
            'ekrn' = 'ESET'; 'SophosMcsAgent' = 'Sophos'; 'SAVService' = 'Sophos'; 'avp' = 'Kaspersky'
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
}
