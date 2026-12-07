# Paladin's safe exit. Windows runs this every hour as the system, from Paladin's own folder (only the
# system and administrators can change it). It needs nothing of Paladin's program to work.
#
# On a locked PC the person's account is a standard user and only Paladin's service can hand out admin.
# If that service stays broken for the whole time lock, and for many hours of the PC actually being on,
# the account becomes an administrator again. When the service works again it takes admin away and signs
# the person out once, so the lock is back.
#
# Every run leaves one line in exit-last.txt (when, and what it found), which 'paladin doctor' shows.
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$lastPath = Join-Path $dir 'exit-last.txt'
function Say($what) {
    try { Set-Content -Path $lastPath -Encoding ASCII -Value ("{0} {1}" -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $what) } catch {}
}
try {
    $cfgPath = Join-Path $dir 'exit.json'
    $trackPath = Join-Path $dir 'exit-track.json'
    $usedPath = Join-Path $dir 'exit-used'
    if (-not (Test-Path $cfgPath)) {
        Remove-Item $trackPath -ErrorAction SilentlyContinue
        Say 'off (this PC is not locked)'
        exit 0
    }
    if (Test-Path $usedPath) {
        Remove-Item $trackPath -ErrorAction SilentlyContinue
        Say 'opened (admin is back until Paladin works again)'
        exit 0
    }
    $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
    $nowUtc = [DateTime]::UtcNow
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

    # Working: the service runs and finished a round of checks in the last 15 minutes. Both times come from
    # this PC's own clock (the file's write time and now), so moving the clock moves both. A write time
    # ahead of now means the clock was just moved back: the service rewrites it within a minute.
    $healthy = $false
    $svc = Get-Service -Name 'Paladin' -ErrorAction SilentlyContinue
    $alivePath = Join-Path $dir 'alive'
    if ($svc -and $svc.Status -eq 'Running' -and (Test-Path $alivePath)) {
        $age = ($nowUtc - (Get-Item $alivePath).LastWriteTimeUtc).TotalSeconds
        if ($age -lt 900) { $healthy = $true }
    }
    if ($healthy) {
        Remove-Item $trackPath -ErrorAction SilentlyContinue
        Say 'ready (Paladin works)'
        exit 0
    }

    # Milliseconds since Windows started (wraps every 49 days; only the step between two runs is used).
    $tick = [int64][Environment]::TickCount -band 0xFFFFFFFFL
    # Just after Windows starts, Paladin may not have finished its first round yet: that isn't broken.
    $boot = if ($null -ne $cfg.boot) { [int64]$cfg.boot } else { 1200L }
    if ($tick -lt $boot * 1000) {
        Say 'waiting for Windows to finish starting'
        exit 0
    }
    $old = $null
    if (Test-Path $trackPath) {
        try { $old = Get-Content $trackPath -Raw | ConvertFrom-Json } catch { $old = $null }
    }
    if (-not $old -or $null -eq $old.tick -or $null -eq $old.since -or $null -eq $old.seen) {
        $t = [pscustomobject]@{ since = $now; tick = $tick; seen = 0L }
    } else {
        # Broken at the last run and still broken: the time between counts as the PC being on, but never
        # more than a little over the hour between runs, so sleep or hibernation can't add more than that.
        # After a restart the count went down: only the time since this start counts.
        $step = if ($tick -ge [int64]$old.tick) { $tick - [int64]$old.tick } else { $tick }
        $t = [pscustomobject]@{ since = [int64]$old.since; tick = $tick; seen = [int64]$old.seen + [math]::Min([int64]($step / 1000), 3900) }
    }
    $t | ConvertTo-Json -Compress | Set-Content -Path $trackPath -Encoding ASCII
    if (($now - [int64]$t.since) -lt [int64]$cfg.wait -or [int64]$t.seen -lt [int64]$cfg.seen) {
        Say ("waiting (Paladin isn't working: {0} of {1} hours by the clock, {2} of {3} hours on)" -f [int](($now - [int64]$t.since) / 3600), [int]([int64]$cfg.wait / 3600), [int]([int64]$t.seen / 3600), [int]([int64]$cfg.seen / 3600))
        exit 0
    }

    # The exit: admin back, Windows' recovery screens back on, and a note of it.
    $sid = New-Object Security.Principal.SecurityIdentifier([string]$cfg.sid)
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $sid
    } catch {
        # Already a member is fine. Otherwise try the older way (Add-LocalGroupMember fails on some PCs).
        if ($_.FullyQualifiedErrorId -notlike '*MemberExists*') {
            $group = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            try { ([ADSI]"WinNT://./$group,group").Add("WinNT://$($sid.Value)") } catch { if ($_.Exception.Message -notlike '*already a member*') { throw } }
        }
    }
    $when = [DateTimeOffset]::FromUnixTimeSeconds([int64]$t.since).LocalDateTime.ToString('d MMM yyyy HH:mm')
    Set-Content -Path $usedPath -Encoding ASCII -Value "$now $($sid.Value) broken since $when"
    Remove-Item $trackPath -ErrorAction SilentlyContinue
    Say "opened (Paladin wasn't working since $when)"
    $ErrorActionPreference = 'Continue'
    try { & "$env:SystemRoot\System32\reagentc.exe" /enable *> $null } catch {}
    $text = "Paladin hasn't worked since $when, so your account is an administrator again (sign out and in to use it). Run 'paladin setup' as administrator to repair Paladin; once it works, the lock is back."
    try { & "$env:SystemRoot\System32\eventcreate.exe" /T WARNING /ID 100 /L APPLICATION /SO 'Paladin safe exit' /D $text *> $null } catch {}
    $msg = "$env:SystemRoot\System32\msg.exe"
    if (Test-Path $msg) { try { & $msg '*' $text *> $null } catch {} }
    exit 0
} catch {
    # A broken exit must not be silent: the person would only find out by being stuck.
    $why = "$($_.Exception.Message)" -replace "`r?`n", ' '
    Say "error ($why)"
    try { & "$env:SystemRoot\System32\eventcreate.exe" /T ERROR /ID 101 /L APPLICATION /SO 'Paladin safe exit' /D "Paladin's safe exit couldn't run: $why" *> $null } catch {}
    exit 1
}
