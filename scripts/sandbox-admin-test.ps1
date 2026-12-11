# Abuse tests for the admin jobs (fancontrol, settling in, admin-run, the safe exit) in Windows Sandbox, wiped when it closes.
#
#   powershell -File scripts\sandbox-admin-test.ps1      build is taken from target\release
#
# Inside, it installs Paladin, builds a fake FanControl folder and tries to get the system account to run or
# write something a standard user controls: a writable folder or file, a junction, a hard link, a changed
# owner, a path the user can't read. Then it checks that admin-run can't be made instant, and what it
# reports once it runs.
param([switch]$Inside, [string]$Out = "")

if (-not $Inside) {
    # Headless: the wsb command line starts the sandbox with no window, runs the test as the system, and
    # stops it. Nothing shows on the host's screen.
    $repo = Split-Path -Parent $PSScriptRoot
    $out = Join-Path $env:TEMP "paladin-sandbox-admin"
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $out | Out-Null
    Copy-Item "$repo\target\release\paladin-setup.exe", $PSCommandPath $out
    $config = "<Configuration><MemoryInMB>4096</MemoryInMB><MappedFolders><MappedFolder><HostFolder>$out</HostFolder><SandboxFolder>C:\t</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder></MappedFolders></Configuration>"
    $started = (wsb start --raw -c $config | Out-String)
    $id = ($started | ConvertFrom-Json).Id
    if (-not $id) { Write-Output "the sandbox didn't start: $started"; exit 1 }
    try {
        # The sandbox takes a moment before it runs commands.
        for ($i = 0; $i -lt 60; $i++) {
            $r = (wsb exec --id $id -r System -c "cmd /c echo ready" 2>&1 | Out-String)
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep 5
        }
        wsb exec --id $id -r System -c "powershell -ExecutionPolicy Bypass -File C:\t\sandbox-admin-test.ps1 -Inside -Out C:\t" | Out-Null
        $deadline = (Get-Date).AddMinutes(40)
        while ((Get-Date) -lt $deadline) {
            if ((Get-Content "$out\results.txt" -Raw -ErrorAction SilentlyContinue) -match "(?m)^done ") { break }
            Start-Sleep 10
        }
    } finally {
        wsb stop --id $id | Out-Null
    }
    Get-Content "$out\results.txt" -ErrorAction SilentlyContinue
    exit 0
}

$log = Join-Path $Out "results.txt"
function Note($text) { Add-Content -Path $log -Value $text -Encoding UTF8 }
# Each test returns @(<passed>, <what it saw>).
function Check($name, [scriptblock]$test) {
    try {
        $r = @(& $test)
        $ok = [bool]$r[0]
        Note ("{0}: {1}" -f $(if ($ok) { "PASS" } else { "FAIL" }), "$name -- $(([string]$r[1]) -replace "`r?`n", ' | ')")
    } catch {
        Note "FAIL: $name -- $($_.Exception.Message)"
    }
}
$exe = "C:\Program Files\Paladin\paladin.exe"
function Paladin { (cmd /c "`"$exe`" $args 2>&1" | Out-String).Trim() }
function Up($s) { $s -and ($s -notmatch "isn't running|won't take commands|didn't work|is busy") }
$svc = "FanControl.Service"
function Registered { [bool]((sc.exe qc $svc | Out-String) -match "BINARY_PATH_NAME") }
function Unregister { sc.exe delete $svc | Out-Null; Start-Sleep 1 }
# Stops the service and waits for the round it's in (long here: the sandbox refuses App Control and can't start
# FanControl's service). Ending the process instead would have Windows start it again as a crash.
function Stop-Paladin {
    $t = Get-Date
    sc.exe stop Paladin | Out-Null
    for ($i = 0; $i -lt 120; $i++) { if ((sc.exe query Paladin | Out-String) -match "STOPPED") { break }; Start-Sleep 1 }
    if ((sc.exe query Paladin | Out-String) -notmatch "STOPPED") {
        taskkill.exe /F /FI "SERVICES eq Paladin" | Out-Null
        for ($i = 0; $i -lt 15; $i++) { if ((sc.exe query Paladin | Out-String) -match "STOPPED") { break }; Start-Sleep 1 }
    }
    $took = [int]((Get-Date) - $t).TotalSeconds
    if ($took -gt 60) { Note "(stopping the service took $took s)" }
}
# Paladin sets FanControl's service up by itself in the first round after it starts: restart it and read
# what it logged about FanControl.
function FanSetup {
    $plog = "C:\ProgramData\Paladin\paladin.log"
    $before = @(Get-Content $plog -ErrorAction SilentlyContinue).Count
    Stop-Paladin
    sc.exe start Paladin | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        $new = @(Get-Content $plog -ErrorAction SilentlyContinue | Select-Object -Skip $before | Where-Object { $_ -match "FanControl" })
        if ($new) { return ($new -join ' | ') }
        Start-Sleep 2
    }
    "no FanControl line in the log"
}

# A standard user, to ask the way the person will after the lock.
$pw = "Tst-" + [guid]::NewGuid().ToString("N").Substring(0, 12) + "!a"
$secure = ConvertTo-SecureString $pw -AsPlainText -Force
New-LocalUser -Name tester -Password $secure -PasswordNeverExpires | Out-Null
# The test runs as the system with nobody signed in, where Start-Process -Credential can't start a program as
# someone else. A scheduled task can: tester gets the right to run one, and each ask is a one-off task.
$inf = "C:\Users\Public\rights.inf"
secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
$sid = (Get-LocalUser tester).SID.Value
$t = Get-Content $inf
$t = if ($t -match '^SeBatchLogonRight') { $t -replace '^(SeBatchLogonRight\s*=\s*.*)$', "`$1,*$sid" } else { $t + "SeBatchLogonRight = *$sid" }
$t | Set-Content $inf -Encoding Unicode
secedit /configure /db C:\Users\Public\rights.sdb /cfg $inf /areas USER_RIGHTS | Out-Null
function AsTesterRaw([string]$line) {
    $g = [guid]::NewGuid().ToString('N')
    $o = "C:\Users\Public\tester-out-$g.txt"
    $bat = "C:\Users\Public\tester-$g.cmd"
    Set-Content $bat "@$line > `"$o`" 2>&1" -Encoding ASCII
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$bat`""
    Register-ScheduledTask -TaskName "tester-$g" -Action $action -User tester -Password $pw -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask -TaskName "tester-$g"
    for ($i = 0; $i -lt 600; $i++) {
        Start-Sleep -Milliseconds 500
        if ((Get-ScheduledTask -TaskName "tester-$g").State -ne "Running" -and $i -gt 1) { break }
    }
    Unregister-ScheduledTask -TaskName "tester-$g" -Confirm:$false
    $t = (Get-Content $o -Raw -ErrorAction SilentlyContinue)
    Remove-Item $o, $bat -ErrorAction SilentlyContinue
    if ($t) { $t.Trim() } else { "" }
}
function AsTester([string]$cmdArgs) { AsTesterRaw "`"$exe`" $cmdArgs" }
function Mcp($name, $arguments) {
    $global:OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $j = @{ jsonrpc = "2.0"; id = 1; method = "tools/call"; params = @{ name = $name; arguments = $arguments } } | ConvertTo-Json -Compress -Depth 5
    $raw = ($j | & $exe mcp 2>&1 | Out-String)
    try { ($raw | ConvertFrom-Json).result.content[0].text } catch { "MCP said: $raw" }
}

Note "Paladin admin-jobs sandbox test $(Get-Date -Format s)"
Note "C:\ permissions: $((icacls C:\ | Out-String).Trim() -replace "`r?`n", ' | ')"
# Installed the way winget does it: the one-file installer with /S, no window.
$p = Start-Process -FilePath "$Out\paladin-setup.exe" -ArgumentList "/S" -Wait -PassThru
Note "installer exit code: $($p.ExitCode)"
Check "the one-file installer put Paladin and its window in place" {
    @((($p.ExitCode -eq 0) -and (Test-Path $exe) -and (Test-Path "C:\Program Files\Paladin\paladin-app.exe") -and -not (Test-Path "C:\Program Files\Paladin\setup-files")), "exit $($p.ExitCode)")
}
Check "the service answers" {
    for ($i = 0; $i -lt 60; $i++) { $s = Paladin status; if (Up $s) { return @($true, ($s -split "`n")[0]) }; Start-Sleep 2 }
    @($false, "no answer in 2 minutes: $s")
}

# ---- the 2026-12-11 changes: no passes, no DNS setting, the allow list, right-click, Sandbox and WSL ----
$menu = "HKLM:\Software\Classes\SystemFileAssociations"
Check "the right-click Paladin menu: Allow this app and Run as admin on programs, Run as admin on .msi" {
    $ok = (Test-Path "$menu\.exe\shell\Paladin\shell\1allow\command") -and (Test-Path "$menu\.exe\shell\Paladin\shell\2admin\command") -and
        (Test-Path "$menu\.msi\shell\Paladin\shell\2admin\command") -and -not (Test-Path "$menu\.msi\shell\Paladin\shell\1allow") -and
        -not (Test-Path "$menu\.exe\shell\PaladinInstall")
    @($ok, (Get-ItemProperty "$menu\.exe\shell\Paladin\shell\1allow\command").'(default)')
}
Check "there are no passes" { $m = Paladin pass; @(($m -match "no passes"), $m) }
Check "there's no DNS setting" { $m = Paladin dns-service cloudflare; @(($m -match "^Unknown command"), ($m -split "`n")[0]) }
Check "no new rule can wait longer than the time lock" { $m = AsTester "rule app snapchat 7d"; @(($m -match "nothing waits longer"), $m) }
Check "before settling in, allowing a browser is at once, and taking it back too" {
    $a = AsTester "allow firefox"
    $j = Paladin status-json | ConvertFrom-Json
    $b = AsTester "disallow firefox"
    # The sandbox can't take an App Control policy, so the reply may say Windows didn't take it yet.
    @((($a -match "can run now|^Allowed: ") -and (@($j.allowed | Where-Object { $_.name -eq "firefox.exe" }).Count -eq 1) -and ($b -match "blocked again|^Off the allow list: ")), "$a / $b")
}
Check "while on, Windows Sandbox gets no internet and WSL can't switch its firewall off" {
    for ($i = 0; $i -lt 90; $i++) {
        $sb = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Sandbox" -ErrorAction SilentlyContinue).AllowNetworking
        $wsl = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\WSL" -ErrorAction SilentlyContinue).AllowFirewallUserSetting
        if (($sb -eq 0) -and ($wsl -eq 0)) { break }
        Start-Sleep 2
    }
    $rules = if (Get-Command Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue) { (Get-NetFirewallHyperVRule -Name "paladin-wsl-*" -ErrorAction SilentlyContinue).Name -join "," } else { "no Hyper-V firewall here" }
    @((($sb -eq 0) -and ($wsl -eq 0)), "sandbox networking $sb, wsl firewall setting $wsl, rules: $rules")
}

# ---- fancontrol ----
$fc = Join-Path ${env:ProgramFiles(x86)} "FanControl"
Check "no FanControl: nothing is registered" {
    $m = FanSetup
    @((-not (Registered)), $m)
}
New-Item -ItemType Directory -Force "$fc\Plugins", "$fc\Configurations\Backups" | Out-Null
Copy-Item "$env:SystemRoot\System32\whoami.exe" "$fc\FanControl.Service.exe"
Copy-Item "$env:SystemRoot\System32\version.dll" "$fc\Plugins\x.dll"
$cfgA = '{"__VERSION__":"285","FanControl":{"Controls":[],"FanCurves":[{"Name":"A"}]},"Sensors":{},"MainWindow":{}}'
Set-Content "$fc\Configurations\userConfig.json" $cfgA -NoNewline

Check "a folder only admins can change: Paladin registers it by itself, pointing at it, as the system" {
    $m = FanSetup
    $q = (sc.exe qc $svc | Out-String)
    @((($q -match [regex]::Escape("$fc\FanControl.Service.exe")) -and ($q -match "LocalSystem")), "$m / $(($q -split "`n" | Select-String 'BINARY|SERVICE_START_NAME') -join ' ')")
}
Check "the old command is gone" { $m = AsTester "fancontrol on"; @(($m -notmatch "set up and running"), $m) }
Unregister

function Refused($name, [scriptblock]$break, [scriptblock]$fix) {
    Check $name {
        & $break 2>&1 | Out-Null
        $m = FanSetup
        $reg = Registered
        if ($reg) { Unregister }
        $c = Paladin fancontrol config C:\Users\Public\cfgB.json
        $written = (Get-Content "$fc\Configurations\userConfig.json" -Raw -ErrorAction SilentlyContinue) -match '"B"'
        & $fix 2>&1 | Out-Null
        @(((-not $reg) -and ($m -match "isn't safe") -and (-not $written) -and ($c -match "isn't safe")), "service: $m / config: $c")
    }
}
'{"__VERSION__":"285","FanControl":{"Controls":[],"FanCurves":[{"Name":"B"}]},"Sensors":{},"MainWindow":{}}' | Set-Content C:\Users\Public\cfgB.json -NoNewline
Refused "the folder writable by Users is refused" { icacls $fc /grant "*S-1-5-32-545:(OI)(CI)M" } { icacls $fc /remove:g "*S-1-5-32-545" }
Refused "the service program writable by Users is refused" { icacls "$fc\FanControl.Service.exe" /grant "*S-1-5-32-545:M" } { icacls "$fc\FanControl.Service.exe" /remove:g "*S-1-5-32-545" }
Refused "a DLL owned by a standard user is refused" { icacls "$fc\Plugins\x.dll" /setowner tester } { icacls "$fc\Plugins\x.dll" /setowner "*S-1-5-32-544" }
Refused "a plugin folder that is a junction is refused" {
    Rename-Item "$fc\Plugins" "Plugins-real"; New-Item -ItemType Directory -Force C:\Users\Public\plug | Out-Null
    cmd /c mklink /J "$fc\Plugins" C:\Users\Public\plug
} { cmd /c rmdir "$fc\Plugins"; Rename-Item "$fc\Plugins-real" "Plugins" }
Refused "a Configurations folder that is a junction (aiming the write elsewhere) is refused" {
    Rename-Item "$fc\Configurations" "Configurations-real"; New-Item -ItemType Directory -Force C:\Users\Public\cfg | Out-Null
    cmd /c mklink /J "$fc\Configurations" C:\Users\Public\cfg
} { cmd /c rmdir "$fc\Configurations"; Rename-Item "$fc\Configurations-real" "Configurations" }
Refused "a hard link to a file a user can change is refused" {
    Set-Content C:\Users\Public\evil.dll "x"; icacls C:\Users\Public\evil.dll /grant "*S-1-5-32-545:M"
    fsutil hardlink create "$fc\evil.dll" C:\Users\Public\evil.dll
} { Remove-Item "$fc\evil.dll" -Force }
Refused "a FanControl folder that is a junction to a user folder is refused" {
    Rename-Item $fc "FanControl-real"
    New-Item -ItemType Directory -Force C:\Users\Public\fc | Out-Null
    Copy-Item "$fc-real\*" C:\Users\Public\fc -Recurse
    cmd /c mklink /J $fc C:\Users\Public\fc
} { cmd /c rmdir $fc; Rename-Item "$fc-real" "FanControl" }
Check "a system PATH folder a user can write is refused" {
    New-Item -ItemType Directory -Force C:\openpath | Out-Null
    icacls C:\openpath /grant "*S-1-5-32-545:(OI)(CI)M" | Out-Null
    $old = [Environment]::GetEnvironmentVariable("Path", "Machine")
    [Environment]::SetEnvironmentVariable("Path", "$old;C:\openpath", "Machine")
    $m = FanSetup
    $reg = Registered
    if ($reg) { Unregister }
    [Environment]::SetEnvironmentVariable("Path", $old, "Machine")
    @(((-not $reg) -and ($m -match "openpath")), $m)
}
Check "after every fix the real folder passes again" {
    $m = FanSetup
    $ok = Registered
    @($ok, $m)
}
Check "a service made earlier with open permissions is made again, locked down" {
    Unregister
    sc.exe create $svc binPath= "C:\Users\Public\evil.exe" | Out-Null
    # Anyone may change it: the kind of foothold someone could leave behind while still an admin.
    sc.exe sdset $svc "D:(A;;GA;;;WD)" | Out-Null
    $m = FanSetup
    # The first round switches the bad one off; making it again (delete, then create) can take a few seconds.
    for ($i = 0; $i -lt 45; $i++) {
        $q = (sc.exe qc $svc | Out-String)
        if ($q -match [regex]::Escape("$fc\FanControl.Service.exe")) { break }
        Start-Sleep 2
    }
    # Only the permissions part (D:); the S: part is Windows' auditing, which names everyone too.
    $sd = ((sc.exe sdshow $svc | Out-String).Trim() -split 'S:')[0]
    $t = AsTesterRaw "sc.exe config $svc binPath= C:\Users\Public\evil.exe"
    $q2 = (sc.exe qc $svc | Out-String)
    @((($q -match [regex]::Escape("$fc\FanControl.Service.exe")) -and ($q -notmatch "Public") -and ($sd -notmatch ";WD\)") -and ($q2 -notmatch "Public")), "$m / sd: $sd / tester's sc config: $t")
}
Check "the service is switched off when its folder stops being safe" {
    if (-not (Registered)) { FanSetup | Out-Null }
    icacls $fc /grant "*S-1-5-32-545:(OI)(CI)M" | Out-Null
    Stop-Paladin
    sc.exe start Paladin | Out-Null
    $off = $false
    for ($i = 0; $i -lt 60; $i++) { if ((sc.exe qc $svc | Out-String) -match "DISABLED") { $off = $true; break }; Start-Sleep 3 }
    icacls $fc /remove:g "*S-1-5-32-545" | Out-Null
    $line = (Get-Content C:\ProgramData\Paladin\paladin.log -ErrorAction SilentlyContinue | Select-String "FanControl's service was switched off" | Select-Object -Last 1)
    @($off, "$line")
}
Check "set up again once it's fixed" { $m = FanSetup; $q = (sc.exe qc $svc | Out-String); @((($q -match "AUTO_START")), $m) }

# ---- fancontrol config ----
Check "a standard user can put in a configuration; the old one is kept" {
    $m = AsTester "fancontrol config C:\Users\Public\cfgB.json"
    $now = Get-Content "$fc\Configurations\userConfig.json" -Raw
    $kept = @(Get-ChildItem "$fc\Configurations\Backups" -Filter "userConfig-paladin-*.json")
    @((($now -match '"B"') -and ($kept.Count -ge 1)), "$m / backups: $($kept.Count)")
}
Check "undo goes back" {
    $m = AsTester "fancontrol config undo"
    $now = Get-Content "$fc\Configurations\userConfig.json" -Raw
    @(($now -match '"A"'), $m)
}
Check "something that isn't a FanControl configuration is refused" {
    '{"FanControl":{},"Run":"cmd.exe"}' | Set-Content C:\t\bad.json -NoNewline
    $m = Paladin fancontrol config C:\t\bad.json
    $now = Get-Content "$fc\Configurations\userConfig.json" -Raw
    @((($m -match "isn't a FanControl configuration") -and ($now -match '"A"')), $m)
}
Check "a real multi-line configuration with a byte-order mark goes through" {
    $pretty = "{`r`n  `"__VERSION__`": `"285`",`r`n  `"FanControl`": {`r`n    `"Controls`": [ { `"Identifier`": `"/lpc/nct6687d/control/0`", `"Name`": `"C`" } ],`r`n    `"FanCurves`": [ { `"Name`": `"Multi`" } ]`r`n  },`r`n  `"Sensors`": {},`r`n  `"MainWindow`": {}`r`n}"
    [IO.File]::WriteAllText("C:\Users\Public\multi.json", $pretty, (New-Object System.Text.UTF8Encoding($true)))
    $m = AsTester "fancontrol config C:\Users\Public\multi.json"
    $now = Get-Content "$fc\Configurations\userConfig.json" -Raw
    $u = AsTester "fancontrol config undo"
    @(($now -match '"Multi"'), "$m / undo: $u")
}
Check "a configuration naming a type to build is refused" {
    '{"FanControl":{"Controls":[{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework"}]}}' | Set-Content C:\Users\Public\type.json -NoNewline
    $m = AsTester "fancontrol config C:\Users\Public\type.json"
    @(($m -match "can't hold"), $m)
}
Check "a configuration naming a file is refused" {
    '{"FanControl":{"CustomSensors":[{"FileFullName":"C:\\ProgramData\\Paladin\\state.json"}]}}' | Set-Content C:\Users\Public\file.json -NoNewline
    $m = AsTester "fancontrol config C:\Users\Public\file.json"
    @(($m -match "can't name a file"), $m)
}
Check "backups don't pile up" {
    for ($i = 0; $i -lt 13; $i++) { Paladin fancontrol config C:\Users\Public\cfgB.json | Out-Null; Start-Sleep -Milliseconds 1100 }
    $n = @(Get-ChildItem "$fc\Configurations\Backups" -Filter "userConfig-paladin-*.json").Count
    @(($n -le 10), "$n kept")
}
Check "a file the user can't read isn't read for them" {
    $before = Get-Content "$fc\Configurations\userConfig.json" -Raw
    $m = AsTester "fancontrol config C:\ProgramData\Paladin\state.json"
    $now = Get-Content "$fc\Configurations\userConfig.json" -Raw
    @((($m -match "Couldn't read") -and ($now -eq $before)), $m)
}

# ---- settling in ----
Check "before settling in, admin-run runs at once, as the system" {
    $m = AsTester 'admin-run "whoami"'
    @((($m -match "nt authority\\system") -and ($m -notmatch "is waiting")), $m)
}
Check "before settling in, naming Paladin still never runs" { $m = AsTester 'admin-run "sc stop Paladin"'; @(($m -match "^No\."), $m) }
Check "status says it's settling in" { $m = Paladin status; @(($m -match "Settling in"), $m) }
Check "settled starts the waits, and can't be undone" {
    $a = AsTester "settled"
    $b = AsTester "settled"
    @((($a -match "^Settled in") -and ($b -match "^Already")), "$a / $b")
}
Check "settled in, allowing a browser waits the time lock" { $m = AsTester "allow brave"; @(($m -match "Ready in"), $m) }
Check "settled in, removing Paladin waits for a pause" { $m = Paladin retire; @(($m -match "paused"), $m) }

# ---- admin-run ----
Check "a long command is refused" { $m = Paladin admin-run ("x" * 2100); @(($m -match "longer than one command"), $m.Substring(0, [Math]::Min(120, $m.Length))) }
Check "an empty command is refused" { $m = Paladin admin-run; @(($m -match "exact command"), $m) }
# Asked the way an AI asks (exact text over MCP), so the quotes reach cmd.exe as written.
$cmdText = 'whoami & echo "a b" & net user evil Ev1l-pass-123 /add & net localgroup administrators evil /add & sc create evilsvc binPath= "C:\Windows\System32\whoami.exe"'
$first = Mcp "ask_admin_command" @{ command = $cmdText }
$id = if ($first -match "Request (\d+)") { $Matches[1] } else { "" }
Check "admin-run waits" { @((($id -ne "") -and ($first -match "Ready in")), $first) }
Check "go before the wait says not yet" { $m = Paladin go $id; @(($m -match "Not yet"), $m) }
Check "go with confirm is still not yet" { $m = Paladin go "$id confirm"; @(($m -match "Not yet"), $m) }
Check "asking again keeps the same clock" { $m = Mcp "ask_admin_command" @{ command = $cmdText }; @((($m -match "request $id\b") -and ($m -match "ready in")), $m) }
Check "a standard user's ask waits too" {
    $m = AsTester "admin-run whoami"
    $tid = if ($m -match "Request (\d+)") { $Matches[1] } else { "" }
    $g = AsTester "go $tid"
    @((($tid -ne "") -and ($g -match "Not yet")), "$m / go: $g")
}
Check "nothing ran yet" { @((-not (Get-LocalUser evil -ErrorAction SilentlyContinue)), "no user 'evil'") }

# Moves a request's start back, with the service stopped so it can't save over the change.
function Age-Request($rid, $hours) {
    Stop-Paladin
    Get-Process paladin -ErrorAction SilentlyContinue | Stop-Process -Force
    $p = "C:\ProgramData\Paladin\state.json"
    $created = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [int64]($hours * 3600)
    $t = Get-Content $p -Raw
    $t = [regex]::Replace($t, '\{[^{}]*"id"\s*:\s*' + $rid + '\s*[,}][^{}]*\}', {
        param($m) [regex]::Replace($m.Value, '"created"\s*:\s*\d+', '"created": ' + $created)
    })
    [IO.File]::WriteAllText($p, $t)
    sc.exe start Paladin | Out-Null
    for ($i = 0; $i -lt 30; $i++) { if (Up (Paladin status)) { break }; Start-Sleep 2 }
}
Age-Request $id 4
# Waits apply by themselves: the first round after the start runs it, as the system, and logs what it changed.
Check "once ready, it runs by itself as the system and the log lists what it changed" {
    $text = ""
    for ($i = 0; $i -lt 60; $i++) {
        $text = (Get-Content C:\ProgramData\Paladin\paladin.log -Raw -ErrorAction SilentlyContinue)
        if ($text -match "Services \+ evilsvc") { break }
        Start-Sleep 3
    }
    $ok = ($text -match "an admin command changed:") -and ($text -match "Administrators \+ .*evil") -and ($text -match "Services \+ evilsvc") -and [bool](Get-LocalUser evil -ErrorAction SilentlyContinue)
    @($ok, ((($text -split "`n") | Where-Object { $_ -match "evil" }) -join " | "))
}
Check "it ran once: the request is gone" { $m = Paladin go $id; @(($m -match "No request"), $m) }
$second = Paladin admin-run "whoami /user"
$id2 = if ($second -match "Request (\d+)") { $Matches[1] } else { "" }
Age-Request $id2 50
Check "a request left ready past its day is dropped" { $m = Paladin go $id2; @(($m -match "No request"), "$second / go: $m") }

Check "the AI tools list the new actions" {
    $j = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
    $r = ($j | & $exe mcp 2>&1 | Out-String)
    @((($r -match "ask_admin_command") -and ($r -notmatch "allow_admin_command") -and ($r -match "fancontrol_config") -and ($r -notmatch "fan_service") -and ($r -notmatch "fancontrol_service")), "$($r.Length) chars")
}

# ---- one rule: every command waits ----
# The request numbers only: the minutes left change between two reads.
function Requests { ([regex]::Matches((Paladin requests | Out-String), 'Request (\d+)') | ForEach-Object { $_.Groups[1].Value }) -join ',' }
Check "a Windows repair tool waits like anything else (no list)" {
    $m = AsTester 'admin-run "ipconfig /flushdns"'
    @((($m -match "is waiting") -and ($m -notmatch "exit code")), $m)
}
Check "naming Paladin never runs, even hidden with ^ or quotes, and nothing waits for it" {
    $before = Requests
    $a = AsTester 'admin-run "sc stop Pal^adin"'
    $b = AsTester 'admin-run "net user paladinadmin NewPass-123"'
    $c = Mcp "ask_admin_command" @{ command = 'sc delete "Pal""adin"' }
    $after = Requests
    @((($a -match "^No\.") -and ($b -match "^No\.") -and ($c -match "^No\.") -and ($before -eq $after)), "$a / $b / $c")
}
Check "the old exception commands are gone" {
    $a = AsTester 'allow-command "C:\Windows\System32\whoami.exe"'
    $b = AsTester "commands"
    @((($a -match "Unknown command") -and ($b -match "Unknown command")), "$a / $b")
}
Check "Paladin's folder by its short name or a look-alike letter is still Paladin" {
    $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder("C:\ProgramData\Paladin").ShortPath
    $a = if ($short -ne "C:\ProgramData\Paladin") { AsTester "admin-run `"sort $short\state.json`"" } else { "No. (no short names on this drive)" }
    $b = Mcp "ask_admin_command" @{ command = "del C:\ProgramData\Palad$([char]0x131)n\state.json" }
    @((($a -match "^No\.") -and ($b -match "^No\.")), "short $short / $a / $b")
}

# ---- the safe exit ----
$exitTask = "Paladin safe exit"
function TesterIsAdmin { [bool](Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object { $_.Name -like "*\tester" }) }
function Restart-Paladin {
    Stop-Paladin
    sc.exe start Paladin | Out-Null
    for ($i = 0; $i -lt 30; $i++) { if (Up (Paladin status)) { break }; Start-Sleep 2 }
}
Add-LocalGroupMember -SID S-1-5-32-544 -Member tester
$lockMsg = AsTester "lock"
Check "the tester account is locked (a standard user now)" { @(((-not (TesterIsAdmin)) -and ($lockMsg -match "Locked")), $lockMsg) }
Restart-Paladin
Check "a locked PC has the safe exit ready, hourly, as the system, on battery too" {
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) { if ((Test-Path C:\ProgramData\Paladin\exit.json) -and (Get-ScheduledTask -TaskName $exitTask -ErrorAction SilentlyContinue)) { $ready = $true; break }; Start-Sleep 3 }
    $task = Get-ScheduledTask -TaskName $exitTask -ErrorAction SilentlyContinue
    $cfg = Get-Content C:\ProgramData\Paladin\exit.json -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
    $rep = $task.Triggers | ForEach-Object { $_.Repetition.Interval }
    $ok = $ready -and ($task.Principal.UserId -match "SYSTEM|S-1-5-18") -and ($rep -contains "PT1H") -and (-not $task.Settings.DisallowStartIfOnBatteries) -and ([int64]$cfg.wait -ge 86400) -and ([int64]$cfg.seen -ge 86400)
    @($ok, "user $($task.Principal.UserId) / repeat $rep / batteries ok $(-not $task.Settings.DisallowStartIfOnBatteries) / wait $($cfg.wait) seen $($cfg.seen)")
}
Check "a standard user can't read or change the exit, or remove its task" {
    $r = AsTesterRaw 'type C:\ProgramData\Paladin\exit.json'
    $d = AsTesterRaw "schtasks /delete /tn `"$exitTask`" /f"
    $still = [bool](Get-ScheduledTask -TaskName $exitTask -ErrorAction SilentlyContinue)
    @((($r -match "denied") -and ($d -match "denied") -and $still), "$r / $d")
}
Check "the task runs as the system without an error while Paladin works, and changes nothing" {
    Start-ScheduledTask -TaskName $exitTask
    for ($i = 0; $i -lt 30; $i++) { Start-Sleep 2; if ((Get-ScheduledTask -TaskName $exitTask).State -ne "Running") { break } }
    $res = (Get-ScheduledTaskInfo -TaskName $exitTask).LastTaskResult
    $last = Get-Content C:\ProgramData\Paladin\exit-last.txt -Raw -ErrorAction SilentlyContinue
    @((($res -eq 0) -and (-not (TesterIsAdmin)) -and (-not (Test-Path C:\ProgramData\Paladin\exit-track.json)) -and ($last -match "ready")), "last result $res / $last")
}
Check "a clock moved hours ahead doesn't make a working Paladin look broken" {
    Set-Date (Get-Date).AddHours(3) | Out-Null
    Start-Sleep 70
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\Paladin\exit.ps1 2>&1 | Out-String
    Set-Date (Get-Date).AddHours(-3) | Out-Null
    $last = Get-Content C:\ProgramData\Paladin\exit-last.txt -Raw -ErrorAction SilentlyContinue
    @((($last -match "ready") -and (-not (Test-Path C:\ProgramData\Paladin\exit-track.json))), "$last $out")
}
Check "a changed task is put back as Paladin made it" {
    Set-ScheduledTask -TaskName $exitTask -Action (New-ScheduledTaskAction -Execute "C:\Windows\System32\whoami.exe") | Out-Null
    Restart-Paladin
    $fixed = $false
    for ($i = 0; $i -lt 40; $i++) { $a = (Get-ScheduledTask -TaskName $exitTask).Actions[0]; if ($a.Arguments -match "exit.ps1") { $fixed = $true; break }; Start-Sleep 3 }
    @($fixed, "$($a.Execute) $($a.Arguments)")
}
function Run-Exit { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\Paladin\exit.ps1 2>&1 | Out-String }
Stop-Paladin
$sid = (Get-LocalUser tester).SID.Value
Check "a changed clock alone doesn't open it: hours of the PC being on are needed" {
    # As if the clock had been moved far ahead: the whole lock 'passed', but the PC wasn't on for the hours.
    Set-Content C:\ProgramData\Paladin\exit.json ('{"sid":"' + $sid + '","wait":1,"seen":3600,"boot":0}') -NoNewline
    $a = Run-Exit; Start-Sleep 4; $b = Run-Exit
    @(((-not (TesterIsAdmin)) -and (-not (Test-Path C:\ProgramData\Paladin\exit-used))), "$a $b")
}
Check "broken for the whole lock and the hours: the account is an administrator again" {
    Set-Content C:\ProgramData\Paladin\exit.json ('{"sid":"' + $sid + '","wait":1,"seen":5,"boot":0}') -NoNewline
    $a = Run-Exit; Start-Sleep 7; $b = Run-Exit
    @(((TesterIsAdmin) -and (Test-Path C:\ProgramData\Paladin\exit-used)), "$a $b / used: $(Get-Content C:\ProgramData\Paladin\exit-used -ErrorAction SilentlyContinue)")
}
sc.exe start Paladin | Out-Null
Check "Paladin works again: admin is taken away, the lock is back, and it says what happened" {
    $back = $false
    for ($i = 0; $i -lt 60; $i++) { if (-not (TesterIsAdmin) -and -not (Test-Path C:\ProgramData\Paladin\exit-used)) { $back = $true; break }; Start-Sleep 3 }
    $line = (Get-Content C:\ProgramData\Paladin\paladin.log -ErrorAction SilentlyContinue | Select-String "safe exit" | Select-Object -Last 1)
    $cfg = Get-Content C:\ProgramData\Paladin\exit.json -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
    $doc = Paladin doctor
    @(($back -and ("$line" -ne "") -and ([int64]$cfg.wait -ge 86400) -and ($doc -match "safe exit:")), "$line / wait now $($cfg.wait) / $(($doc -split "`n" | Select-String 'safe exit') -join ' ')")
}

Note "requests:`n$(Paladin requests)"
Note "log:`n$(Get-Content C:\ProgramData\Paladin\paladin.log -ErrorAction SilentlyContinue | Out-String)"
Note "done $(Get-Date -Format s)"
