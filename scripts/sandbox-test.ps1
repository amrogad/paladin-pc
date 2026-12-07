# End-to-end test of a fresh install in Windows Sandbox (a throwaway Windows that is wiped when it closes).
#
#   powershell -File scripts\sandbox-test.ps1            build is taken from target\release
#
# On the host it writes a .wsb file and opens the sandbox. Inside, the same script runs setup and the checks,
# writes results.txt next to the .wsb, and shuts the sandbox down. Nothing touches the host's own Paladin.
param([switch]$Inside, [string]$Out = "")

if (-not $Inside) {
    $repo = Split-Path -Parent $PSScriptRoot
    $out = Join-Path $env:TEMP "paladin-sandbox"
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $out | Out-Null
    Copy-Item "$repo\target\release\paladin.exe", "$repo\target\release\paladin-app.exe", $PSCommandPath $out
    @"
<Configuration>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>$out</HostFolder><SandboxFolder>C:\t</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>powershell -ExecutionPolicy Bypass -File C:\t\sandbox-test.ps1 -Inside -Out C:\t</Command></LogonCommand>
</Configuration>
"@ | Set-Content "$out\paladin.wsb" -Encoding UTF8
    Start-Process "$out\paladin.wsb"
    Write-Output "results: $out\results.txt (the sandbox closes itself when done)"
    exit 0
}

$log = Join-Path $Out "results.txt"
function Note($text) { Add-Content -Path $log -Value $text -Encoding UTF8 }
function Check($name, [scriptblock]$test) {
    try {
        $r = & $test
        Note ("{0}: {1}" -f $(if ($r[0]) { "PASS" } else { "FAIL" }), "$name -- $($r[1])")
    } catch {
        Note "FAIL: $name -- $($_.Exception.Message)"
    }
}
function Paladin { (cmd /c "`"C:\Program Files\Paladin\paladin.exe`" $args 2>&1" | Out-String).Trim() }
function Up($s) { $s -and $s -notmatch "isn't running|won't take commands|didn't work|is busy" }

Note "Paladin sandbox test $(Get-Date -Format s)"
$setup = (& "$Out\paladin.exe" setup 2>&1 | Out-String).Trim()
Note "setup said: $setup"

Check "the service answers" {
    for ($i = 0; $i -lt 60; $i++) { $s = Paladin status; if (Up $s) { return @($true, ($s -split "`n")[0]) }; Start-Sleep 2 }
    @($false, "no answer in 2 minutes: $s")
}
Note "service: $((sc.exe query paladin | Out-String).Trim())"
Note "pipes: $(([System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'paladin' }) -join ', ')"
# First-start setup (DNS filter download, lists, firewall, App Control) runs in the service after setup returns.
for ($i = 0; $i -lt 150; $i++) {
    if (Select-String -Path C:\ProgramData\Paladin\paladin.log -Pattern "first-start setup" -Quiet -ErrorAction SilentlyContinue) { break }
    Start-Sleep 2
}
Start-Sleep 70
Note "doctor:`n$(Paladin doctor)"

Check "an adult site is blocked by the PC's DNS" {
    $a = (Resolve-DnsName pornhub.com -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress
    @(($null -eq $a -or $a -contains "0.0.0.0"), "answer: $a")
}
Check "outside DNS (8.8.8.8) is blocked" {
    $a = Resolve-DnsName example.com -Server 8.8.8.8 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
    @(($null -eq $a), $(if ($a) { "8.8.8.8 answered" } else { "no answer" }))
}
Check "DNS over HTTPS by IP (1.1.1.1) is blocked" {
    try {
        $r = Invoke-WebRequest "https://1.1.1.1/dns-query?name=pornhub.com&type=A" -Headers @{ accept = "application/dns-json" } -UseBasicParsing -TimeoutSec 10
        @($false, "1.1.1.1 answered over HTTPS ($($r.StatusCode)): not built yet, see the masterplan")
    } catch { @($true, "no answer") }
}
Note "example.com via the filter: $((Resolve-DnsName example.com -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress -join ' ') / via Windows: $((Resolve-DnsName example.com -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress -join ' ') / adapters: $((Get-DnsClientServerAddress | Where-Object ServerAddresses | ForEach-Object { "$($_.InterfaceAlias)=$($_.ServerAddresses -join ',')" }) -join '; ')"
Note "nslookup:`n$((nslookup example.com 2>&1 | Out-String).Trim())"
Note ".NET: $(try { ([System.Net.Dns]::GetHostAddresses('example.com') | ForEach-Object IPAddressToString) -join ' ' } catch { $_.Exception.Message })"
Note "dnscache: $((Get-Service dnscache).Status) / NRPT: $((Get-DnsClientNrptPolicy | Out-String).Trim()) / DoH known: $((Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | ForEach-Object ServerAddress) -join ',')"
Clear-DnsClientCache
Note "after a cache flush: $((Resolve-DnsName example.com -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress -join ' ')"
Disable-NetFirewallRule -Name 'paladin-block-dns-UDP','paladin-block-dns-TCP'; Clear-DnsClientCache
Note "with the plain-DNS rules off: $((Resolve-DnsName example.com -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress -join ' ')"
Enable-NetFirewallRule -Name 'paladin-block-dns-UDP','paladin-block-dns-TCP'
Disable-NetFirewallRule -Name 'paladin-block-doh-UDP','paladin-block-doh-TCP'; Clear-DnsClientCache
Note "with the DoH rules off: $((Resolve-DnsName example.com -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress -join ' ')"
Enable-NetFirewallRule -Name 'paladin-block-doh-UDP','paladin-block-doh-TCP'; Clear-DnsClientCache
Check "a normal site still loads" {
    $r = Invoke-WebRequest "https://example.com" -UseBasicParsing -TimeoutSec 20
    @(($r.StatusCode -eq 200), "status $($r.StatusCode)")
}
Check "blocking a site applies at once" {
    $m = Paladin block example.org
    $a = (Resolve-DnsName example.org -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress
    @(($null -eq $a -or $a -contains "0.0.0.0"), "$m / answer: $a")
}
Check "a stricter lock applies at once" { $m = Paladin set delay-hours 24; @(($m -match "now 24"), $m) }
Check "a looser lock waits" { $m = Paladin set delay-hours 2; @(($m -match "by itself"), $m) }
Check "unblocking your own block waits the lock" { $m = Paladin unblock example.org; @(($m -match "wait|request"), $m) }
Check "an adult site is never unblocked" { $m = Paladin unblock pornhub.com; @(($m -match "^No\."), $m) }
Check "pause waits" { $m = Paladin pause; @(($m -match "request|wait"), $m) }
Check "retire waits at least a day" { $m = Paladin retire; @(($m -match "request|wait"), $m) }
Check "setup again (the update path) keeps the service answering" {
    $m = (& "$Out\paladin.exe" setup 2>&1 | Out-String).Trim()
    Start-Sleep 5
    $s = Paladin status
    @((Up $s), $m)
}
Check "a pass switches everything off" { $m = Paladin pass; @(($m -match "Pass started|lock"), $m) }
Start-Sleep 70
Check "a normal site loads during a pass" {
    $r = Invoke-WebRequest "https://example.com" -UseBasicParsing -TimeoutSec 20
    @(($r.StatusCode -eq 200), "status $($r.StatusCode)")
}
Note "requests:`n$(Paladin requests)"
Note "doctor at the end:`n$(Paladin doctor)"
Note "log:`n$(Get-Content C:\ProgramData\Paladin\paladin.log -Tail 60 -ErrorAction SilentlyContinue | Out-String)"
Note "service errors:`n$(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 30 -ErrorAction SilentlyContinue | Where-Object Message -match 'Paladin' | ForEach-Object { $_.Message } | Out-String)"
Note "done $(Get-Date -Format s)"
shutdown /s /t 5
