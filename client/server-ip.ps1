#requires -Version 7.0
<#
Tau-VPN — новый адрес сервера <id> в секреты ПК (сервер переехал или адрес заблокирован). Windows; на macOS и
Linux то же делает «python3 -I scripts/server.py set-ip <id> <IPv4>» (без known_hosts — см. ниже).
Адреса НИКОГДА не выводятся — ни старый, ни новый.

  1. Новый адрес — в secrets\servers\<id>\new-ip.txt (Блокнот): строка 1 — IPv4, строка 2 — IPv6 (необязательно).
  2. pwsh -NoProfile -File client\server-ip.ps1 check -Id <id>    # что будет изменено (ничего не меняет)
  3. pwsh -NoProfile -File client\server-ip.ps1 apply -Id <id>    # копии *.bak-<время> и замена
  Без -Id — первый (единственный) сервер из secrets\servers.txt.

Меняет только адрес и только в файлах этого сервера (secrets\servers\<id>\):
  server.env   — IPV4= (и IPV6=, если такая строка есть и IPv6 дан); из него строится конфиг клиента и замок python;
  known_hosts  — поле адреса в строке ключа сервера (сам ключ прежний: сервер тот же);
  ssh_config   — HostName (если такой файл есть: копия server\ssh_config.example).
Новый адрес дописывается в secrets\forbidden.txt (его ловит scripts\check_no_secrets.py перед коммитом).
Сторож может сам успеть поменять server.env (поиск адреса по имени через DoH) — тогда скрипт поправит остальное.
После apply: python -I scripts\make_client_config.py → client\tunnel.ps1 restart → client\apps.ps1 plan / apply.
Откат: файлы из копий *.bak-<время>, которые apply называет в выводе.
#>
param(
    [Parameter(Position = 0)][ValidateSet('check', 'apply')][string]$Cmd = 'check',
    [string]$Id,                                          # id сервера из secrets\servers.txt; без него — первый
    [string]$Root = (Split-Path $PSScriptRoot -Parent)   # для учения на копии; в работе не указывать
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Sec = if ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
$Script:Fails = 0
function Say([string]$Level, [string]$Text) {
    $tag = @{ ok = '[ OK ]'; warn = '[WARN]'; fail = '[FAIL]'; info = '[ .. ]'; step = '[ >> ]' }[$Level]
    if ($Level -eq 'fail') { $Script:Fails++ }
    Write-Host "$tag $Text"
}

function Test-PublicIp([string]$S, [string]$Family) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($S, [ref]$ip) -or "$($ip.AddressFamily)" -ne $Family) { return $false }
    $b = $ip.GetAddressBytes()
    if ($Family -eq 'InterNetwork') {
        if ($S -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 100 -and ($b[1] -band 0xC0) -eq 64) { return $false }   # 100.64/10 — CGNAT
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 172 -and ($b[1] -band 0xF0) -eq 16) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        return $true
    }
    if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast -or [Net.IPAddress]::IsLoopback($ip)) { return $false }
    if (($b[0] -band 0xFE) -eq 0xFC) { return $false }   # fc00::/7
    $true
}

# ---------- какой сервер ----------
$list = Join-Path $Sec 'servers.txt'
if (-not (Test-Path -LiteralPath $list)) { Say fail "нет secrets\servers.txt (scripts\server.py add …)"; exit 2 }
$ids = @(Get-Content -LiteralPath $list -Encoding utf8 | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ })
if (-not $ids) { Say fail 'в secrets\servers.txt нет ни одного сервера'; exit 2 }
if (-not $Id) { $Id = $ids[0] }
if ($Id -notin $ids) { Say fail "сервера «$Id» нет в secrets\servers.txt (есть: $($ids -join ', '))"; exit 2 }
$Dir = Join-Path $Sec "servers\$Id"
Say info "сервер $Id"

# ---------- новый адрес ----------
$newFile = Join-Path $Dir 'new-ip.txt'
if (-not (Test-Path -LiteralPath $newFile)) { Say fail "нет secrets\servers\$Id\new-ip.txt — туда пишут новый адрес (строка 1 — IPv4)"; exit 2 }
$lines = @([IO.File]::ReadAllLines($newFile) | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$new4 = if ($lines.Count -ge 1) { $lines[0] } else { '' }
$new6 = if ($lines.Count -ge 2) { $lines[1] } else { '' }
if (-not (Test-PublicIp $new4 'InterNetwork')) { Say fail 'строка 1 в new-ip.txt — не внешний IPv4-адрес (вида 203.0.113.10)'; exit 2 }
if ($new6 -and -not (Test-PublicIp $new6 'InterNetworkV6')) { Say fail 'строка 2 в new-ip.txt — не внешний IPv6-адрес'; exit 2 }
Say ok ("новый адрес прочитан: IPv4{0}" -f $(if ($new6) { ' и IPv6' } else { '' }))

# ---------- что есть сейчас ----------
$envF = Join-Path $Dir 'server.env'; $khF = Join-Path $Dir 'known_hosts'; $scF = Join-Path $Dir 'ssh_config'
if (-not (Test-Path -LiteralPath $envF)) { Say fail "нет файла secrets\servers\$Id\server.env"; exit 2 }
$envT = [IO.File]::ReadAllText($envF)
$m4 = [regex]::Match($envT, '(?m)^IPV4=(.*?)\s*$'); $m6 = [regex]::Match($envT, '(?m)^IPV6=(.*?)\s*$')
if (-not $m4.Success) { Say fail 'в server.env нет строки IPV4= — остановиться'; exit 2 }
$cur4 = $m4.Groups[1].Value.Trim('"', "'"); $cur6 = if ($m6.Success) { $m6.Groups[1].Value.Trim('"', "'") } else { '' }

# known_hosts: до первого входа его может не быть — тогда нечего менять
$haveKh = Test-Path -LiteralPath $khF
$khIp = $new4; $khHost = $null; $khNewHost = $null; $khLines = @(); $khT = ''
if ($haveKh) {
    $khT = [IO.File]::ReadAllText($khF)
    $khLines = @($khT -split "`r?`n" | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') })
    $hosts = @($khLines | ForEach-Object { ($_ -split '\s+')[0] } | Sort-Object -Unique)
    if ($hosts.Count -ne 1) { Say fail "в known_hosts разных адресов: $($hosts.Count), ожидался 1 — остановиться"; exit 2 }
    $khHost = $hosts[0]
    if ($khHost.StartsWith('|')) { Say fail 'в known_hosts адрес хэширован — заменить нельзя, остановиться'; exit 2 }
    if ($khHost -match ',') { Say fail 'в known_hosts у ключа несколько адресов — остановиться'; exit 2 }
    $khPort = $null; $khIp = $khHost
    if ($khHost -match '^\[(.+)\]:(\d+)$') { $khIp = $Matches[1]; $khPort = $Matches[2] }
    $khNewHost = if ($khPort) { "[$new4]:$khPort" } else { $new4 }
}

$haveSc = Test-Path -LiteralPath $scF
$scIp = $new4; $scT = ''
if ($haveSc) {
    $scT = [IO.File]::ReadAllText($scF)
    $mSc = [regex]::Matches($scT, '(?m)^(\s*HostName\s+)(\S+)\s*$')
    if ($mSc.Count -ne 1) { Say fail "в ssh_config строк HostName: $($mSc.Count), ожидалась 1 — остановиться"; exit 2 }
    $scIp = $mSc[0].Groups[2].Value
}

# ---------- план ----------
$plan = [ordered]@{
    'server.env IPV4'     = ($cur4 -ne $new4)
    'server.env IPV6'     = [bool]($new6 -and $m6.Success -and $cur6 -ne $new6)
    'known_hosts адрес'   = ($haveKh -and $khIp -ne $new4)
    'ssh_config HostName' = ($haveSc -and $scIp -ne $new4)
}
if (-not $haveKh) { Say info 'known_hosts ещё нет (первого входа не было) — пропускаю' }
if (-not $haveSc) { Say info 'ssh_config нет — пропускаю' }
if ($new6 -and -not $m6.Success) { Say info 'в server.env нет строки IPV6= — IPv6 не записываю (клиенту он не нужен)' }
$old = if ($cur4 -ne $new4) { $cur4 } elseif ($khIp -ne $new4) { $khIp } else { $scIp }
if ($cur4 -eq $new4 -and $khIp -ne $new4) { Say info 'server.env уже с новым адресом (видимо, сторож нашёл его сам) — правлю остальное' }
foreach ($k in $plan.Keys) { Say $(if ($plan[$k]) { 'step' } else { 'ok' }) ("{0}: {1}" -f $k, $(if ($plan[$k]) { 'будет заменён' } else { 'менять не нужно' })) }
if ($plan['known_hosts адрес'] -and $khIp -ne $old) { Say warn 'в known_hosts был не тот адрес, что в server.env — всё равно ставлю новый (ключ сервера прежний)' }
if ($plan['ssh_config HostName'] -and $scIp -ne $old) { Say warn 'в ssh_config был не тот адрес, что в server.env — всё равно ставлю новый' }

$todo = @($plan.Values | Where-Object { $_ }).Count
if (-not $todo) { Say ok 'менять нечего: везде новый адрес. Дальше — make_client_config.py и tunnel.ps1 restart'; exit 0 }
if ($Cmd -eq 'check') { Say info "ничего не изменено. Изменить: pwsh -NoProfile -File client\server-ip.ps1 apply -Id $Id"; exit 0 }

# ---------- apply ----------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$changed = @()
if ($plan['server.env IPV4'] -or $plan['server.env IPV6']) {
    Copy-Item -LiteralPath $envF -Destination "$envF.bak-$stamp"
    $t = $envT
    if ($plan['server.env IPV4']) { $t = [regex]::Replace($t, '(?m)^(IPV4=["'']?)' + [regex]::Escape($cur4), { param($x) $x.Groups[1].Value + $new4 }) }
    if ($plan['server.env IPV6']) { $t = [regex]::Replace($t, '(?m)^(IPV6=["'']?)' + [regex]::Escape($cur6), { param($x) $x.Groups[1].Value + $new6 }) }
    [IO.File]::WriteAllText($envF, $t); $changed += 'server.env'
}
if ($plan['known_hosts адрес']) {
    Copy-Item -LiteralPath $khF -Destination "$khF.bak-$stamp"
    $t = $khT
    foreach ($line in $khLines) { $t = $t.Replace($line, $khNewHost + $line.Substring($khHost.Length)) }
    [IO.File]::WriteAllText($khF, $t); $changed += 'known_hosts'
}
if ($plan['ssh_config HostName']) {
    Copy-Item -LiteralPath $scF -Destination "$scF.bak-$stamp"
    [IO.File]::WriteAllText($scF, [regex]::Replace($scT, '(?m)^(\s*HostName\s+)\S+', { param($x) $x.Groups[1].Value + $new4 })); $changed += 'ssh_config'
}
# новый адрес — в список запрещённого для коммита
$forb = Join-Path $Sec 'forbidden.txt'
$have = if (Test-Path -LiteralPath $forb) { @(Get-Content -LiteralPath $forb -Encoding utf8) } else { @() }
foreach ($v in @($new4, $new6) | Where-Object { $_ -and $_ -notin $have }) { Add-Content -LiteralPath $forb -Value $v -Encoding utf8NoBOM }

# ---------- проверка ----------
$e2 = [IO.File]::ReadAllText($envF)
$k2 = if ($haveKh) { [IO.File]::ReadAllText($khF) } else { '' }
$s2 = if ($haveSc) { [IO.File]::ReadAllText($scF) } else { '' }
$v4 = [regex]::Match($e2, '(?m)^IPV4=(.*?)\s*$').Groups[1].Value.Trim('"', "'")
if ($v4 -ne $new4) { Say fail 'server.env: IPV4 не стал новым' }
if ($haveKh -and -not ($k2 -split "`r?`n" | Where-Object { $_.StartsWith("$khNewHost ") })) { Say fail 'known_hosts: нет строки с новым адресом' }
if ($haveSc -and [regex]::Match($s2, '(?m)^\s*HostName\s+(\S+)').Groups[1].Value -ne $new4) { Say fail 'ssh_config: HostName не стал новым' }
$oldRx = '(?<![\d.])' + [regex]::Escape($old) + '(?![\d.])'   # целый адрес, не часть другого (203.0.113.1 ≠ 203.0.113.15)
if ($old -and $old -ne $new4 -and ([regex]::IsMatch($e2, $oldRx) -or [regex]::IsMatch($k2, $oldRx) -or [regex]::IsMatch($s2, $oldRx))) { Say fail 'старый адрес ещё остался в одном из файлов' }
if ($Script:Fails) { Say fail "ошибка — вернуть файлы из копий *.bak-$stamp и остановиться"; exit 1 }
Say ok ("изменено: {0}. Копии: secrets\servers\{1}\<файл>.bak-{2}" -f ($changed -join ', '), $Id, $stamp)
Say info 'дальше: python -I scripts\make_client_config.py → client\tunnel.ps1 restart → client\apps.ps1 plan / apply'
