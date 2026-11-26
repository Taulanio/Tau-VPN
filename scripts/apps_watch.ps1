# Tau-VPN: куда на самом деле ходят программы (только чтение, без прав администратора). Только Windows.
#   pwsh -NoProfile -File scripts\apps_watch.ps1 [-Seconds 120] [-Canary browserleaks.com,ipinfo.io] [-Port 8891]
# Пока идёт наблюдение, пользуйтесь программами: Claude Code, VS Code, Chrome, Telegram, WhatsApp.
# Что делает:
#   1. Настройки прокси: Claude Code (settings.json), VS Code (http.proxy), политики Chrome, флаг WhatsApp
#      (client\whatsapp.ps1); кто слушает порт туннеля (8891).
#   2. Раз в 0,5 с смотрит TCP-соединения (IPv4 и IPv6) этих программ, браузера Camoufox, движка WebView2 у WhatsApp
#      и всего, что запустили Claude Code и VS Code (git, node, python, ssh, MCP-серверы...).
#      «прокси» — хорошо; «внутри ПК» — норма; «старый порт» — программа стучится в порт прежнего прокси
#      (не утечка, но не работает); «к серверу напрямую» и «МИМО» — утечка.
#   3. Кэш DNS Windows: пробных имён (их открывают только в Chrome) там быть не должно — значит, имя узнал сервер, а не ПК.
# UDP так не увидеть: его закрывают политики Chrome (QUIC выкл., WebRTC только через прокси), флаг WhatsApp
# (WebRTC только через прокси) и правила брандмауэра «PC Tunnel» (client\apps.ps1).
# Очень короткое соединение (меньше 0,5 с) можно пропустить: твёрдую гарантию дают правила брандмауэра.
# Адреса серверов (secrets\servers\<id>\server.env) не печатаются: только порт и вид адреса.
# Код выхода: 0 — утечек не видно, 1 — есть [FAIL].
param([int]$Seconds = 120, [string[]]$Canary = @('browserleaks.com', 'ipinfo.io'), [int]$Port = $(if ($env:PC_TUNNEL_PORT) { [int]$env:PC_TUNNEL_PORT } else { 8891 }),
      [int[]]$OldPorts = @(8888, 8889, 8894, 8901, 1080))
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Root = Split-Path -Parent $PSScriptRoot
$Script:Fails = 0; $Script:Warns = 0
function Say([string]$Level, [string]$Text) {
    $tag = @{ ok = '[ OK ]'; warn = '[WARN]'; fail = '[FAIL]'; info = '[ .. ]' }[$Level]
    if ($Level -eq 'fail') { $Script:Fails++ } elseif ($Level -eq 'warn') { $Script:Warns++ }
    Write-Output "$tag $Text"
}
$Secrets = if ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
# адреса всех серверов из secrets\servers.txt: соединение с ними мимо туннеля — утечка
$ServerIps = @()
$ids = Get-Content -LiteralPath (Join-Path $Secrets 'servers.txt') -Encoding utf8 | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ }
foreach ($id in $ids) {
    $envf = Join-Path $Secrets "servers\$id\server.env"
    foreach ($ln in (Get-Content -LiteralPath $envf -Encoding utf8)) {
        if ($ln -match '^(IPV4|IPV6)=(.+)$') { $ServerIps += $Matches[2].Trim() }
    }
}

# ---------- 1. настройки ----------
Write-Output '== настройки прокси'
$want = "127.0.0.1:$Port"
$cs = Get-Content -Raw -LiteralPath "$env:USERPROFILE\.claude\settings.json" -Encoding utf8 | ConvertFrom-Json
foreach ($k in 'HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY') {
    $v = $cs.env.$k
    if ("$v" -match [regex]::Escape($want)) { Say ok "Claude Code: $k = $v" } else { Say fail "Claude Code: $k = '$v' (ожидается http://$want)" }
}
$vs = Get-Content -LiteralPath "$env:APPDATA\Code\User\settings.json" -Encoding utf8 | Where-Object { $_ -match '"http\.proxy"\s*:' } | Select-Object -First 1
if ("$vs" -match [regex]::Escape($want)) { Say ok "VS Code: $($vs.Trim().TrimEnd(','))" } else { Say fail "VS Code: http.proxy не $want ($("$vs".Trim()))" }
foreach ($hive in 'HKLM', 'HKCU') {
    $p = Get-ItemProperty -LiteralPath "${hive}:\Software\Policies\Google\Chrome"
    $okP = "$($p.ProxyServer)" -eq $want -and "$($p.ProxyMode)" -eq 'fixed_servers'
    $okQ = "$($p.QuicAllowed)" -eq '0'
    $okW = "$($p.WebRtcIPHandling)" -eq 'disable_non_proxied_udp'
    if ($okP -and $okQ -and $okW) { Say ok "Chrome ($hive): прокси $want, QUIC выключен, WebRTC только через прокси" }
    else { Say fail "Chrome ($hive): прокси='$($p.ProxyServer)' режим='$($p.ProxyMode)' QUIC='$($p.QuicAllowed)' WebRTC='$($p.WebRtcIPHandling)'" }
}
# WhatsApp (WebView2): флаг прокси только для него; подробная проверка — client\whatsapp.ps1 status
$wa = (Get-ItemProperty -LiteralPath 'HKCU:\Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments' -Name 'WhatsApp.Root.exe').'WhatsApp.Root.exe'
if ("$wa" -match "socks5://127\.0\.0\.1:$Port\b" -and "$wa" -match 'disable_non_proxied_udp') { Say ok "WhatsApp: флаг прокси $wa" }
elseif (Get-AppxPackage -Name '5319275A.WhatsAppDesktop') { Say fail "WhatsApp: флага прокси нет или он другой ('$wa') — client\whatsapp.ps1 status" }
else { Say info 'WhatsApp из Microsoft Store не установлен' }
# Слушающий сокет: RemotePort 0. Фильтр -State Listen сокеты mihomo иногда не находит, поэтому без него.
# Твёрдое доказательство «порт обслуживает туннель» даёт client\tunnel.ps1 status (через API mihomo).
$l = Get-NetTCPConnection -LocalPort $Port | Where-Object { $_.OwningProcess -ne 0 -and $_.RemotePort -eq 0 } | Select-Object -First 1
$lp = if ($l) { Get-Process -Id $l.OwningProcess } else { $null }
if ($lp -and "$($lp.Path)" -like "$Root\client\bin\*") { Say ok "порт $Port слушает туннель ($($lp.ProcessName))" }
elseif ($lp) { Say fail "порт $Port слушает не туннель: $($lp.ProcessName) ($($lp.Path))" }
else { Say warn "кто слушает $Port, в таблице Windows не видно — смотри client\tunnel.ps1 status" }

# ---------- 2. наблюдение ----------
$Watched = 'claude', 'Code', 'chrome', 'Telegram', 'camoufox'
$Procs = @{}
function Update-Procs { $script:Procs = @{}; foreach ($x in (Get-CimInstance Win32_Process)) { $script:Procs[[int]$x.ProcessId] = $x } }
function Get-Label([int]$ProcessId) {
    # наблюдаемая программа или потомок Claude Code / VS Code; иначе $null (чужое — не смотрим)
    $x = $Procs[$ProcessId]; if (-not $x) { return $null }
    if ("$($x.ExecutablePath)" -like "$Root\client\bin\*") { return $null }   # сам туннель (mihomo, сторож, значок): к серверу ему и надо
    $name = $x.Name -replace '\.exe$', ''
    if ($x.CommandLine -match 'tunnel_browser\.py"?\s+(check|mcp-test)') { return 'тест браузера Camoufox (домашний адрес узнаёт напрямую нарочно)' }
    if ($Watched -contains $name) { return $name }
    # WhatsApp: сам WhatsApp.Root.exe и его движок WebView2 (msedgewebview2 узнаётся и по командной строке) — главная программа
    if ($name -eq 'WhatsApp.Root' -or ($name -eq 'msedgewebview2' -and "$($x.CommandLine)" -match '--webview-exe-name=WhatsApp\.Root\.exe|WhatsAppDesktop_')) { return 'WhatsApp' }
    $cur = $x; $hops = 0
    while ($cur -and $hops -lt 12) {
        $par = $Procs[[int]$cur.ParentProcessId]
        # номер родителя Windows может отдать новому процессу: родитель не может быть моложе потомка
        if (-not $par -or $par.ProcessId -eq $cur.ProcessId -or $par.CreationDate -gt $cur.CreationDate) { break }
        $pn = $par.Name -replace '\.exe$', ''
        if ($pn -eq 'WhatsApp.Root' -or ($pn -eq 'msedgewebview2' -and "$($par.CommandLine)" -match '--webview-exe-name=WhatsApp\.Root\.exe|WhatsAppDesktop_')) { return 'WhatsApp' }
        if ($pn -eq 'claude' -or $pn -eq 'Code') { return "$pn → $name" }
        $cur = $par; $hops++
    }
    return $null
}
function Get-Kind([string]$Addr, [int]$RPort) {
    if ($Addr -in '127.0.0.1', '::1', '0.0.0.0', '::') {
        if ($RPort -eq $Port) { return "прокси $RPort" }
        if ($OldPorts -contains $RPort) { return "старый порт $RPort" }
        return 'внутри ПК'
    }
    if ($ServerIps -contains $Addr) { return 'к серверу напрямую' }
    if ($Addr -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)' -or $Addr -match '^(?i)f[cde][0-9a-f]{2}:') { return 'локальная сеть' }
    if ($Addr -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.') { return 'Tailscale' }
    return 'МИМО'
}
Write-Output "== наблюдение $Seconds с — пользуйтесь программами"
Update-Procs; $lastUpd = Get-Date
$label = @{}; $seen = @{}; $conn = @{}
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    foreach ($line in (netstat -ano)) {
        if ($line -notmatch '^\s*TCP\s' -or $line -notmatch 'ESTABLISHED|SYN_SENT') { continue }
        $f = @($line -split '\s+' | Where-Object { $_ }); if ($f.Count -lt 5) { continue }
        $procId = [int]$f[4]; if ($procId -eq 0) { continue }
        if (-not $label.ContainsKey($procId)) {
            if (-not $Procs.ContainsKey($procId) -and ((Get-Date) - $lastUpd).TotalSeconds -ge 1) { Update-Procs; $lastUpd = Get-Date }
            if (-not $Procs.ContainsKey($procId)) { continue }   # процесс уже завершился — не опознать
            $label[$procId] = Get-Label $procId
        }
        $lab = $label[$procId]; if (-not $lab) { continue }
        $i = $f[2].LastIndexOf(':'); $addr = $f[2].Substring(0, $i).Trim('[', ']'); $port = [int]$f[2].Substring($i + 1)
        $key = "$procId|$($f[1])|$($f[2])"
        if ($conn.ContainsKey($key)) { continue }
        $conn[$key] = 1
        $kind = Get-Kind $addr $port
        $state = if ($f[3] -eq 'SYN_SENT') { ' (попытка, без ответа)' } else { '' }
        $k2 = if ($kind -in 'МИМО', 'к серверу напрямую') { "$kind, порт $port$state" } else { "$kind$state" }
        $seen["$lab`t$k2"]++
    }
    Start-Sleep -Milliseconds 500
}
$running = @{}; foreach ($w in $Watched) { $running[$w] = [bool](Get-Process -Name $w) }
$running['WhatsApp'] = [bool](Get-Process -Name 'WhatsApp.Root')
$byLab = $seen.Keys | Group-Object { ($_ -split "`t")[0] }
foreach ($w in ($Watched + 'WhatsApp')) {
    if (-not ($byLab | Where-Object Name -eq $w)) { Say info ("{0,-10} {1}" -f $w, $(if ($running[$w]) { 'запущен, соединений не было' } else { 'не запущен' })) }
}
foreach ($g in ($byLab | Sort-Object Name)) {
    foreach ($k in ($g.Group | Sort-Object)) {
        $kind = ($k -split "`t")[1]; $n = $seen[$k]
        $child = $g.Name -like '* → *'
        $lvl = if ($kind -match '^МИМО|^к серверу') { if ($g.Name -like 'тест браузера*') { 'info' } elseif ($kind -match 'попытка' -or $child) { 'warn' } else { 'fail' } }
               elseif ($kind -match '^старый порт') { 'warn' } elseif ($kind -match '^локальная|^Tailscale') { 'info' } else { 'ok' }
        $note = if ($child -and $kind -match '^МИМО|^к серверу') { ' — дочерняя программа мимо туннеля (закрывают правила брандмауэра, client\apps.ps1)' } else { '' }
        Say $lvl ("{0,-10} {1}: {2}{3}" -f $g.Name, $kind, $n, $note)
    }
}

# ---------- 3. кэш DNS ----------
Write-Output '== кэш DNS Windows (пробные имена открывайте только в Chrome)'
foreach ($c in $Canary) {
    $hit = Get-DnsClientCache | Where-Object { $_.Entry -eq $c -or $_.Entry -like "*.$c" }
    if ($hit) { Say warn "$c есть в кэше DNS ПК: имя узнал сам ПК, а не сервер (если его не открывали в другой программе — утечка DNS)" }
    else { Say ok "$c — в кэше DNS ПК нет (имя узнал сервер)" }
}
if ($Script:Fails -gt 0) { Say fail "ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ [FAIL]: $Script:Fails, [WARN]: $Script:Warns"; exit 1 }
Say ok "ИТОГ: утечек не видно ([WARN]: $Script:Warns — разобрать по строкам выше)"; exit 0
