#requires -Version 7.0
<#
Tau-VPN — WhatsApp Desktop (Microsoft Store) через туннель (Windows). Включать по желанию; запись whatsapp в client\apps.json.

WhatsApp из Microsoft Store сделан на WebView2: в сеть ходит не WhatsApp.Root.exe, а общий движок Windows
msedgewebview2.exe — им же пользуются поиск Windows и другие программы. Замок брандмауэра на общий движок задел бы их,
поэтому WhatsApp направляется в туннель флагом прокси только для него (документ Microsoft «WebView2 browser flags»):
  HKCU\Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments, значение «WhatsApp.Root.exe» =
  --proxy-server=socks5://127.0.0.1:8891 --force-webrtc-ip-handling-policy=disable_non_proxied_udp
С этим флагом движок в обход прокси не ходит: туннель не работает — WhatsApp без связи, а не напрямую. Имена серверов
узнаёт сервер туннеля (SOCKS5 передаёт имя). Звонки (WebRTC) — только через прокси по TCP, UDP мимо прокси запрещён.
Порт 8891 зашит в клиент; PC_TUNNEL_PORT нужна только тем, кто сам пересобрал клиент с другим портом.

  pwsh -NoProfile -File client\whatsapp.ps1 status    # флаг, с ним ли запущен WhatsApp, куда он ходит (только чтение, ~20 с)
  pwsh -NoProfile -File client\whatsapp.ps1 on        # записать флаг — окно UAC; затем restart
  pwsh -NoProfile -File client\whatsapp.ps1 restart   # закрыть WhatsApp и открыть снова (флаг действует только так)
  pwsh -NoProfile -File client\whatsapp.ps1 off       # убрать флаг — окно UAC; затем restart: WhatsApp снова напрямую
Чужие значения в реестре скрипт не трогает. Журнал команд с правами администратора — logs\whatsapp-<команда>-<время>.log.
#>
param(
    [Parameter(Position = 0)][ValidateSet('status', 'on', 'off', 'restart')][string]$Cmd = 'status',
    [int]$Seconds = 20,  # status: сколько секунд смотреть соединения WhatsApp
    [switch]$Elevated,   # служебный: запущен этим же скриптом с правами администратора
    [string]$Log,        # служебный: куда писать вывод в режиме -Elevated
    [string]$UserSid,    # служебный: чья ветка HKCU должна меняться (окно UAC может подтвердить другая учётная запись)
    [string]$SecretsDir  # служебный: папка секретов (окно UAC не наследует PC_TUNNEL_SECRETS)
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$Root      = Split-Path $PSScriptRoot -Parent
$Secrets   = if ($SecretsDir) { $SecretsDir } elseif ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
$Api       = 'http://127.0.0.1:8902'
$Probe     = 'https://www.gstatic.com/generate_204'
$Port      = if ($env:PC_TUNNEL_PORT) { [int]$env:PC_TUNNEL_PORT } else { 8891 }
$EdgeKey   = 'HKCU:\Software\Policies\Microsoft\Edge'
$KeyBase   = "$EdgeKey\WebView2"
$Key       = "$KeyBase\AdditionalBrowserArguments"
$ValueName = 'WhatsApp.Root.exe'
$Flags     = "--proxy-server=socks5://127.0.0.1:$Port --force-webrtc-ip-handling-policy=disable_non_proxied_udp"
$PkgName   = '5319275A.WhatsAppDesktop'
$Script:Fails = 0

function Say([string]$Level, [string]$Text) {
    $tag = @{ ok = '[ OK ]'; warn = '[WARN]'; fail = '[FAIL]'; info = '[ .. ]'; step = '[ >> ]' }[$Level]
    if ($Level -eq 'fail') { $Script:Fails++ }
    $line = "$tag $Text"
    Write-Host $line
    if ($Log) { Add-Content -LiteralPath $Log -Value $line -Encoding utf8 }
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Hide([string]$s) { $s.Replace($env:USERPROFILE, '%USERPROFILE%') }

function Get-Flag {
    $v = Get-ItemProperty -LiteralPath $Key -Name $ValueName -ErrorAction SilentlyContinue
    if ($v) { "$($v.$ValueName)" } else { '' }
}

# Процессы WhatsApp: WhatsApp.Root.exe, его движок WebView2 (узнаётся и по командной строке — на случай, если
# WhatsApp.Root.exe уже завершился, а движок ещё жив) и все их потомки. Номер родителя Windows может отдать новому
# процессу, поэтому родитель не может быть моложе потомка.
function Get-Tree {
    $all = @{}; foreach ($x in (Get-CimInstance Win32_Process)) { $all[[int]$x.ProcessId] = $x }
    $ids = [Collections.Generic.HashSet[int]]::new()
    foreach ($x in $all.Values) {
        if ($x.Name -ieq 'WhatsApp.Root.exe' -or
            ($x.Name -ieq 'msedgewebview2.exe' -and "$($x.CommandLine)" -match '--webview-exe-name=WhatsApp\.Root\.exe|WhatsAppDesktop_')) { [void]$ids.Add([int]$x.ProcessId) }
    }
    do {
        $added = 0
        foreach ($x in $all.Values) {
            $id = [int]$x.ProcessId; $par = $all[[int]$x.ParentProcessId]
            if ($ids.Contains($id) -or -not $par -or -not $ids.Contains([int]$par.ProcessId)) { continue }
            if ($par.CreationDate -le $x.CreationDate) { [void]$ids.Add($id); $added++ }
        }
    } while ($added)
    @($ids | ForEach-Object { $all[$_] })
}

# Главный процесс движка (без --type=): на его командной строке видно, принят ли флаг.
function Get-Browser($Tree) { @($Tree | Where-Object { $_.Name -ieq 'msedgewebview2.exe' -and "$($_.CommandLine)" -notmatch '--type=' }) }
function Test-Flagged($Proc) { "$($Proc.CommandLine)" -match ('--proxy-server="?socks5://127\.0\.0\.1:' + $Port + '\b') }

function Invoke-Api([string]$Method, [string]$Path) {
    $secret = (Get-Content -Raw (Join-Path $Secrets 'mihomo-api-secret')).Trim()
    Invoke-RestMethod -Uri ($Api + $Path) -Method $Method -Headers @{ Authorization = "Bearer $secret" } -NoProxy -TimeoutSec 20
}

# Туннель отвечает по SOCKS5 на своём порту — тем же способом, каким будет ходить WhatsApp (нейтральный адрес).
function Test-Tunnel {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $code = & $curl -s -o NUL -w '%{http_code}' -m 15 --socks5-hostname "127.0.0.1:$Port" $Probe 2>$null
    if ("$code" -eq '204') { Say ok "туннель отвечает на 127.0.0.1:$Port (SOCKS5, имя узнаёт сервер)"; return $true }
    Say fail "туннель не отвечает на 127.0.0.1:$Port по SOCKS5 (код '$code') — сначала client\tunnel.ps1 status"
    return $false
}

function Get-ProcKind($X) {
    if (-not $X) { return '?' }
    $cl = "$($X.CommandLine)"
    $k = if ($X.Name -ieq 'msedgewebview2.exe') { if ($cl -match '--type=([\w-]+)') { 'WebView2 ' + $Matches[1] } else { 'WebView2 browser' } } else { $X.Name }
    if ($cl -match '--utility-sub-type=([\w.]+)') { $k += ':' + ($Matches[1] -replace '\.mojom\.', '.') }
    if ($cl -match '--webview-exe-name=(\S+)') { $k += ', хозяин ' + $Matches[1] }
    if ($X.Name -ieq 'msedgewebview2.exe' -and $cl -notmatch '--type=') { $k += $(if ($cl -match 'proxy-server=') { ', с флагом' } else { ', БЕЗ флага' }) }
    "$k (pid $($X.ProcessId))"
}

function Get-Kind([string]$Addr, [int]$P) {
    if ($Addr -in '127.0.0.1', '::1') { if ($P -eq $Port) { return "через туннель (127.0.0.1:$Port)" } else { return "внутри ПК (порт $P)" } }
    if ($Addr -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)' -or $Addr -match '^(?i)f[cde][0-9a-f]{2}:') { return 'локальная сеть' }
    return "НАПРЯМУЮ в интернет, порт $P"
}

# TCP-соединения процессов WhatsApp за $Sec секунд (адреса не печатаются). UDP так не увидеть — его закрывает флаг WebRTC.
function Watch-Net([int]$Sec, [bool]$On) {
    Say step "смотрю соединения WhatsApp $Sec с (адреса не печатаются)"
    $seen = @{}; $conn = @{}; $ids = @{}; $upd = [datetime]::MinValue
    $end = (Get-Date).AddSeconds($Sec)
    while ((Get-Date) -lt $end) {
        if (((Get-Date) - $upd).TotalSeconds -ge 3) { $ids = @{}; foreach ($t in Get-Tree) { $ids[[int]$t.ProcessId] = $t }; $upd = Get-Date }
        foreach ($line in (netstat -ano)) {
            if ($line -notmatch '^\s*TCP\s' -or $line -notmatch 'ESTABLISHED|SYN_SENT') { continue }
            $f = @($line -split '\s+' | Where-Object { $_ }); if ($f.Count -lt 5) { continue }
            if (-not $ids.ContainsKey([int]$f[4])) { continue }
            $key = "$($f[4])|$($f[1])|$($f[2])"; if ($conn.ContainsKey($key)) { continue }; $conn[$key] = 1
            $i = $f[2].LastIndexOf(':'); $addr = $f[2].Substring(0, $i).Trim('[', ']'); $p = [int]$f[2].Substring($i + 1)
            $kind = Get-Kind $addr $p
            # прямое соединение — сразу видно, кто и куда (сеть — только первые два числа адреса)
            if ($kind -like 'НАПРЯМУЮ*') { $kind += '; процесс ' + (Get-ProcKind $ids[[int]$f[4]]) + '; сеть ' + $(if ($addr -match '^(\d+\.\d+)\.') { "$($Matches[1]).x.x" } else { 'IPv6' }) }
            if ($f[3] -eq 'SYN_SENT') { $kind += ' (попытка, без ответа)' }
            $seen[$kind]++
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $seen.Count) { Say info 'соединений не было (WhatsApp ничего не передавал или держит одно долгое соединение, начатое раньше)' }
    foreach ($k in ($seen.Keys | Sort-Object)) {
        $lvl = if ($k -like 'НАПРЯМУЮ*') { if ($On) { 'fail' } else { 'warn' } } elseif ($k -like 'через туннель*') { 'ok' } else { 'info' }
        Say $lvl "${k}: $($seen[$k])"
    }
}

# Что видит mihomo: соединения движка WebView2 и имена серверов (имя есть — значит, узнал сервер, а не ПК).
function Show-Mihomo {
    try { $c = @((Invoke-Api GET '/connections').connections | Where-Object { $_ -and "$($_.metadata.processPath)" -like '*\msedgewebview2.exe' }) }
    catch { Say warn "API mihomo не ответил: $($_.Exception.Message)"; return }
    if (-not $c.Count) { Say info 'в mihomo сейчас нет соединений движка WebView2'; return }
    $names = ($c | ForEach-Object { $_.metadata.host } | Where-Object { $_ } | Sort-Object -Unique) -join ', '
    Say ok "mihomo: соединений движка WebView2 (WhatsApp) — $($c.Count); имена: $names"
    $bare = @($c | Where-Object { -not $_.metadata.host }).Count
    if ($bare) { Say warn "$bare соединений пришли без имени, только с адресом: имя узнал ПК — проверить" }
}

function Show-Status {
    $pkg = Get-AppxPackage -Name $PkgName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pkg) { Say info "WhatsApp из Microsoft Store, версия $($pkg.Version)" } else { Say warn 'WhatsApp из Microsoft Store не установлен' }
    $flag = Get-Flag; $on = $flag -eq $Flags
    if ($on) { Say ok "флаг прокси записан: $Flags" }
    elseif ($flag) { Say fail "в реестре другой флаг для WhatsApp, не от этого скрипта: '$flag' — разобраться" }
    else { Say warn 'флага прокси нет — WhatsApp ходит в интернет напрямую, мимо туннеля (включить: client\whatsapp.ps1 on)' }
    $tree = Get-Tree; $br = Get-Browser $tree
    if (-not $tree.Count) { Say info 'WhatsApp не запущен' }
    elseif (-not $br.Count) { Say info 'WhatsApp запущен, движок WebView2 ещё не поднялся' }
    elseif (@($br | Where-Object { Test-Flagged $_ }).Count -eq $br.Count) { Say ok 'WhatsApp запущен с прокси туннеля' }
    elseif ($on) { Say fail 'флаг записан, но WhatsApp запущен без него — client\whatsapp.ps1 restart' }
    else { Say info 'WhatsApp запущен без прокси' }
    if ($on) { [void](Test-Tunnel) }
    if ($tree.Count) { Watch-Net $Seconds $on; Show-Mihomo }
}

function Invoke-Set([bool]$On) {
    if ($UserSid -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $UserSid) {
        Say fail 'окно UAC подтвердила другая учётная запись — реестр этого пользователя не изменён'; return
    }
    $cur = Get-Flag
    if ($On) {
        if ($cur -eq $Flags) { Say ok 'флаг уже записан — менять нечего'; return }
        if ($cur) { Say fail "в реестре уже есть другой флаг для WhatsApp: '$cur' — не трогаю"; return }
        # по одному разделу и без -Force: New-Item -Force у реестра пересоздаёт раздел и стирает его значения
        foreach ($k in $EdgeKey, $KeyBase, $Key) { if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k | Out-Null; Say info "создан раздел $k" } }
        New-ItemProperty -LiteralPath $Key -Name $ValueName -Value $Flags -PropertyType String | Out-Null
        if ((Get-Flag) -eq $Flags) { Say ok "флаг записан: $Key  «$ValueName» = $Flags" } else { Say fail 'флаг не записался' }
    } else {
        if (-not $cur) { Say ok 'флага нет — менять нечего' }
        elseif ($cur -ne $Flags) { Say fail "в реестре другой флаг для WhatsApp, не от этого скрипта: '$cur' — не трогаю"; return }
        else { Remove-ItemProperty -LiteralPath $Key -Name $ValueName; Say ok 'флаг убран' }
        foreach ($k in $Key, $KeyBase) {   # пустые разделы, которых до этого скрипта не было; раздел Edge был и раньше — его не трогаю
            if ((Test-Path -LiteralPath $k) -and -not (Get-Item -LiteralPath $k).ValueCount -and -not @(Get-ChildItem -LiteralPath $k).Count) {
                Remove-Item -LiteralPath $k; Say info "пустой раздел убран: $k"
            }
        }
    }
    Say info 'флаг действует только после перезапуска WhatsApp: client\whatsapp.ps1 restart'
}

function Invoke-Restart {
    $pkg = Get-AppxPackage -Name $PkgName -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $pkg) { Say fail 'WhatsApp из Microsoft Store не установлен'; return }
    $appId = @(([xml](Get-Content -Raw -LiteralPath (Join-Path $pkg.InstallLocation 'AppxManifest.xml'))).Package.Applications.Application)[0].Id
    if (@(Get-Tree).Count) {
        Say step 'закрываю WhatsApp'
        foreach ($r in (Get-Tree | Where-Object Name -ieq 'WhatsApp.Root.exe')) { $p = Get-Process -Id $r.ProcessId -ErrorAction SilentlyContinue; if ($p) { [void]$p.CloseMainWindow() } }
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $deadline -and @(Get-Tree).Count) { Start-Sleep -Milliseconds 500 }
        $left = @(Get-Tree)
        if ($left.Count) {
            Say info "WhatsApp за 10 с сам не закрылся (остался в фоне) — завершаю его процессы: $($left.Count)"
            foreach ($x in $left) { Stop-Process -Id $x.ProcessId -Force -ErrorAction SilentlyContinue }
            $deadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $deadline -and @(Get-Tree).Count) { Start-Sleep -Milliseconds 500 }
        }
        if (@(Get-Tree).Count) { Say fail 'процессы WhatsApp не завершились — закройте WhatsApp вручную и повторите restart'; return }
        Say ok 'WhatsApp закрыт'
    }
    Start-Process "shell:AppsFolder\$($pkg.PackageFamilyName)!$appId"
    Say step 'открываю WhatsApp, жду движок WebView2 (до 30 с)'
    $deadline = (Get-Date).AddSeconds(30); $br = @()
    while ((Get-Date) -lt $deadline) { $br = Get-Browser (Get-Tree); if ($br.Count) { break }; Start-Sleep -Milliseconds 500 }
    if (-not $br.Count) { Say warn 'WhatsApp открыт, но движок WebView2 за 30 с не поднялся — посмотрите окно WhatsApp, потом status'; return }
    $on = (Get-Flag) -eq $Flags
    if (@($br | Where-Object { Test-Flagged $_ }).Count -eq $br.Count) { Say ok 'WhatsApp открыт с прокси туннеля' }
    elseif ($on) { Say fail 'флаг записан, но WhatsApp открылся без него — WebView2 флаг не принял; вернуть как было: client\whatsapp.ps1 off' }
    else { Say ok 'WhatsApp открыт без прокси (флага нет — ходит напрямую)' }
    Say info 'проверка: client\whatsapp.ps1 status'
}

# ---------- права администратора: перезапуск себя через окно UAC ----------
if ($Cmd -in 'on', 'off' -and -not (Test-Admin)) {
    if ($Elevated) { Write-Host '[FAIL] нет прав администратора'; exit 1 }
    if ($Cmd -eq 'on') {
        if (-not (Get-AppxPackage -Name $PkgName -ErrorAction SilentlyContinue)) { Write-Host '[FAIL] WhatsApp из Microsoft Store не установлен'; exit 1 }
        if (-not (Test-Tunnel)) { Write-Host '[FAIL] флаг не записываю: без туннеля WhatsApp останется без связи'; exit 1 }
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $Root 'logs') | Out-Null
    $logFile = Join-Path $Root ('logs\whatsapp-{0}-{1}.log' -f $Cmd, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Write-Host '[ .. ] нужны права администратора: Windows покажет окно «Разрешить этому приложению вносить изменения?» — нажмите «Да»'
    $argl = @('-NoProfile', '-File', "`"$PSCommandPath`"", $Cmd, '-Elevated', '-Log', "`"$logFile`"", '-UserSid', $sid, '-SecretsDir', "`"$Secrets`"")
    try { $p = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $argl -Verb RunAs -WindowStyle Hidden -Wait -PassThru }
    catch { Write-Host "[FAIL] права не выданы: $($_.Exception.Message)"; exit 1 }
    if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Encoding utf8 | ForEach-Object { Write-Host $_ } }
    else { Write-Host "[FAIL] нет журнала $(Hide $logFile)" }
    Write-Host "журнал: $(Hide $logFile)"
    exit $p.ExitCode
}

try {
    if ($Log) { Say info ("{0}  {1}  (с правами администратора)" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Cmd) }
    switch ($Cmd) {
        'status'  { Show-Status }
        'on'      { Invoke-Set $true }
        'off'     { Invoke-Set $false }
        'restart' { Invoke-Restart }
    }
} catch {
    Say fail "ошибка: $(Hide $_.Exception.Message)"
}
if ($Script:Fails) { Say fail "итог: ошибок $($Script:Fails)"; exit 1 }
exit 0
