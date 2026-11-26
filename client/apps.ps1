#requires -Version 7.0
<#
Tau-VPN — программы в туннеле и защита от утечек (Windows). Подробно: docs\ (раздел о программах).
Список программ — client\apps.json (все записи изначально "active": false). Правила брандмауэра Windows — только
в своей группе «PC Tunnel».

  pwsh -NoProfile -File client\apps.ps1 list       # программы из списка: как подключены, запущены ли, есть ли правило
  pwsh -NoProfile -File client\apps.ps1 seen       # какие программы сейчас ходят через туннель (по данным mihomo)
  pwsh -NoProfile -File client\apps.ps1 enable claude-code,vscode   # включить защиту у записей (поле "active" в apps.json)
  pwsh -NoProfile -File client\apps.ps1 disable claude-code         # выключить защиту у записей (правила снимет apply)
  pwsh -NoProfile -File client\apps.ps1 plan       # что сделает apply (ничего не меняет)
  pwsh -NoProfile -File client\apps.ps1 status     # правила группы «PC Tunnel», которые есть сейчас
  pwsh -NoProfile -File client\apps.ps1 apply      # привести правила к списку (только "active": true) — окно UAC
  pwsh -NoProfile -File client\apps.ps1 rollback   # убрать ВСЕ правила группы «PC Tunnel» — окно UAC
  pwsh -NoProfile -File client\apps.ps1 test       # учение на копии curl.exe; рабочие программы не трогает — окно UAC

Правила только запрещающие: «этой программе — никуда, кроме 127.0.0.1» (для mihomo — «кроме своих серверов»:
адреса IPV4 всех серверов из secrets\servers.txt). Запрет в брандмауэре Windows сильнее любого разрешения.
Чужие правила и программы не из списка скрипт не трогает. Адреса серверов в выводе — <id:IP>.
Журнал команд с правами администратора — logs\apps-<команда>-<время>.log.
#>
param(
    [Parameter(Position = 0)][ValidateSet('list', 'seen', 'plan', 'status', 'apply', 'rollback', 'test', 'enable', 'disable')][string]$Cmd = 'list',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Ids,   # для enable/disable: id записей через запятую или пробел
    [switch]$Elevated,   # служебный: запущен этим же скриптом с правами администратора
    [string]$Log,        # служебный: куда писать вывод в режиме -Elevated
    [string]$SecretsDir  # служебный: папка секретов (окно UAC не наследует PC_TUNNEL_SECRETS)
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$Root     = Split-Path $PSScriptRoot -Parent
$AppsFile = Join-Path $PSScriptRoot 'apps.json'
$Cfg      = Join-Path $PSScriptRoot 'out\config.yaml'
$Secrets  = if ($SecretsDir) { $SecretsDir } elseif ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
$Group    = 'PC Tunnel'   # группа правил брандмауэра
$Prefix   = 'PCT'         # начало имён правил
$Tunnel   = 'TUNNEL'      # группа каналов mihomo
$Port     = if ($env:PC_TUNNEL_PORT) { $env:PC_TUNNEL_PORT } else { '8891' }
$Api      = 'http://127.0.0.1:8902'
$Probe    = 'https://www.gstatic.com/generate_204'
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

# ---------- адреса серверов (никогда не выводятся: в тексте — <id:IP>) ----------
function Read-Env([string]$Path) {
    $h = @{}
    if (Test-Path -LiteralPath $Path) {
        foreach ($l in Get-Content -LiteralPath $Path -Encoding utf8) {
            if ($l -match '^\s*([A-Z0-9_]+)=(.*)$') { $h[$Matches[1]] = $Matches[2].Trim().Trim('"', "'") }
        }
    }
    $h
}

$Script:Servers = $null
function Get-Servers {
    if ($Script:Servers) { return $Script:Servers }
    $list = Join-Path $Secrets 'servers.txt'
    if (-not (Test-Path -LiteralPath $list)) { throw "нет $list (scripts\server.py add …)" }
    $res = foreach ($l in Get-Content -LiteralPath $list -Encoding utf8) {
        $id = ($l -replace '#.*$', '').Trim()
        if (-not $id) { continue }
        $e = Read-Env (Join-Path $Secrets "servers\$id\server.env")
        if (-not $e.IPV4) { throw "нет IPV4 в secrets\servers\$id\server.env" }
        [void][Net.IPAddress]::Parse($e.IPV4)
        [pscustomobject]@{ Id = $id; Ip = $e.IPV4; Domain = $e.DOMAIN; Net = $e.NET }
    }
    $res = @($res)
    if (-not $res) { throw "в $list нет ни одного сервера" }
    $Script:Servers = $res
    $res
}

function Hide([string]$s) {
    if (-not $s) { return $s }
    $s = $s.Replace($env:USERPROFILE, '%USERPROFILE%')
    try { foreach ($v in Get-Servers) { $s = $s.Replace($v.Ip, "<$($v.Id):IP>") } } catch { }
    $s
}

# Все адреса `server:` в конфиге mihomo — либо публичные адреса своих серверов, либо адреса внутри их туннелей
# (<NET>.1). Иначе правило «только свои серверы» отрежет mihomo от сервера.
function Test-ConfigServers {
    $sv = Get-Servers
    $ok = @($sv.Ip) + @($sv | Where-Object Net | ForEach-Object { "$($_.Net).1" })
    $other = @(Select-String -LiteralPath $Cfg -Pattern '^\s+server:\s*(\S+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } |
        Where-Object { $_ -notin $ok })
    $other.Count -eq 0
}

# ---------- адреса: «всё, кроме разрешённого» в виде диапазонов для брандмауэра ----------
$AllowSets = @{
    loopback = @('127.0.0.0/8', '::1/128')
    lan      = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32',
                 'fe80::/10', 'fc00::/7', 'ff00::/8')
}
$Always = @('0.0.0.0/32', '::/128')   # нулевой адрес — не адрес назначения; без него диапазоны начинаются с 0.0.0.1 и ::1

function Get-LockAllow([string]$Lock) {
    switch ($Lock) {
        'loopback'     { return $AllowSets.loopback }
        'loopback+lan' { return $AllowSets.loopback + $AllowSets.lan }
        'server'       { return $AllowSets.loopback + @(Get-Servers | ForEach-Object { "$($_.Ip)/32" }) }
        default        { throw "неизвестное значение lock: $Lock" }
    }
}

function Get-LockText([string]$Lock) {
    switch ($Lock) {
        'loopback'     { 'никуда, кроме 127.0.0.1 (без туннеля сети нет)' }
        'loopback+lan' { 'только 127.0.0.1 и домашняя сеть' }
        'server'       { 'только 127.0.0.1 и свои серверы' }
        'none'         { 'без правила' }
        default        { "?? $Lock" }
    }
}

function ConvertTo-Big([Net.IPAddress]$Ip) {
    $b = $Ip.GetAddressBytes(); [Array]::Reverse($b)
    [Numerics.BigInteger]::new([byte[]]($b + @([byte]0)))
}

function ConvertFrom-Big([Numerics.BigInteger]$N, [int]$Len) {
    $src = $N.ToByteArray(); $out = [byte[]]::new($Len)
    [Array]::Copy($src, $out, [Math]::Min($Len, $src.Length))
    [Array]::Reverse($out)
    ([Net.IPAddress]::new($out)).ToString()
}

function Get-BlockRanges([string[]]$AllowCidr) {
    $res = [Collections.Generic.List[string]]::new()
    foreach ($len in 4, 16) {
        $bitsAll = $len * 8
        $iv = [Collections.Generic.List[object]]::new()
        foreach ($c in @($AllowCidr + $Always)) {
            $parts = $c.Split('/')
            $ip = [Net.IPAddress]::Parse($parts[0])
            if ($ip.GetAddressBytes().Length -ne $len) { continue }
            $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { $bitsAll }
            $size = [Numerics.BigInteger]::Pow(2, $bitsAll - $bits)
            $start = [Numerics.BigInteger]::Multiply([Numerics.BigInteger]::Divide((ConvertTo-Big $ip), $size), $size)
            $iv.Add([pscustomobject]@{ S = $start; E = $start + $size - 1 })
        }
        $max = [Numerics.BigInteger]::Pow(2, $bitsAll) - 1
        $cur = [Numerics.BigInteger]::Zero
        foreach ($r in ($iv | Sort-Object S)) {
            if ($r.S -gt $cur) { $res.Add("$(ConvertFrom-Big $cur $len)-$(ConvertFrom-Big ($r.S - 1) $len)") }
            if ($r.E + 1 -gt $cur) { $cur = $r.E + 1 }
        }
        if ($cur -le $max) { $res.Add("$(ConvertFrom-Big $cur $len)-$(ConvertFrom-Big $max $len)") }
    }
    , $res.ToArray()
}

# ---------- список программ и нужные правила ----------
function Get-Apps { (Get-Content -Raw -LiteralPath $AppsFile -Encoding utf8 | ConvertFrom-Json).apps }

function Resolve-Exe([string]$Pattern) {
    # %APPX:<имя пакета>% — папка программы из Microsoft Store: в WindowsApps в имени папки версия, а список папки закрыт
    if ($Pattern -match '%APPX:([^%]+)%') {
        $loc = (Get-AppxPackage -Name $Matches[1] -ErrorAction SilentlyContinue | Select-Object -First 1).InstallLocation
        if (-not $loc) { return @() }
        $Pattern = $Pattern.Replace($Matches[0], $loc)
    }
    $p = [Environment]::ExpandEnvironmentVariables($Pattern.Replace('%TUNNEL%', $Root))
    if ($p -match '[*?]') { return @(Get-Item -Path $p -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object FullName) }
    if (Test-Path -LiteralPath $p -PathType Leaf) { return @((Get-Item -LiteralPath $p).FullName) }
    @()
}

function Get-Hash([string]$s) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($s))).Substring(0, 10).ToLowerInvariant()
}

function New-Want([string]$App, [string]$Exe, [string]$Lock, [string]$Name = $null) {
    $ranges = Get-BlockRanges (Get-LockAllow $Lock)
    $low = $Exe.ToLowerInvariant()
    [pscustomobject]@{
        Name   = if ($Name) { $Name } else { "$Prefix-$App-$(Get-Hash $low)" }
        App    = $App; Exe = $Exe; Lock = $Lock; Ranges = $ranges
        Fp     = Get-Hash ("$low|$Lock|" + ($ranges -join ','))
    }
}

function Get-Desired {
    foreach ($a in Get-Apps) {
        if (-not $a.active -or $a.lock -eq 'none') { continue }
        if ($a.lock -eq 'server' -and -not (Test-ConfigServers)) {
            Say fail "$($a.id): адреса server: в config.yaml не совпадают с secrets\servers\*\server.env — правило «только свои серверы» не создаю (make_client_config.py)"
            continue
        }
        $found = 0
        foreach ($pat in @($a.exe)) {
            foreach ($exe in Resolve-Exe $pat) { $found++; New-Want $a.id $exe $a.lock }
        }
        if (-not $found) { Say warn "$($a.id): exe не найден ($((@($a.exe) | ForEach-Object { Hide $_ }) -join '; '))" }
    }
}

function Get-Existing { @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue) }

function Get-Plan {
    $want = @(Get-Desired); $have = Get-Existing
    $plan = [pscustomobject]@{ Create = @(); Remove = @(); Keep = @() }
    foreach ($w in $want) {
        $h = $have | Where-Object Name -EQ $w.Name | Select-Object -First 1
        if ($h -and "$($h.Enabled)" -eq 'True' -and "$($h.Action)" -eq 'Block' -and $h.Description -like "*fp=$($w.Fp)*") { $plan.Keep += $w; continue }
        if ($h) { $plan.Remove += $h }
        $plan.Create += $w
    }
    foreach ($h in $have) { if ($h.Name -notin $want.Name) { $plan.Remove += $h } }
    $plan
}

function New-Rule($w) {
    $desc = "Tau-VPN: $($w.App) — $(Get-LockText $w.Lock). fp=$($w.Fp). Убрать все правила: client\apps.ps1 rollback"
    New-NetFirewallRule -Name $w.Name -DisplayName "Tau-VPN: $($w.App) — $(Get-LockText $w.Lock)" -Group $Group `
        -Direction Outbound -Action Block -Program $w.Exe -RemoteAddress $w.Ranges -Profile Any -Enabled True `
        -Description $desc | Out-Null
}

# ---------- mihomo ----------
function Invoke-Api([string]$Method, [string]$Path) {
    $secret = (Get-Content -Raw (Join-Path $Secrets 'mihomo-api-secret')).Trim()
    Invoke-RestMethod -Uri ($Api + $Path) -Method $Method -Headers @{ Authorization = "Bearer $secret" } -NoProxy -TimeoutSec 20
}

function Test-Channels {
    try {
        $d = Invoke-Api GET ("/group/$Tunnel/delay?timeout=5000&url=" + [uri]::EscapeDataString($Probe))
        return @($d.PSObject.Properties | Where-Object { [int]$_.Value -gt 0 }).Count
    } catch { return 0 }
}

# ---------- команды ----------
function Show-List {
    $have = Get-Existing
    foreach ($a in Get-Apps) {
        Say step "$($a.id) — $($a.name)  [тип $($a.kind)]"
        Write-Host "       подключение: $($a.how)"
        Write-Host ("       защита: {0}; в списке включена: {1}" -f (Get-LockText $a.lock), $(if ($a.active) { 'да' } else { 'нет' }))
        $any = $false
        foreach ($pat in @($a.exe)) {
            foreach ($exe in Resolve-Exe $pat) {
                $any = $true
                $n = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $exe }).Count
                $rule = $have | Where-Object Name -EQ "$Prefix-$($a.id)-$(Get-Hash $exe.ToLowerInvariant())"
                Write-Host ("       {0}  — запущено: {1}; правило: {2}" -f (Hide $exe), $n, $(if ($rule) { 'есть' } else { 'нет' }))
            }
        }
        if (-not $any) { Write-Host "       exe не найден: $((@($a.exe) | ForEach-Object { Hide $_ }) -join '; ')" }
        if ($a.note) { Write-Host "       учесть: $($a.note)" }
    }
}

function Show-Seen {
    $c = @((Invoke-Api GET '/connections').connections | Where-Object { $_ })   # без соединений API отдаёт null
    if (-not $c.Count) { Say info 'соединений через туннель сейчас нет'; return }
    Say info "соединений через туннель сейчас: $($c.Count)"
    $c | Group-Object { $m = $_.metadata
            if ($m.processPath) { $m.processPath } elseif ($m.process) { $m.process }
            elseif (-not $m.inboundName) { '(внутреннее соединение: <id>/udp внутри <id>/awg)' } else { '(программа не определена)' } } |
        Sort-Object Count -Descending | ForEach-Object {
            $in = ($_.Group | ForEach-Object { $_.metadata.inboundName } | Sort-Object -Unique) -join ','
            $ch = ($_.Group | ForEach-Object { @($_.chains)[0] } | Sort-Object -Unique) -join ','
            Write-Host ("       {0,4}  {1}   вход: {2}; канал: {3}" -f $_.Count, (Hide $_.Name), $in, $ch)
        }
}

function Show-Status {
    $have = Get-Existing
    if (-not $have.Count) { Say ok 'правил группы «PC Tunnel» нет'; return }
    foreach ($h in $have) {
        $exe = (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $h).Program
        Say info ("{0}  вкл={1}  {2}  {3}" -f $h.Name, $h.Enabled, $h.Action, (Hide $exe))
    }
}

function Show-Plan($plan) {
    foreach ($w in $plan.Keep)   { Say ok   "без изменений: $($w.App)  $(Hide $w.Exe)" }
    foreach ($w in $plan.Create) { Say step "создать: $($w.App) — $(Get-LockText $w.Lock)  $(Hide $w.Exe)  ($($w.Ranges.Count) диапазонов)" }
    foreach ($h in $plan.Remove) { Say step "убрать: $($h.Name)" }
    if (-not ($plan.Create.Count + $plan.Remove.Count)) { Say ok 'менять нечего' }
}

function Invoke-Apply {
    $plan = Get-Plan
    Show-Plan $plan
    if ($Script:Fails) { Say fail 'есть ошибки в списке — ничего не меняю'; return }
    $mihomoTouched = @($plan.Create + $plan.Remove | Where-Object { $_.Name -like "$Prefix-tunnel-mihomo-*" }).Count -gt 0
    $before = if ($mihomoTouched) { Test-Channels } else { 0 }
    foreach ($h in $plan.Remove) { Remove-NetFirewallRule -Name $h.Name; Say ok "убрано: $($h.Name)" }
    foreach ($w in $plan.Create) { New-Rule $w; Say ok "создано: $($w.App)  $(Hide $w.Exe)" }
    if ($mihomoTouched -and $before -gt 0) {
        # Правило для самого клиента: если после него каналы умерли — сразу убрать его.
        # Проверка задержки открывает новые соединения к серверу, они уже проходят через правило.
        Start-Sleep -Seconds 3
        $after = Test-Channels
        if ($after -eq 0) {
            Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Where-Object Name -Like "$Prefix-tunnel-mihomo-*" | Remove-NetFirewallRule
            Say fail "после правила для mihomo живых каналов нет (было $before) — правило убрано, туннель работает как раньше"
        } else { Say ok "каналы живы после правила для mihomo: $after" }
    }
}

function Invoke-Rollback {
    $have = Get-Existing
    foreach ($h in $have) { Remove-NetFirewallRule -Name $h.Name; Say ok "убрано: $($h.Name)" }
    if (-not $have.Count) { Say ok 'правил группы «PC Tunnel» и так нет' }
}

function Invoke-Test {
    $dir = Join-Path $PSScriptRoot 'out\test'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $exe = Join-Path $dir 'tunnel-test-curl.exe'
    Copy-Item -LiteralPath "$env:SystemRoot\System32\curl.exe" -Destination $exe -Force
    $first = (Get-Servers)[0]   # учение — на первом сервере
    $ip, $sni = $first.Ip, $first.Domain
    if (-not $sni) { throw "нет DOMAIN в secrets\servers\$($first.Id)\server.env" }
    function Probe([string]$Mode) {
        $a = @('-s', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '8')
        switch ($Mode) {
            'direct' { $a += @('--noproxy', '*', $Probe) }
            'proxy'  { $a += @('-x', "http://127.0.0.1:$Port", $Probe) }
            'server' { $a += @('--noproxy', '*', '-k', '--resolve', "${sni}:443:$ip", "https://$sni/") }
        }
        $code = & $exe @a 2>$null
        if (-not $code) { $code = '000' }
        "$code"
    }
    function Expect([string]$What, [string]$Mode, [bool]$Pass) {
        $code = Probe $Mode
        $ok = if ($Pass) { $code -ne '000' } else { $code -eq '000' }
        Say $(if ($ok) { 'ok' } else { 'fail' }) ("{0}: ответ {1} — ждали {2}" -f $What, $code, $(if ($Pass) { 'проходит' } else { 'не проходит' }))
    }
    $names = "$Prefix-test-loopback", "$Prefix-test-server"
    try {
        Say step 'до правил'
        Expect 'напрямую в интернет' direct $true
        Expect "через туннель ($Port)" proxy  $true
        Expect 'напрямую к серверу'  server $true
        if ($Script:Fails) { Say fail 'без правил что-то не работает — учение не имеет смысла'; return }

        Say step 'правило «никуда, кроме 127.0.0.1» (как для Chrome, Telegram, Claude Code)'
        New-Rule (New-Want 'test' $exe 'loopback' $names[0]); Start-Sleep -Seconds 1
        Expect 'напрямую в интернет' direct $false
        Expect "через туннель ($Port)" proxy  $true
        Expect 'напрямую к серверу'  server $false
        Remove-NetFirewallRule -Name $names[0]

        Say step 'правило «только свои серверы» (как для mihomo)'
        New-Rule (New-Want 'test' $exe 'server' $names[1]); Start-Sleep -Seconds 1
        Expect 'напрямую в интернет' direct $false
        Expect 'напрямую к серверу'  server $true
        Expect "через туннель ($Port)" proxy  $true
        Remove-NetFirewallRule -Name $names[1]

        Say step 'после снятия правил'
        Expect 'напрямую в интернет' direct $true
    } finally {
        foreach ($n in $names) { Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
        $left = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Where-Object Name -Like "$Prefix-test-*").Count
        Say $(if ($left) { 'fail' } else { 'ok' }) "учебных правил осталось: $left; пробный exe удалён"
    }
}

# ---------- enable / disable: правит только поле "active" у названных записей, остальной текст файла не трогает ----------
function Set-Active([string[]]$IdList, [bool]$On) {
    $want = @($IdList | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
    if (-not $want) { Say fail 'не указаны записи, например: apps.ps1 enable claude-code,vscode'; return }
    $known = @((Get-Apps).id)
    $bad = @($want | Where-Object { $_ -notin $known })
    if ($bad) { Say fail "нет таких записей в apps.json: $($bad -join ', '). Есть: $($known -join ', '). Файл не изменён"; return }
    $text = [IO.File]::ReadAllText($AppsFile)
    $val = if ($On) { 'true' } else { 'false' }
    foreach ($id in $want) {
        $re = [regex]('("id":\s*"' + [regex]::Escape($id) + '"[^{}]*?"active":\s*)(?:true|false)')
        if (-not $re.IsMatch($text)) { Say fail "у записи $id нет поля active. Файл не изменён"; return }
        $text = $re.Replace($text, '${1}' + $val, 1)
    }
    $tmp = "$AppsFile.tmp"
    [IO.File]::WriteAllText($tmp, $text, [Text.UTF8Encoding]::new($false))
    try { $null = Get-Content -Raw -LiteralPath $tmp -Encoding utf8 | ConvertFrom-Json }
    catch { Remove-Item -LiteralPath $tmp -Force; Say fail "после правки apps.json не разбирается — файл не изменён: $($_.Exception.Message)"; return }
    Move-Item -LiteralPath $tmp -Destination $AppsFile -Force
    foreach ($a in (Get-Apps | Where-Object { $_.id -in $want })) { Say ok ('{0,-12} active = {1}' -f $a.id, $a.active.ToString().ToLower()) }
    Say info 'правила брандмауэра ещё не менялись: посмотреть — apps.ps1 plan, применить — apps.ps1 apply (окно UAC)'
}

# ---------- права администратора: перезапуск себя через окно UAC ----------
if ($Cmd -in 'apply', 'rollback', 'test' -and -not (Test-Admin)) {
    if ($Elevated) { Write-Host '[FAIL] нет прав администратора'; exit 1 }
    New-Item -ItemType Directory -Force -Path (Join-Path $Root 'logs') | Out-Null
    $logFile = Join-Path $Root ('logs\apps-{0}-{1}.log' -f $Cmd, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Write-Host '[ .. ] нужны права администратора: Windows покажет окно «Разрешить этому приложению вносить изменения?» — нажмите «Да»'
    $argl = @('-NoProfile', '-File', "`"$PSCommandPath`"", $Cmd, '-Elevated', '-Log', "`"$logFile`"", '-SecretsDir', "`"$Secrets`"")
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
        'list'     { Show-List }
        'seen'     { Show-Seen }
        'status'   { Show-Status }
        'plan'     { Show-Plan (Get-Plan) }
        'apply'    { Invoke-Apply }
        'rollback' { Invoke-Rollback }
        'test'     { Invoke-Test }
        'enable'   { Set-Active $Ids $true }
        'disable'  { Set-Active $Ids $false }
    }
} catch {
    Say fail "ошибка: $(Hide $_.Exception.Message)"
}
if ($Script:Fails) { Say fail "итог: ошибок $($Script:Fails)"; exit 1 }
exit 0
