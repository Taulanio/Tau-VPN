#requires -Version 7.0
<#
Tau-VPN — браузер Opera GX через туннель (Windows). Включать по желанию; запись opera-gx в client\apps.json.

Opera политик Windows НЕ читает (в отличие от Chrome и Edge: политика ProxySettings в
HKLM\Software\Policies\Opera Software\Opera ничего не меняет). Своей настройки прокси у Opera нет — только системный
прокси Windows, а его менять нельзя (им пользуются Edge и другие программы). Поэтому — флаги запуска Chromium:
  --proxy-server="http://127.0.0.1:8891" --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp
во всех местах, откуда Opera стартует:
  - ярлыки: рабочий стол (и папки на нём), меню «Пуск», панель задач;
  - автозапуск HKCU\...\Run «Opera GX Stable» (--autostart);
  - команда «открыть в Opera» HKCU\Software\Classes\Opera GXStable\shell\open\command.
Флаг --no-proxy-server (если стоял) убирается. Если Opera уже открыта, флаги подействуют после её полного закрытия.
Запуск Opera мимо этих мест (exe напрямую) пойдёт без флагов — напрямую. Замка брандмауэра для Opera нет (docs/ПРОГРАММЫ.md, раздел про Opera): запускайте только ярлыком.

  pwsh -NoProfile -File client\opera.ps1 status   # флаги во всех местах запуска, куда ходит открытая Opera (~15 с, только чтение)
  pwsh -NoProfile -File client\opera.ps1 on       # прописать флаги (копии — logs\opera-<время>\)
  pwsh -NoProfile -File client\opera.ps1 off      # убрать флаги туннеля: Opera снова напрямую
Права администратора не нужны.
#>
param(
    [Parameter(Position = 0)][ValidateSet('status', 'on', 'off')][string]$Cmd = 'status',
    [int]$Seconds = 15
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$Root     = Split-Path $PSScriptRoot -Parent
$Port     = if ($env:PC_TUNNEL_PORT) { [int]$env:PC_TUNNEL_PORT } else { 8891 }
$Probe    = 'https://www.gstatic.com/generate_204'   # нейтральный адрес
$Flags    = "--proxy-server=`"http://127.0.0.1:$Port`" --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp"
$FlagRx   = '\s*(--proxy-server=("[^"]*"|\S+)|--disable-quic|--force-webrtc-ip-handling-policy=\S+|--no-proxy-server)(?=\s|$)'
$OperaDir = Join-Path $env:LOCALAPPDATA 'Programs\Opera GX'
$RunKey   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunName  = 'Opera GX Stable'
$ProgKey  = 'HKCU:\Software\Classes\Opera GXStable\shell\open\command'
$Script:Fails = 0

function Say([string]$Level, [string]$Text) {
    $tag = @{ ok = '[ OK ]'; warn = '[WARN]'; fail = '[FAIL]'; info = '[ .. ]' }[$Level]
    if ($Level -eq 'fail') { $Script:Fails++ }
    Write-Host "$tag $Text"
}
function Hide([string]$s) { $s.Replace($env:USERPROFILE, '%USERPROFILE%') }
function Strip([string]$a) { (($a -replace $FlagRx, '') -replace '\s+', ' ').Trim() }
function With([string]$a) { ("$Flags " + (Strip $a)).Trim() }
function Has([string]$a) { $a -match [regex]::Escape("--proxy-server=`"http://127.0.0.1:$Port`"") }

# Туннель отвечает на 127.0.0.1:<порт> — тем же способом, каким пойдёт Opera (HTTP-прокси, нейтральный адрес).
# По занятости порта не судим: порт может держать и чужой прокси.
function Test-TunnelPort {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $code = & $curl -s -o NUL -w '%{http_code}' -m 15 --proxy "http://127.0.0.1:$Port" $Probe 2>$null
    "$code" -eq '204'
}

# Места запуска: объекты с Name, Get (аргументы) и Set (записать аргументы)
function Get-Places {
    $sh = New-Object -ComObject WScript.Shell
    $dirs = @([Environment]::GetFolderPath('Desktop'), "$env:APPDATA\Microsoft\Windows\Start Menu", "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned")
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath $d -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | Where-Object { -not $_.FullName.StartsWith($Root) } | ForEach-Object {
            $l = $sh.CreateShortcut($_.FullName)
            if ($l.TargetPath -like "$OperaDir\*") {
                $lnk = $l; $file = $_.FullName
                [pscustomobject]@{ Name = "ярлык $(Hide $file)"; File = $file; Get = { $lnk.Arguments }.GetNewClosure(); Set = { param($a) $lnk.Arguments = $a; $lnk.Save() }.GetNewClosure() }
            }
        }
    }
    # Значение реестра вида "C:\...\opera.exe" аргументы — меняются только аргументы после exe
    foreach ($r in @(@{ K = $RunKey; N = $RunName; T = 'автозапуск' }, @{ K = $ProgKey; N = '(default)'; T = 'команда «открыть в Opera»' })) {
        $v = (Get-ItemProperty -LiteralPath $r.K -Name $r.N -ErrorAction SilentlyContinue).($r.N)
        if ($v -and $v -match '^(".*?"|\S+)\s*(.*)$') {
            $k = $r.K; $n = $r.N
            [pscustomobject]@{ Name = $r.T; File = $null; Reg = "$k|$n|$v"
                Get = { $x = (Get-ItemProperty -LiteralPath $k -Name $n).$n; if ($x -match '^(".*?"|\S+)\s*(.*)$') { $Matches[2] } }.GetNewClosure()
                Set = { param($a) $x = (Get-ItemProperty -LiteralPath $k -Name $n).$n; if ($x -match '^(".*?"|\S+)\s*(.*)$') { Set-ItemProperty -LiteralPath $k -Name $n -Value ("$($Matches[1]) $a".Trim()) } }.GetNewClosure() }
        }
    }
}

function Show-Status {
    foreach ($p in Get-Places) {
        $a = & $p.Get
        Say $(if (Has $a) { 'ok' } else { 'info' }) ("{0}: {1}" -f $p.Name, $(if (Has $a) { 'через туннель' } elseif ($a -match '--no-proxy-server') { 'НАПРЯМУЮ (--no-proxy-server)' } else { 'без флагов туннеля (напрямую)' }))
    }
    Say info ("127.0.0.1:{0}: {1}" -f $Port, $(if (Test-TunnelPort) { 'туннель отвечает' } else { 'туннель НЕ отвечает' }))
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='opera.exe'" | Where-Object { $_.ExecutablePath -like "$OperaDir\*" })
    if (-not $procs.Count) { Say info 'Opera сейчас не запущена — соединения не смотрю'; return }
    $main = $procs | Where-Object { $_.CommandLine -notmatch '--type=' } | Select-Object -First 1
    if ($main) { Say $(if (Has $main.CommandLine) { 'ok' } else { 'warn' }) ("открытая Opera запущена {0}" -f $(if (Has $main.CommandLine) { 'с флагами туннеля' } else { 'БЕЗ флагов туннеля — закройте её полностью и откройте ярлыком' })) }
    $ids = @($procs | ForEach-Object { [int]$_.ProcessId })
    Say info "смотрю соединения Opera $Seconds с…"
    $local = 0; $direct = 0; $end = (Get-Date).AddSeconds($Seconds); $seen = @{}
    do {   # netstat, а не Get-NetTCPConnection (Р-25)
        foreach ($l in (netstat -ano -p tcp | Select-String 'ESTABLISHED')) {
            $f = -split $l.Line; if ($f.Count -lt 5 -or $ids -notcontains [int]$f[4]) { continue }
            if ($seen[$f[1] + $f[2]]) { continue }; $seen[$f[1] + $f[2]] = 1
            if ($f[2] -like '127.0.0.1:*' -or $f[2] -like '`[::1`]:*') { $local++ } else { $direct++ }
        }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $end)
    Say $(if ($direct) { 'warn' } else { 'ok' }) "соединений через 127.0.0.1 (туннель): $local; напрямую в интернет: $direct"
}

function Invoke-Set([bool]$On) {
    $places = @(Get-Places)
    if (-not $places.Count) { Say fail 'мест запуска Opera не найдено'; return }
    $bak = Join-Path $Root ('logs\opera-{0}-{1}' -f $Cmd, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Force -Path $bak | Out-Null
    $i = 0; $reg = @()
    foreach ($p in $places) {
        $i++
        if ($p.File) { Copy-Item -LiteralPath $p.File -Destination (Join-Path $bak ("{0}-{1}" -f $i, (Split-Path $p.File -Leaf))) } else { $reg += $p.Reg }
        $a = & $p.Get
        $new = if ($On) { With $a } else { Strip $a }
        if ($new -ne $a) { & $p.Set $new }
        $now = & $p.Get
        if ($On -and -not (Has $now)) { Say fail "$($p.Name): флаги не записались" }
        elseif (-not $On -and (Has $now)) { Say fail "$($p.Name): флаги не убрались" }
        else { Say ok ("{0}: {1}" -f $p.Name, $(if ($On) { 'через туннель' } else { 'напрямую' })) }
    }
    if ($reg) { $reg | Set-Content -LiteralPath (Join-Path $bak 'registry.txt') -Encoding utf8 }
    Say info "копии прежних ярлыков и значений: $(Hide $bak)"
    if (Get-CimInstance Win32_Process -Filter "Name='opera.exe'") { Say warn 'Opera открыта: закройте её полностью (и значок в трее, если есть) и откройте ярлыком — флаги действуют только при новом запуске' }
}

try {
    switch ($Cmd) {
        'status' { Show-Status }
        'on'     { if (-not (Test-TunnelPort)) { Say fail "туннель не отвечает на 127.0.0.1:$Port — флаги не пишу: Opera осталась бы без сети (client\tunnel.ps1 status)" } else { Invoke-Set $true } }
        'off'    { Invoke-Set $false }
    }
} catch { Say fail "ошибка: $(Hide $_.Exception.Message)" }
if ($Script:Fails) { Say fail "итог: ошибок $($Script:Fails)"; exit 1 }
exit 0
