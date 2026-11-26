#Requires -Version 7.0
<#
Tau-VPN — управление клиентом на ПК с Windows. Запускать только в PowerShell 7 (pwsh.exe), не в powershell.exe.

  pwsh -NoProfile -File client\tunnel.ps1 status      — что запущено, какие каналы живы, есть ли автозапуск
  pwsh -NoProfile -File client\tunnel.ps1 start       — запустить сторожа (он запустит mihomo и значок)
  pwsh -NoProfile -File client\tunnel.ps1 stop        — остановить сторожа и mihomo (значок остаётся серым)
  pwsh -NoProfile -File client\tunnel.ps1 restart     — stop, затем start (например, после нового config.yaml)
  pwsh -NoProfile -File client\tunnel.ps1 install     — автозапуск сторожа при входе в Windows (планировщик)
  pwsh -NoProfile -File client\tunnel.ps1 uninstall   — убрать автозапуск (запущенное не трогает)

Как это устроено:
  - Задача планировщика \PC Tunnel\tunnel-agent запускает client\bin\tunnel-agent.exe при входе пользователя и
    раз в минуту проверяет, что он жив (если умер — запускает снова); без окна, без прав администратора,
    без ограничения по времени.
  - Сторож сам запускает client\bin\mihomo.exe и перезапускает его, если тот упал.
  - stop создаёт файл client\out\agent-stop: сторож видит его, останавливает свой mihomo и выходит;
    пока файл есть, сторож не запускается (и при входе в Windows тоже). start удаляет файл.
  - Процессы ищутся только по полному пути к exe в этой папке: чужие программы (другие VPN и прокси)
    не трогаются никогда.
  - Секреты — папка secrets\ рядом с client\ (или переменная PC_TUNNEL_SECRETS).
#>
param([Parameter(Position = 0)][ValidateSet('status', 'start', 'stop', 'restart', 'install', 'uninstall')][string]$Command = 'status')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Root     = Split-Path -Parent $PSScriptRoot
$Bin      = Join-Path $Root 'client\bin'
$Agent    = Join-Path $Bin 'tunnel-agent.exe'
$Mihomo   = Join-Path $Bin 'mihomo.exe'
$Tray     = Join-Path $Bin 'tunnel-tray.exe'
$StopFile = Join-Path $Root 'client\out\agent-stop'
$Status   = Join-Path $Root 'client\out\agent-status.json'
$Secrets  = if ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
$TaskPath = '\PC Tunnel\'
$TaskName = 'tunnel-agent'
$Group    = 'TUNNEL'
$Api      = 'http://127.0.0.1:8902'

function Get-OwnProcess([string]$Exe) {
    $name = [IO.Path]::GetFileNameWithoutExtension($Exe)
    Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -ieq $Exe) }
}

function Invoke-Api([string]$Path) {
    $secret = (Get-Content -Raw (Join-Path $Secrets 'mihomo-api-secret')).Trim()
    Invoke-RestMethod -Uri ($Api + $Path) -Headers @{ Authorization = "Bearer $secret" } -NoProxy -TimeoutSec 5
}

function Get-Task { Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue }

function Show-Status {
    $a = Get-OwnProcess $Agent; $m = Get-OwnProcess $Mihomo; $t = Get-OwnProcess $Tray
    "сторож tunnel-agent : " + ($(if ($a) { "работает (pid $($a.Id -join ','))" } else { 'НЕ работает' }))
    "клиент mihomo       : " + ($(if ($m) { "работает (pid $($m.Id -join ','), память $([math]::Round(($m | Measure-Object WorkingSet64 -Sum).Sum / 1MB)) МБ)" } else { 'НЕ работает' }))
    "значок tunnel-tray  : " + ($(if ($t) { "работает (pid $($t.Id -join ','))" } else { 'не запущен' }))
    "остановлен руками   : " + ($(if (Test-Path $StopFile) { 'ДА (есть client\out\agent-stop; запуск — команда start)' } else { 'нет' }))
    $task = Get-Task
    "автозапуск          : " + ($(if ($task) { "есть ($($task.State))" } else { 'нет (команда install)' }))
    try {
        $v = Invoke-Api '/version'
        $g = Invoke-Api "/proxies/$Group"
        "API клиента         : отвечает, mihomo $($v.version)"
        "активный канал      : $($g.now)" + ($(if ($g.fixed) { "  (закреплён вручную: $($g.fixed))" } else { '' }))
        foreach ($n in $g.all) {
            $p = Invoke-Api ('/proxies/' + [uri]::EscapeDataString($n))
            $h = @($p.history); $d = if ($h.Count) { $h[-1].delay } else { 0 }
            "  канал {0,-12}: {1}" -f $n, $(if ($p.alive -and $d -gt 0) { "жив, $d мс" } else { 'НЕТ ответа' })
        }
    } catch { "API клиента         : НЕ отвечает" }
    if (Test-Path $Status) {
        $s = Get-Content -Raw $Status | ConvertFrom-Json
        "последнее событие   : $($s.lastEvent)"
        "сеть                : $($s.wifi)"
    }
}

function Start-Tunnel {
    if (-not (Test-Path $Agent)) { throw "Нет $Agent — собрать: bash scripts/build_agent.sh" }
    Remove-Item $StopFile -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $Root 'client\out\tray-stop') -ErrorAction SilentlyContinue
    if (Get-OwnProcess $Agent) { 'сторож уже работает' }
    elseif (Get-Task) { Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName; 'сторож запущен задачей планировщика' }
    else { Start-Process -FilePath $Agent -WorkingDirectory $Bin; 'сторож запущен (автозапуска нет)' }
    $ok = $false
    foreach ($i in 1..20) { Start-Sleep 1; try { $null = Invoke-Api '/version'; $ok = $true; break } catch {} }
    if ($ok) { 'клиент отвечает' } else { 'ВНИМАНИЕ: клиент не ответил за 20 с — смотреть logs\agent.log и logs\mihomo.log' }
    Show-Status
}

function Stop-Tunnel {
    New-Item -ItemType File -Force $StopFile | Out-Null
    foreach ($i in 1..15) { if (-not (Get-OwnProcess $Agent) -and -not (Get-OwnProcess $Mihomo)) { break }; Start-Sleep 1 }
    foreach ($exe in $Agent, $Mihomo) {
        $p = Get-OwnProcess $exe
        if ($p) { $p | Stop-Process -Force; "принудительно остановлен: $([IO.Path]::GetFileName($exe))" }
    }
    'Туннель остановлен. Значок остаётся (серый). Запуск: client\tunnel.ps1 start'
}

switch ($Command) {
    'status'  { Show-Status }
    'start'   { Start-Tunnel }
    'stop'    { Stop-Tunnel }
    'restart' { Stop-Tunnel; Start-Tunnel }

    'install' {
        if (-not (Test-Path $Agent)) { throw "Нет $Agent — собрать: bash scripts/build_agent.sh" }
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $action    = New-ScheduledTaskAction -Execute $Agent -WorkingDirectory $Bin
        # Два триггера: при входе и раз в минуту. «Перезапуск при сбое» планировщика срабатывает, только если задача
        # не смогла запуститься, а не когда процесс умер (проверено учением). Поэтому — повтор раз в минуту:
        # если сторож жив, MultipleInstances IgnoreNew не даст запустить второй (и у сторожа свой мьютекс).
        $trigger   = @(
            (New-ScheduledTaskTrigger -AtLogOn -User $user),
            (New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 1))
        )
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
                       -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                       -MultipleInstances IgnoreNew -Hidden
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
            -Settings $settings -Description 'Tau-VPN: сторож tunnel-agent (запускает mihomo и значок). Управление: client\tunnel.ps1' -Force | Out-Null
        "автозапуск установлен: $TaskPath$TaskName (при входе $user)"
    }

    'uninstall' {
        if (Get-Task) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false; 'автозапуск убран' }
        else { 'автозапуска не было' }
    }
}
