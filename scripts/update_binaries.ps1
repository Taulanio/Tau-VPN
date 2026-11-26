#requires -Version 7.0
<#
Tau-VPN — замена собранных заново tunnel-agent.exe и/или tunnel-tray.exe без остановки туннеля. Только Windows.
Сначала собрать новые файлы рядом с работающими:
  OUT=client/bin/tunnel-agent.new.exe bash scripts/build_agent.sh
  OUT=client/bin/tunnel-tray.new.exe  bash scripts/build_tray.sh
Затем:
  pwsh -NoProfile -File scripts\update_binaries.ps1            # заменить то, для чего есть *.new.exe
  pwsh -NoProfile -File scripts\update_binaries.ps1 -What tray # только значок
Как работает: работающие exe переименовываются в *.old.exe (Windows это разрешает), новые встают на их место.
  - только значок: старый значок гасится, новый запускается через Проводник (не зависит от окна, откуда запущен
    скрипт); сторож и mihomo не трогаются;
  - сторож (и значок): гасятся значок и сторож; задача планировщика \PC Tunnel\tunnel-agent поднимает нового
    сторожа, тот берёт под присмотр работающий mihomo (по пути exe) и запускает новый значок.
mihomo не перезапускается ни в одном случае. Откат: *.old.exe переименовать в *.new.exe и запустить скрипт снова.
#>
param([ValidateSet('auto', 'agent', 'tray', 'both')][string]$What = 'auto')
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$Bin = Join-Path $Root 'client\bin'
$TrayPort = if ($env:PC_TUNNEL_TRAY_PORT) { [int]$env:PC_TUNNEL_TRAY_PORT } else { 8903 }
$TaskPath = '\PC Tunnel\'; $TaskName = 'tunnel-agent'
function Say($m) { Write-Output ('{0:HH:mm:ss} {1}' -f (Get-Date), $m) }
function Find($n) { @(Get-CimInstance Win32_Process -Filter "Name='$n.exe'" | Where-Object { $_.ExecutablePath -eq (Join-Path $Bin "$n.exe") }) }
function Swap($n) {
    $new = Join-Path $Bin "$n.new.exe"; $cur = Join-Path $Bin "$n.exe"; $old = Join-Path $Bin "$n.old.exe"
    if (-not (Test-Path $new)) { Say "[FAIL] нет $n.new.exe"; exit 1 }
    if (Test-Path $old) { Remove-Item $old -Force }
    [IO.File]::Move($cur, $old)
    [IO.File]::Move($new, $cur)
    Say "$n.exe заменён (прежний — $n.old.exe)"
}

if ($What -eq 'auto') {
    $a = Test-Path (Join-Path $Bin 'tunnel-agent.new.exe'); $t = Test-Path (Join-Path $Bin 'tunnel-tray.new.exe')
    $What = if ($a -and $t) { 'both' } elseif ($a) { 'agent' } elseif ($t) { 'tray' } else { Say '[FAIL] нет ни tunnel-agent.new.exe, ни tunnel-tray.new.exe'; exit 1 }
}
$mh = Find 'mihomo'; $ag = Find 'tunnel-agent'; $tr = Find 'tunnel-tray'
if (-not $mh) { Say '[FAIL] mihomo туннеля не работает — замену не делаю (обычная установка: client\tunnel.ps1 install)'; exit 1 }
if ($What -eq 'tray' -and -not $ag) { Say '[FAIL] сторож не работает — замену не делаю'; exit 1 }
Say ("mihomo pid {0}, сторож pid {1}, значок pid {2} — mihomo должен остаться тем же" -f $mh[0].ProcessId, ($ag.ProcessId -join ','), ($tr.ProcessId -join ','))

if ($What -eq 'tray') {
    Swap 'tunnel-tray'
    foreach ($p in $tr) { Stop-Process -Id $p.ProcessId -Force; Say "остановлен старый значок pid $($p.ProcessId)" }
    Start-Sleep -Seconds 2
    Start-Process -FilePath "$env:WINDIR\explorer.exe" -ArgumentList "`"$(Join-Path $Bin 'tunnel-tray.exe')`""
    Start-Sleep -Seconds 8
} else {
    if ($What -eq 'both') { Swap 'tunnel-tray' }
    Swap 'tunnel-agent'
    foreach ($p in @($tr) + @($ag)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue; Say "остановлен pid $($p.ProcessId)" }   # сначала значок: новый сторож запустит новый
    Say 'жду, пока планировщик поднимет нового сторожа (до 90 с)…'
    $deadline = (Get-Date).AddSeconds(90)
    do { Start-Sleep -Seconds 3; $a2 = Find 'tunnel-agent' } until ($a2 -or (Get-Date) -gt $deadline)
    if (-not $a2) {
        Say '[WARN] планировщик не поднял сторожа за 90 с — запускаю задачу сам'
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
        Start-Sleep -Seconds 10
    }
    Start-Sleep -Seconds 8
}

$m2 = Find 'mihomo'; $a2 = Find 'tunnel-agent'; $t2 = Find 'tunnel-tray'
$panel = try { (Invoke-WebRequest -Uri "http://127.0.0.1:$TrayPort/" -NoProxy -TimeoutSec 5 -UseBasicParsing).StatusCode } catch { 0 }
$sameM = $m2 -and $m2[0].ProcessId -eq $mh[0].ProcessId
Say ("сторож: {0}; значок: {1}; mihomo: {2}; панель {3}: {4}" -f $(if ($a2) { "pid $($a2.ProcessId -join ',')" } else { 'НЕТ' }),
    $(if ($t2) { "pid $($t2.ProcessId -join ',')" } else { 'НЕТ' }),
    $(if ($sameM) { 'тот же pid — не перезапускался' } elseif ($m2) { "НОВЫЙ pid $($m2[0].ProcessId)" } else { 'НЕТ' }),
    $TrayPort, $(if ($panel -eq 200) { 'отвечает' } else { 'НЕ отвечает' }))
foreach ($f in 'agent.log', 'tray.log') { $p = Join-Path $Root "logs\$f"; if (Test-Path $p) { Get-Content $p -Tail 2 } }
if ($a2 -and $t2 -and $sameM -and $panel -eq 200) { Say '[ OK ] замена сделана, туннель не прерывался' } else { Say '[FAIL] не всё поднялось — см. logs\agent.log, logs\tray.log'; exit 1 }
