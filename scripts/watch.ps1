#requires -Version 7.0
<#
Tau-VPN — наблюдатель в реальном времени: настоящий ли это обрыв или просто проверка канала не уложилась в срок.
Только смотрит: читает API mihomo (GET) и его журнал. Ничего не меняет и не шлёт лишний трафик через туннель.

  pwsh -NoProfile -File scripts\watch.ps1          # окно с живыми строками; закрыть окно — остановить

Каждые 5 с одна строка:
  ВРЕМЯ  ВЕРДИКТ  каналы (задержка последней проверки, мс)  скорость через туннель  соединений  ЦП  ОЗУ  ошибки
Каналы — <id>/udp и <id>/tcp каждого сервера (<id>/awg в группу не входит), первый в списке — основной.
Вердикт:
  OK                    — работает основной канал, соединения открываются;
  ЗАПАСНОЙ — связь есть — mihomo временно ушёл на другой канал (проверка основного не уложилась в срок), программы работают;
  МЕДЛЕННО              — связь есть, но задержка больше 400 мс;
  СБОЙ СОЕДИНЕНИЙ       — 1–2 соединения программ не открылись за 5 с (бывает и в норме);
  ОБРЫВ                 — 3 и больше соединений не открылись или все каналы мертвы: вот это настоящее падение.
Журнал — logs\watch-ГГГГ-ММ-ДД.csv. Каждые 10 минут — сводка.
Порт API — PC_TUNNEL_API_PORT, иначе 8902.
#>
param(
    [int]$Every = 5,   # секунд между строками
    [int]$Count = 0    # сколько строк и выйти (для проверки); 0 — без конца
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try { $Host.UI.RawUI.WindowTitle = 'Tau-VPN — наблюдатель (закрыть окно = остановить)' } catch {}
$Root   = Split-Path $PSScriptRoot -Parent
$SecretsDir = if ($env:PC_TUNNEL_SECRETS) { $env:PC_TUNNEL_SECRETS } else { Join-Path $Root 'secrets' }
$Secret = (Get-Content -Raw (Join-Path $SecretsDir 'mihomo-api-secret')).Trim()
$Hdr    = @{ Authorization = "Bearer $Secret" }
$MLog   = Join-Path $Root 'logs\mihomo.log'
$Group  = 'TUNNEL'
$ApiPort = if ($env:PC_TUNNEL_API_PORT) { [int]$env:PC_TUNNEL_API_PORT } else { 8902 }

function Api([string]$Path) { Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort$Path" -Headers $Hdr -NoProxy -TimeoutSec 3 }

# --- хвост журнала mihomo: новые строки с прошлого раза ---
$Script:fs = $null; $Script:sr = $null
function Open-Log { if (Test-Path $MLog) { $Script:fs = [IO.FileStream]::new($MLog, 'Open', 'Read', 'ReadWrite, Delete'); [void]$Script:fs.Seek(0, 'End'); $Script:sr = [IO.StreamReader]::new($Script:fs, [Text.Encoding]::UTF8) } }
function Read-NewLog {
    if (-not $Script:fs) { Open-Log; return @() }
    if ((Get-Item $MLog).Length -lt $Script:fs.Position) { $Script:sr.Dispose(); Open-Log; return @() }   # файл начат заново
    $out = [Collections.Generic.List[string]]::new()
    while ($null -ne ($l = $Script:sr.ReadLine())) { $out.Add($l) }
    $out
}

# --- нагрузка ПК ---
function Get-Load {
    $cpu = (Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{ Cpu = [int]$cpu; Ram = [int](100 * ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) }
}

function Get-LastDelay($p) {
    $h = @($p.history)
    if (-not $h.Count -and $p.extra) { $h = @($p.extra.PSObject.Properties.Value | ForEach-Object { $_.history } | Where-Object { $_ }) }
    if ($h.Count) { [int]$h[-1].delay } else { -1 }
}

$csv = Join-Path $Root ("logs\watch-{0:yyyy-MM-dd}.csv" -f (Get-Date))
if (-not (Test-Path $csv)) { Set-Content -LiteralPath $csv -Encoding utf8 -Value 'time;verdict;active;channels;down_mbit;up_mbit;conns;fails;fail_progs;cpu;ram' }

Write-Host 'Tau-VPN — наблюдатель. Только смотрит, туннель не трогает. Закрыть окно — остановить.' -ForegroundColor Cyan
Write-Host 'Как читать: «ЗАПАСНОЙ» и «МЕДЛЕННО» — связь ЕСТЬ. Настоящее падение — только «ОБРЫВ» (красным).' -ForegroundColor Cyan
Write-Host 'Каналы: задержка последней проверки mihomo в мс (раз в 10 с); 0 или «—» = проверка не прошла за 5 с.' -ForegroundColor DarkCyan
Write-Host ''

Open-Log
$prevDown = $null; $prevUp = $null; $prevT = $null; $prevActive = $null
$stat = @{ Ticks = 0; Ok = 0; Reserve = 0; Slow = 0; Glitch = 0; Down = 0; Switches = 0; Fails = 0; Outages = 0; OutSec = 0 }
$outStart = $null; $nextSummary = (Get-Date).AddMinutes(10); $started = Get-Date

while ($true) {
    $t = Get-Date
    $verdict = ''; $color = 'Green'; $active = '?'; $chan = ''; $vals = [ordered]@{}
    $down = 0; $up = 0; $conns = 0; $allDead = $false; $apiOk = $true; $activeDelay = -1

    try {
        $px = (Api '/proxies').proxies
        $g = $px.$Group
        $active = $g.now
        $alive = 0
        $parts = foreach ($n in @($g.all)) {
            $p = $px.$n; $d = Get-LastDelay $p
            if ($p.alive) { $alive++ }
            if ($n -eq $active) { $activeDelay = $d }
            $vals[$n] = $(if ($p.alive -and $d -gt 0) { $d } else { 0 })
            '{0} {1}' -f $n, $(if ($p.alive -and $d -gt 0) { $d } else { '—' })
        }
        $chan = $parts -join ' | '
        $allDead = ($alive -eq 0)
        $c = Api '/connections'
        $conns = @($c.connections | Where-Object { $_ }).Count
        if ($null -ne $prevDown) {
            $dt = ($t - $prevT).TotalSeconds
            # 0.0, а не 0: с целым нулём PowerShell выберет Max(int,int) и округлит скорость до целых
            $down = [Math]::Max(0.0, [double]($c.downloadTotal - $prevDown) * 8 / $dt / 1e6)
            $up   = [Math]::Max(0.0, [double]($c.uploadTotal - $prevUp) * 8 / $dt / 1e6)
        }
        $prevDown = $c.downloadTotal; $prevUp = $c.uploadTotal; $prevT = $t
    } catch { $apiOk = $false }

    # настоящие неудачи: соединения программ, которые mihomo не смог открыть
    $fails = 0; $progs = @{}
    foreach ($l in Read-NewLog) {
        # строка вида: [TCP] dial TUNNEL (match Match/) 127.0.0.1:50660(Code.exe) --> host:443 error: …
        if ($l -match "dial $Group " -and $l -match ' error: ') {
            $fails++
            $pn = if ($l -match ':\d+\(([^()]+)\) --> ') { $Matches[1] } else { '?' }
            $progs[$pn] = 1 + [int]$progs[$pn]
        }
    }
    $failProgs = ($progs.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key)×$($_.Value)" }) -join ' '
    $load = Get-Load

    if (-not $apiOk)            { $verdict = 'КЛИЕНТ НЕ ОТВЕЧАЕТ'; $color = 'Red' }
    elseif ($allDead -or $fails -ge 3) { $verdict = 'ОБРЫВ'; $color = 'Red' }
    elseif ($fails -gt 0)       { $verdict = 'СБОЙ СОЕДИНЕНИЙ'; $color = 'Yellow' }
    elseif ($active -ne @($g.all)[0]) { $verdict = 'ЗАПАСНОЙ — связь есть'; $color = 'Yellow' }
    elseif ($activeDelay -gt 400) { $verdict = 'МЕДЛЕННО'; $color = 'DarkYellow' }
    else                        { $verdict = 'OK'; $color = 'Green' }

    # учёт
    $stat.Ticks++; $stat.Fails += $fails
    switch -Wildcard ($verdict) { 'OK' { $stat.Ok++ } 'ЗАПАСНОЙ*' { $stat.Reserve++ } 'МЕДЛЕННО' { $stat.Slow++ } 'СБОЙ*' { $stat.Glitch++ } default { $stat.Down++ } }
    if ($prevActive -and $active -ne $prevActive -and $active -ne '?') { $stat.Switches++ }
    if ($active -ne '?') { $prevActive = $active }
    $isOut = ($verdict -eq 'ОБРЫВ' -or $verdict -like 'КЛИЕНТ*')
    if ($isOut -and -not $outStart) { $outStart = $t; $stat.Outages++ }
    $endNote = ''
    if (-not $isOut -and $outStart) { $sec = [int]($t - $outStart).TotalSeconds; $stat.OutSec += $sec; $endNote = "  ← обрыв кончился, длился ~$sec с"; $outStart = $null }

    $line = '{0:HH:mm:ss}  {1,-22} {2,-34} ↓{3,5:N1} ↑{4,5:N1} Мбит/с  соед {5,3}  ЦП {6,3}%  ОЗУ {7,3}%{8}{9}' -f $t, $verdict, $chan, $down, $up, $conns, $load.Cpu, $load.Ram,
        $(if ($fails) { "  не открылось: $fails ($failProgs)" } else { '' }), $endNote
    Write-Host $line -ForegroundColor $color
    Add-Content -LiteralPath $csv -Encoding utf8 -Value (('{0:yyyy-MM-ddTHH:mm:ss};{1};{2};{3};{4:N2};{5:N2};{6};{7};{8};{9};{10}' -f $t, $verdict, $active, (($vals.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '), $down, $up, $conns, $fails, $failProgs, $load.Cpu, $load.Ram) -replace ',', '.')

    if ($t -ge $nextSummary) {
        $min = [int]($t - $started).TotalMinutes; $n = [Math]::Max(1, $stat.Ticks)
        Write-Host ('— сводка за {0} мин: связь была {1:N0} % времени (OK {2:N0} %, запасной {3:N0} %, медленно {4:N0} %); настоящих обрывов: {5}, всего ~{6} с; переключений каналов: {7}; не открылось соединений: {8}' -f `
            $min, (100 * ($n - $stat.Down) / $n), (100 * $stat.Ok / $n), (100 * $stat.Reserve / $n), (100 * $stat.Slow / $n), $stat.Outages, $stat.OutSec, $stat.Switches, $stat.Fails) -ForegroundColor Cyan
        $nextSummary = $t.AddMinutes(10)
    }
    if ($Count -gt 0 -and $stat.Ticks -ge $Count) { break }
    $rest = $Every - ((Get-Date) - $t).TotalSeconds
    if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]($rest * 1000)) }
}
