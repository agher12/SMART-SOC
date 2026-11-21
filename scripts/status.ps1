# SmartSOC - estado del laboratorio (solo lectura, sin credenciales).
# Uso: powershell -NoProfile -File scripts/status.ps1
# Un 401 en servicios autenticados cuenta como "vivo".

$ErrorActionPreference = 'Continue'
Set-Location (Split-Path -Parent $PSScriptRoot)

Write-Host "== Contenedores ==" -ForegroundColor Cyan
docker compose ps --format "table {{.Service}}\t{{.State}}\t{{.Status}}"
if ($LASTEXITCODE -ne 0) { Write-Host "Docker no responde. Arranca Docker Desktop." -ForegroundColor Red; exit 1 }

function Test-Endpoint($name, $url, [int[]]$okCodes) {
    $code = & curl.exe -k -s -o NUL -w "%{http_code}" --max-time 5 $url
    $ok = $okCodes -contains [int]$code
    [pscustomobject]@{ Servicio = $name; URL = $url; HTTP = $code; Estado = $(if ($ok) { 'OK' } else { 'FALLO' }) }
}

Write-Host "`n== Endpoints ==" -ForegroundColor Cyan
$checks = @(
    Test-Endpoint 'Wazuh indexer'   'https://localhost:9200'              @(200, 401)
    Test-Endpoint 'Wazuh dashboard' 'https://localhost:443'               @(200, 302)
    Test-Endpoint 'Wazuh API'       'https://localhost:55000'             @(200, 401)
    Test-Endpoint 'TheHive'         'http://localhost:9000/api/status'    @(200)
    Test-Endpoint 'Ollama'          'http://localhost:11434/api/tags'     @(200)
)
$checks | Format-Table -AutoSize

Write-Host "== Ollama: modelos ==" -ForegroundColor Cyan
$model = 'tinyllama'
if (Test-Path .env) {
    $line = Select-String -Path .env -Pattern '^SMARTSOC_MODEL=(.+)$' | Select-Object -First 1
    if ($line) { $model = $line.Matches[0].Groups[1].Value.Trim() }
}
try {
    $tags = (& curl.exe -s --max-time 5 http://localhost:11434/api/tags) | ConvertFrom-Json
    $names = @($tags.models | ForEach-Object { $_.name })
    Write-Host ("Instalados: " + ($names -join ', '))
    if ($names | Where-Object { $_ -like "$model*" }) { Write-Host "Modelo configurado '$model': OK" -ForegroundColor Green }
    else { Write-Host "Modelo configurado '$model': NO descargado" -ForegroundColor Yellow }
} catch { Write-Host "No se pudo consultar Ollama" -ForegroundColor Red }

Write-Host "`n== Red interna (lo que usa la integracion) ==" -ForegroundColor Cyan
$internal = @(
    @{ Name = 'manager -> ollama';  Url = 'http://ollama:11434/api/tags' }
    @{ Name = 'manager -> thehive'; Url = 'http://thehive:9000/api/status' }
)
foreach ($i in $internal) {
    $code = docker compose exec -T wazuh.manager curl -s -o /dev/null -w "%{http_code}" -m 5 $i.Url 2>$null
    if ($code -eq '200') { Write-Host ("{0}: OK" -f $i.Name) -ForegroundColor Green; continue }
    Write-Host ("{0}: FALLO (HTTP '{1}')" -f $i.Name, $code) -ForegroundColor Red
    $checks += [pscustomobject]@{ Servicio = $i.Name; URL = $i.Url; HTTP = $code; Estado = 'FALLO' }
}
$native = Get-Process ollama -ErrorAction SilentlyContinue
if ($native) { Write-Host "Aviso: hay un Ollama nativo de Windows ocupando el puerto 11434 (PID $($native[0].Id))." -ForegroundColor Yellow }

Write-Host "`n== Recursos ==" -ForegroundColor Cyan
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"

$fallos = @($checks | Where-Object { $_.Estado -eq 'FALLO' }).Count
Write-Host ""
if ($fallos -eq 0) { Write-Host "RESUMEN: todo OK" -ForegroundColor Green } else { Write-Host "RESUMEN: $fallos endpoint(s) con FALLO" -ForegroundColor Red }
