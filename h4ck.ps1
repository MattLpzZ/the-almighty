param([string]$cmd = "")

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Show-Banner {
    Write-Host ""
    Write-Host "  H4CK-OS - Cybersecurity Intelligence Platform"
    Write-Host "  -----------------------------------------------"
    Write-Host "  1  build    Construir imagenes Docker"
    Write-Host "  2  core     Iniciar AI core (:7860)"
    Write-Host "  3  scope    Iniciar NetScope (:5173)"
    Write-Host "  4  all      Iniciar todo (core + netscope)"
    Write-Host "  5  ingest   Indexar vault en AI"
    Write-Host "  6  stop     Detener todo"
    Write-Host "  0  exit"
    Write-Host ""
}

function Wait-Core {
    Write-Host "  Esperando que el core AI este listo..."
    $max = 90; $waited = 0
    while ($waited -lt $max) {
        try {
            $r = Invoke-WebRequest -Uri "http://localhost:7860/api/models" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($r.StatusCode -eq 200) { Write-Host "  Core listo."; return $true }
        } catch {}
        Start-Sleep -Seconds 3; $waited += 3
        Write-Host "  ... $waited s"
    }
    Write-Host "  Timeout. Abre http://localhost:7860 manualmente."
    return $false
}

function Invoke-Build   { docker compose build }
function Invoke-Stop    { docker compose down; Write-Host "Detenido." }
function Invoke-Ingest  { docker compose run --rm core python ingest.py }

function Invoke-Core {
    Write-Host "Iniciando AI core..."
    docker compose up -d
    if (Wait-Core) { Start-Process "http://localhost:7860" }
    Write-Host "Core: http://localhost:7860 | Usa 'h4ck stop' para detener."
}

function Invoke-Scope {
    $scopePath = Join-Path $root "netscope"
    if (-not (Test-Path (Join-Path $scopePath "node_modules"))) {
        Write-Host "Instalando dependencias de NetScope..."
        Push-Location $scopePath; npm install; Pop-Location
    }
    Write-Host "Iniciando NetScope en http://localhost:5173 ..."
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$scopePath'; npm run dev"
    Start-Sleep -Seconds 4
    Start-Process "http://localhost:5173"
}

function Invoke-All {
    Invoke-Core
    Invoke-Scope
    Write-Host ""
    Write-Host "  AI Core  : http://localhost:7860  (chat + analiza + reportes)"
    Write-Host "  NetScope : http://localhost:5173  (intel de red + plan IA)"
}

switch ($cmd) {
    "build"  { Invoke-Build;  exit }
    "core"   { Invoke-Core;   exit }
    "scope"  { Invoke-Scope;  exit }
    "all"    { Invoke-All;    exit }
    "ingest" { Invoke-Ingest; exit }
    "stop"   { Invoke-Stop;   exit }
}

while ($true) {
    Show-Banner
    $opt = Read-Host "  Opcion"
    switch ($opt.Trim()) {
        { $_ -in "1","build" }    { Invoke-Build }
        { $_ -in "2","core" }     { Invoke-Core }
        { $_ -in "3","scope" }    { Invoke-Scope }
        { $_ -in "4","all" }      { Invoke-All }
        { $_ -in "5","ingest" }   { Invoke-Ingest }
        { $_ -in "6","stop" }     { Invoke-Stop }
        { $_ -in "0","exit","q" } { exit }
        default { Write-Host "Opcion no valida." }
    }
}
