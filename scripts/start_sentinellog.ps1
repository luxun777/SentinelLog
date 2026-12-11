<#
.SYNOPSIS
    Starts SentinelLog backend and frontend locally on Windows 11.
#>
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Error "Backend virtual environment not found at $VenvPython. Follow docs/INSTALLATION.md first."
    exit 1
}

function Test-BindablePort([int]$Port) {
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        $listener.Stop()
        return $true
    }
    catch {
        return $false
    }
}

$BackendPort = 8000
foreach ($Candidate in @(8000, 8010, 8080, 8081)) {
    if (Test-BindablePort $Candidate) {
        $BackendPort = $Candidate
        break
    }
}

Write-Host "Running database migrations..." -ForegroundColor Cyan
Push-Location $BackendDir
& $VenvPython -m alembic upgrade head
Pop-Location

$env:VITE_PROXY_TARGET = "http://127.0.0.1:$BackendPort"

Write-Host "Starting FastAPI backend on http://127.0.0.1:$BackendPort ..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $VenvPython -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "$BackendPort" -WorkingDirectory $BackendDir -PassThru

Write-Host "Starting Vite frontend on http://localhost:5173 ..." -ForegroundColor Cyan
$FrontendProc = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev" -WorkingDirectory $FrontendDir -PassThru

Write-Host "SentinelLog is running!" -ForegroundColor Green
Write-Host "  Backend API Docs: http://127.0.0.1:$BackendPort/docs"
Write-Host "  Frontend UI:      http://localhost:5173"
Write-Host "Press Ctrl+C or close the launched windows to stop."

try {
    Wait-Process -Id $BackendProc.Id, $FrontendProc.Id
}
finally {
    if (-not $BackendProc.HasExited) { Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue }
    if (-not $FrontendProc.HasExited) { Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue }
}
