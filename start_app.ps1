Write-Host "=== Avvio Pcap Analyzer AI ===" -ForegroundColor Cyan

$projectRoot = Get-Location

# 0. Pulizia processi precedenti (Porte 3000 e 8000)
Write-Host "Verifica servizi attivi..." -ForegroundColor Yellow
try {
    $p8000 = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    if ($p8000) { 
        Write-Host "Terminazione processo su porta 8000 (PID: $p8000)..." -ForegroundColor Red
        Stop-Process -Id $p8000 -Force -ErrorAction SilentlyContinue 
    }
} catch {}

try {
    $p3000 = Get-NetTCPConnection -LocalPort 3000 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    if ($p3000) { 
        Write-Host "Terminazione processo su porta 3000 (PID: $p3000)..." -ForegroundColor Red
        Stop-Process -Id $p3000 -Force -ErrorAction SilentlyContinue 
        Start-Sleep -Seconds 2 # Attendi rilascio risorse
    }
} catch {}

# 1. Avvia Backend (FastAPI) in una nuova finestra
Write-Host "Avvio Backend (FastAPI)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$projectRoot'; Write-Host 'Attivazione Venv e avvio Backend...' -ForegroundColor Cyan; .\venv\Scripts\Activate; cd backend; uvicorn main:app --host 0.0.0.0 --port 8000 --reload"

# 2. Avvia Frontend (Next.js) in una nuova finestra
Write-Host "Avvio Frontend (Next.js)..." -ForegroundColor Green
# Pulizia cache robusta
$frontCmd = "cd '$projectRoot\frontend'; " +
            "Write-Host 'Pulizia cache...' -ForegroundColor Yellow; " +
            "if (Test-Path '.next') { try { Remove-Item -Recurse -Force '.next' -ErrorAction SilentlyContinue } catch { Write-Host 'Nota: Impossibile rimuovere completamente .next (file in uso?), proseguo...' -ForegroundColor Gray } }; " +
            "Write-Host 'Avvio Frontend...' -ForegroundColor Cyan; " +
            "npm run dev"

Start-Process powershell -ArgumentList "-NoExit", "-Command", $frontCmd

# 3. Istruzioni finali
Write-Host "`nServizi in avvio:"
Write-Host "- Backend: http://localhost:8000" -ForegroundColor Yellow
Write-Host "- Frontend: http://localhost:3000" -ForegroundColor Yellow
Write-Host "- IA Locale: Assicurati che LM Studio sia attivo su http://127.0.0.1:1234" -ForegroundColor Magenta

Write-Host "`nPuoi chiudere questa finestra, i servizi rimarranno attivi nelle nuove finestre create." -ForegroundColor Gray
