# Descarga a tu PC un respaldo AL MOMENTO de la base de datos de flytrap (ataques, sesiones, visitas).
# Uso (PowerShell, desde la carpeta del proyecto):   .\scripts\bajar-respaldo.ps1
$vm   = "azureuser@52.237.165.124"
$dest = Join-Path $PSScriptRoot "..\respaldos"
New-Item -ItemType Directory -Force $dest | Out-Null

# 1) En la VM: copia consistente de la base en este momento.
ssh -p 22222 $vm 'sudo docker exec flytrap python scripts/backup_now.py /data/backups/ahora.db && sudo cp /home/azureuser/flytrap/data/backups/ahora.db /tmp/flytrap-ahora.db && sudo chmod 644 /tmp/flytrap-ahora.db'
if ($LASTEXITCODE -ne 0) { Write-Error "No se pudo crear el respaldo en la VM. Esta encendida?"; exit 1 }

# 2) Bajarla a tu PC con fecha y hora en el nombre.
$file = Join-Path $dest ("flytrap-" + (Get-Date -Format "yyyyMMdd-HHmm") + ".db")
scp -P 22222 "${vm}:/tmp/flytrap-ahora.db" $file
ssh -p 22222 $vm 'sudo rm -f /tmp/flytrap-ahora.db'
Write-Host "Respaldo guardado en $file"
