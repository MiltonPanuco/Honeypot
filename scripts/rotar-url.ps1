# Cambia la ruta secreta del dashboard (por si la URL se filtró). La URL vieja deja de funcionar al instante.
# Uso (PowerShell, desde la carpeta del proyecto):   .\scripts\rotar-url.ps1
$vm = "azureuser@52.237.165.124"
ssh -p 22222 $vm 'cd ~/flytrap && T=$(openssl rand -hex 8) && sed -i "s/^DASHBOARD_TOKEN=.*/DASHBOARD_TOKEN=$T/; s#^PUBLIC_URL=.*#PUBLIC_URL=https://52-237-165-124.sslip.io/$T/#" .env && sudo docker compose up -d 2>&1 | tail -1 && echo "NUEVA URL: https://52-237-165-124.sslip.io/$T/"'
