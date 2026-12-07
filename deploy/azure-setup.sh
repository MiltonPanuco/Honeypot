#!/usr/bin/env bash
# Crea la VM del honeypot en Azure con az CLI.
# Requisitos: az CLI instalado y sesión iniciada (az login) con tu suscripción Azure for Students.
#
# Uso:  bash deploy/azure-setup.sh
set -euo pipefail

# ======================= Parámetros (ajusta aquí) =======================
RESOURCE_GROUP="rg-honeypot-ia"
LOCATION="northcentralus"     # Azure for Students sólo permite: northcentralus, brazilsouth, chilecentral, norwayeast, belgiumcentral
VM_NAME="vm-honeypot"
VM_SIZE="Standard_B2ats_v2"   # barato (2 vCPU, 1 GiB). Si no hay capacidad: Standard_B1s o Standard_B1ms
ADMIN_USER="azureuser"
IMAGE="Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest"   # Ubuntu 22.04 LTS
REAL_SSH_PORT=22222           # tu SSH real (para administrar la VM)
# ========================================================================

NSG_NAME="${VM_NAME}-nsg"
IP_NAME="${VM_NAME}-ip"

echo "▶ Grupo de recursos ${RESOURCE_GROUP} en ${LOCATION}"
az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --output none

echo "▶ IP pública estática"
az network public-ip create --resource-group "$RESOURCE_GROUP" --name "$IP_NAME" \
  --sku Standard --allocation-method Static --output none

echo "▶ Grupo de seguridad de red (NSG) con puertos 22, 23, ${REAL_SSH_PORT}, 80 y 443"
az network nsg create --resource-group "$RESOURCE_GROUP" --name "$NSG_NAME" --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-real-ssh --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges "$REAL_SSH_PORT" --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-honeypot-ssh --priority 110 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 22 --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-dashboard --priority 120 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 80 --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-https --priority 130 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 443 --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-telnet-honeypot --priority 140 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 23 --output none
az network nsg rule create --resource-group "$RESOURCE_GROUP" --nsg-name "$NSG_NAME" \
  --name allow-redis-mysql-honeypot --priority 150 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 6379 3306 --output none

echo "▶ Máquina virtual ${VM_NAME} (${VM_SIZE})"
az vm create --resource-group "$RESOURCE_GROUP" --name "$VM_NAME" \
  --image "$IMAGE" --size "$VM_SIZE" \
  --admin-username "$ADMIN_USER" --generate-ssh-keys \
  --public-ip-address "$IP_NAME" --nsg "$NSG_NAME" \
  --os-disk-size-gb 30 --storage-sku Standard_LRS --output none

IP=$(az network public-ip show --resource-group "$RESOURCE_GROUP" --name "$IP_NAME" --query ipAddress -o tsv)

cat <<EOF

✅ VM lista. IP pública: ${IP}

Siguientes pasos:
  1) Copia el proyecto a la VM (todavía por el puerto 22, el SSH real sigue ahí):
       scp -r ./ ${ADMIN_USER}@${IP}:~/flytrap
  2) Entra y ejecuta la preparación (mueve tu SSH real a ${REAL_SSH_PORT}, instala Docker y levanta todo):
       ssh ${ADMIN_USER}@${IP}
       cd ~/flytrap && sudo bash deploy/vm-setup.sh
  3) A partir de ahí tu SSH real es:
       ssh -p ${REAL_SSH_PORT} ${ADMIN_USER}@${IP}
  4) Dashboard:  http://${IP}/

💸 Para no gastar crédito cuando no la uses:
       az vm deallocate -g ${RESOURCE_GROUP} -n ${VM_NAME}
       az vm start      -g ${RESOURCE_GROUP} -n ${VM_NAME}
   (La IP es estática, así que no cambia al reiniciar.)
EOF
