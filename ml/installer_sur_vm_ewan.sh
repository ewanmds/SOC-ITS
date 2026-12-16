#!/usr/bin/env bash
# Script d'installation et de validation du service ML sur la VM Suricata d'Ewan.
# Usage : sudo bash installer_sur_vm_ewan.sh
set -euo pipefail

INSTALL_DIR="/opt/ml-triage"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== 1. Vérification des fichiers requis ==="
for f in ml_triage_shadow.py requirements.txt ../deploy/systemd/ml-triage-shadow.service modele_rf_v1_1.joblib; do
  if [[ ! -f "${SCRIPT_DIR}/${f}" ]]; then
    echo "[ERREUR] Fichier manquant : ${SCRIPT_DIR}/${f}"
    echo "Assure-toi d'avoir copié modele_rf_v1_1.joblib dans ce dossier avant l'installation."
    exit 1
  fi
done

echo "=== 2. Installation dans ${INSTALL_DIR} ==="
mkdir -p "${INSTALL_DIR}"
cp "${SCRIPT_DIR}/ml_triage_shadow.py" "${SCRIPT_DIR}/requirements.txt" "${SCRIPT_DIR}/modele_rf_v1_1.joblib" "${INSTALL_DIR}/"
chmod 755 "${INSTALL_DIR}/ml_triage_shadow.py"

echo "=== 3. Création de l'environnement virtuel Python (.venv) ==="
python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

echo "=== 4. Self-test automatique (parité modèle + ICMP fail-open + bypass SQLi) ==="
"${INSTALL_DIR}/.venv/bin/python" "${INSTALL_DIR}/ml_triage_shadow.py" \
  --model "${INSTALL_DIR}/modele_rf_v1_1.joblib" \
  --self-test

echo "=== 5. Installation et activation du service systemd ==="
cp "${SCRIPT_DIR}/../deploy/systemd/ml-triage-shadow.service" /etc/systemd/system/ml-triage-shadow.service
systemctl daemon-reload
systemctl enable --now ml-triage-shadow
systemctl --no-pager status ml-triage-shadow

echo ""
echo "[OK] Service ML Shadow déployé !"
echo "Commandes utiles :"
echo "  journalctl -u ml-triage-shadow -f"
echo "  tail -f /var/log/suricata/eve_ml_shadow.json"
