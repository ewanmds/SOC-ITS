#!/usr/bin/env bash
set -Eeuo pipefail

# Lecture seule sur Suricata ; seule la preuve datée est créée dans evidence/.
PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
EVE_FILE="/var/log/suricata/eve.json"
EVIDENCE_DIR="${PROJECT_DIR}/evidence"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT="${EVIDENCE_DIR}/health-${STAMP}.txt"

mkdir -p -- "$EVIDENCE_DIR"

if [[ ! -r "$EVE_FILE" ]]; then
    sudo -v
    READ_EVE=(sudo jq)
else
    READ_EVE=(jq)
fi

{
    printf 'Relevé IDS ITS — %s UTC\n\n' "$(date -u +'%Y-%m-%d %H:%M:%S')"

    printf 'Services (actif / démarrage automatique)\n'
    for service in suricata evebox; do
        printf '%s: %s / %s\n' "$service" \
            "$(systemctl is-active "$service" 2>/dev/null || true)" \
            "$(systemctl is-enabled "$service" 2>/dev/null || true)"
    done

    printf '\nSuricata : CPU, RAM et durée\n'
    pid="$(systemctl show -p MainPID --value suricata 2>/dev/null || true)"
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]]; then
        ps -p "$pid" -o pid,%cpu,%mem,rss,etime,cmd
    else
        printf 'Aucun PID Suricata actif trouvé.\n'
    fi

    printf '\nEspace disque\n'
    df -h /var/log/suricata
    du -sh /var/log/suricata

    printf '\nDernier événement de statistiques de capture\n'
    "${READ_EVE[@]}" -Rrc '
        fromjson?
        | select(.event_type == "stats")
        | {timestamp,
           packets: .stats.capture.kernel_packets,
           drops: .stats.capture.kernel_drops,
           errors: .stats.capture.errors}
    ' "$EVE_FILE" | tail -n 1

    printf '\nAlertes par date et signature (historique présent dans eve.json)\n'
    "${READ_EVE[@]}" -Rr '
        fromjson?
        | select(.event_type == "alert")
        | [.timestamp[0:10], .alert.signature_id] | @tsv
    ' "$EVE_FILE" | sort | uniq -c | sort -k2,2 -k1,1nr
} | tee -- "$REPORT"

printf '\nPreuve enregistrée : %s\n' "$REPORT"
