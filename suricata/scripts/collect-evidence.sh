#!/usr/bin/env bash
set -Eeuo pipefail

# Usage sur Ubuntu : bash collect-evidence.sh YYYY-MM-DD IP_SOURCE
# Ne modifie ni Suricata ni les logs ; écrit seulement dans evidence/.
if [[ $# -ne 2 || ! "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ || ! "$2" =~ ^[0-9A-Fa-f:.]+$ ]]; then
    printf 'Usage: %s YYYY-MM-DD IP_SOURCE\n' "$0" >&2
    exit 2
fi

day="$1"
source_ip="$2"
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
eve_file='/var/log/suricata/eve.json'
evidence_dir="${project_dir}/evidence"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
jsonl="${evidence_dir}/local-alerts-${day}-${stamp}.jsonl"
summary="${evidence_dir}/local-alerts-${day}-${stamp}.tsv"

if [[ ! -r "$eve_file" ]]; then
    sudo -v
    reader=(sudo jq)
else
    reader=(jq)
fi
mkdir -p -- "$evidence_dir"

"${reader[@]}" -Rrc --arg day "$day" --arg src "$source_ip" '
  fromjson?
  | select(.event_type=="alert"
    and (.timestamp | startswith($day))
    and .src_ip==$src
    and (.alert.signature_id >= 1000001 and .alert.signature_id <= 1000008))
  | {timestamp,flow_id,src_ip,src_port,dest_ip,dest_port,proto,
     sid:.alert.signature_id,signature:.alert.signature,
     severity:.alert.severity,action:.alert.action}
' "$eve_file" > "$jsonl"

{
    printf 'count\tsid\tsignature\n'
    jq -r '[.sid,.signature] | @tsv' "$jsonl" | sort | uniq -c | awk '{count=$1; $1=""; sub(/^[[:space:]]+/,""); print count "\t" $0}'
} > "$summary"

printf 'Événements : %s\nRésumé : %s\nNombre de lignes : ' "$jsonl" "$summary"
wc -l < "$jsonl"
