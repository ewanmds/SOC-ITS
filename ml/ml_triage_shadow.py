#!/usr/bin/env python3
"""Service temps réel de triage ML des alertes Suricata en mode shadow (keep_alert=True).

Chaîne :
  Suricata (eve.json) -> ml_triage_shadow.py -> modele_rf_v1_1.joblib -> eve_ml_shadow.json -> Wazuh

Principes d'ingénierie garantis :
  1. Parité exacte des 16 variables v1_1 avec ParserV1 / prepare_dataset_v1_clean.py.
  2. Corrélation temps réel par flow_id (associe les événements 'alert' à l'événement 'flow' de clôture)
     avec purge automatique par TTL pour maîtriser la mémoire RAM.
  3. Sécurité fail-open :
     - Flux ICMP ou états hors périmètre -> ml_status='out_of_scope', keep_alert=True.
     - Signatures critiques applicatives (SQLi, Exploit, Malware...) -> policy_bypass=True, keep_alert=True.
     - Mode shadow : keep_alert vaut TOUJOURS True (aucune alerte n'est supprimée).
  4. Supporte 3 modes : temps réel (tail -F avec gestion logrotate), --replay (test sur un eve.json)
     et --self-test (vérification immédiate après installation sur la VM d'Ewan).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd


# ==================== VOCABULAIRE & FEATURES V1.1 (PARITÉ EXACTE) ====================

STATES = ("new", "established", "closed")
PROTO_MAP = {"TCP": 6, "UDP": 17}

BASE_FEATURES = [
    "duration_s",
    "pkts_toserver",
    "pkts_toclient",
    "bytes_toserver",
    "bytes_toclient",
    "response_packet_share",
    "response_byte_share",
    "protocol_number",
]

EXTENDED_FEATURES = BASE_FEATURES + [
    "bytes_per_packet_toserver",
    "bytes_per_packet_toclient",
    "packets_per_second",
    "bytes_per_second",
    "no_response",
    "flow_state_new",
    "flow_state_established",
    "flow_state_closed",
]

# Mots-clés de signatures applicatives critiques jamais filtrées (bypass de sécurité)
# Justification : une injection SQL ou un exploit applicatif se situe dans le payload
# et peut présenter des métadonnées de flux identiques à du trafic HTTP normal.
CRITICAL_BYPASS_KEYWORDS = (
    "sql injection",
    "sqli",
    "exploit",
    "shellcode",
    "malware",
    "trojan",
    "ransomware",
    "command injection",
    "rce",
    "backdoor",
    "telnet",
    "environment file",
    "database port",
)


def parse_utc_timestamp(value: Any) -> datetime | None:
    """Parse un horodatage ISO 8601 Suricata (ex. +0000, +0700, Z) en UTC."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def safe_ratio(num: float, den: float) -> float:
    return float(num) / float(den) if den else 0.0


def extract_v1_1_features(flow_event: dict[str, Any]) -> tuple[dict[str, float] | None, str, str]:
    """Calcule les 16 variables v1_1 à la clôture d'un événement 'flow' Suricata.

    Retourne (features_dict | None, ml_status, ml_reason) avec le même contrat
    que prepare_flows_for_inference() dans prepare_dataset_v1_clean.py.
    """
    proto = str(flow_event.get("proto") or "").strip().upper()
    if proto not in PROTO_MAP:
        return None, "out_of_scope", f"unsupported_protocol:{proto or 'empty'}"

    flow = flow_event.get("flow")
    if not isinstance(flow, dict):
        return None, "invalid_input", "missing_flow_object"

    flow_state = str(flow.get("state") or "").strip().lower()
    if flow_state not in STATES:
        return None, "out_of_scope", f"unsupported_flow_state:{flow_state or 'empty'}"

    start_dt = parse_utc_timestamp(flow.get("start"))
    end_dt = parse_utc_timestamp(flow.get("end"))
    if start_dt is None or end_dt is None:
        return None, "invalid_input", "invalid_flow_timestamps"

    delta_us = round((end_dt - start_dt).total_seconds() * 1_000_000)
    if delta_us < 0:
        return None, "invalid_input", "negative_duration"
    duration_s = delta_us / 1_000_000.0

    try:
        pkts_srv = int(flow["pkts_toserver"])
        pkts_cli = int(flow["pkts_toclient"])
        bytes_srv = int(flow["bytes_toserver"])
        bytes_cli = int(flow["bytes_toclient"])
    except (KeyError, TypeError, ValueError):
        return None, "invalid_input", "invalid_packet_or_byte_counters"

    if min(pkts_srv, pkts_cli, bytes_srv, bytes_cli) < 0:
        return None, "invalid_input", "negative_counters"

    pkts_total = pkts_srv + pkts_cli
    bytes_total = bytes_srv + bytes_cli
    den_dur = max(duration_s, 1e-6)

    features = {
        "duration_s": duration_s,
        "pkts_toserver": pkts_srv,
        "pkts_toclient": pkts_cli,
        "bytes_toserver": bytes_srv,
        "bytes_toclient": bytes_cli,
        "response_packet_share": safe_ratio(pkts_cli, pkts_total),
        "response_byte_share": safe_ratio(bytes_cli, bytes_total),
        "protocol_number": PROTO_MAP[proto],
        "bytes_per_packet_toserver": safe_ratio(bytes_srv, pkts_srv),
        "bytes_per_packet_toclient": safe_ratio(bytes_cli, pkts_cli),
        "packets_per_second": pkts_total / den_dur,
        "bytes_per_second": bytes_total / den_dur,
        "no_response": 1 if pkts_cli == 0 else 0,
        "flow_state_new": 1 if flow_state == "new" else 0,
        "flow_state_established": 1 if flow_state == "established" else 0,
        "flow_state_closed": 1 if flow_state == "closed" else 0,
    }

    if not all(np.isfinite(list(features.values()))):
        return None, "invalid_input", "non_finite_feature"

    return features, "ready", ""


CRITICAL_BYPASS_RE = re.compile(
    r"\b(?:sql\s+injection|sqli|exploit|shellcode|malware|trojan|ransomware|command\s+injection|rce|backdoor|telnet|environment\s+file|database\s+port)\b",
    re.IGNORECASE,
)


def has_critical_bypass(signatures: list[str], categories: list[str]) -> bool:
    """Vérifie par mots entiers si une signature/catégorie relève du bypass applicatif critique."""
    blob = " ".join(signatures + categories)
    return bool(CRITICAL_BYPASS_RE.search(blob))


class ShadowTriageEngine:
    """Corrélateur temps réel alert + flow -> scoring Random Forest -> JSON Wazuh."""

    def __init__(
        self,
        model_path: Path,
        alert_ttl_s: float = 900.0,
        max_pending_flows: int = 200_000,
        threshold_override: float | None = None,
    ) -> None:
        self.model_path = model_path
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.feature_cols: list[str] = list(bundle["feature_cols"])
        self.threshold: float = (
            float(threshold_override) if threshold_override is not None else float(bundle["threshold"])
        )
        self.model_version: str = f"rf_{bundle.get('version', 'v1_1')}_{bundle.get('class_weight', 'balanced')}"
        self.alert_ttl_s = alert_ttl_s
        self.max_pending_flows = max_pending_flows

        # Dictionnaire LRU par flow_id : {flow_id: {"last_seen": float, "count": int, ...}}
        self.pending_alerts: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.stats = {
            "alerts_seen": 0,
            "flows_alerted_scored": 0,
            "benign_fp_candidate": 0,
            "attack_confirmed": 0,
            "out_of_scope": 0,
            "policy_bypass": 0,
            "invalid_input": 0,
            "malformed_json": 0,
            "expired_orphan_alerts": 0,
        }

    def _purge_expired(self, now_mono: float) -> None:
        while self.pending_alerts:
            oldest_key, oldest_val = next(iter(self.pending_alerts.items()))
            if (now_mono - oldest_val["last_seen"]) > self.alert_ttl_s or len(self.pending_alerts) > self.max_pending_flows:
                self.pending_alerts.popitem(last=False)
                self.stats["expired_orphan_alerts"] += 1
            else:
                break

    def register_alert(self, event: dict[str, Any]) -> None:
        fid = event.get("flow_id")
        if fid is None:
            return
        key = str(fid)
        now_mono = time.monotonic()
        self.stats["alerts_seen"] += 1

        alert_obj = event.get("alert") if isinstance(event.get("alert"), dict) else {}
        sig = str(alert_obj.get("signature") or "unknown_signature")
        cat = str(alert_obj.get("category") or "")
        sid = alert_obj.get("signature_id")
        sev = alert_obj.get("severity")

        entry = self.pending_alerts.get(key)
        if entry is None:
            entry = {
                "last_seen": now_mono,
                "count": 0,
                "signatures": [],
                "categories": [],
                "signature_ids": [],
                "min_severity": sev if isinstance(sev, int) else None,
                "primary_signature": sig,
                "primary_category": cat or "Unclassified",
                "primary_signature_id": sid if isinstance(sid, int) else None,
            }
            self.pending_alerts[key] = entry
        else:
            self.pending_alerts.move_to_end(key)
            entry["last_seen"] = now_mono

        entry["count"] += 1
        if sig not in entry["signatures"] and len(entry["signatures"]) < 10:
            entry["signatures"].append(sig)
        if cat and cat not in entry["categories"] and len(entry["categories"]) < 10:
            entry["categories"].append(cat)
        if sid is not None and sid not in entry["signature_ids"] and len(entry["signature_ids"]) < 10:
            entry["signature_ids"].append(sid)
        if isinstance(sev, int):
            if entry["min_severity"] is None or sev < entry["min_severity"]:
                entry["min_severity"] = sev
                entry["primary_signature"] = sig
                entry["primary_category"] = cat or "Unclassified"
                entry["primary_signature_id"] = sid if isinstance(sid, int) else None

        if len(self.pending_alerts) % 2000 == 0:
            self._purge_expired(now_mono)

    def process_flow(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Si le flux clôturé a reçu au moins une alerte, retourne le document JSON enrichi pour Wazuh."""
        fid = event.get("flow_id")
        if fid is None:
            return None
        key = str(fid)
        alert_info = self.pending_alerts.pop(key, None)
        if alert_info is None:
            return None

        self.stats["flows_alerted_scored"] += 1
        feats, ml_status, ml_reason = extract_v1_1_features(event)
        bypass = has_critical_bypass(alert_info["signatures"], alert_info["categories"])

        ml_score: float | None = None
        ml_pred: int | None = None

        if ml_status == "ready" and feats is not None:
            row_df = pd.DataFrame([[feats[c] for c in self.feature_cols]], columns=self.feature_cols)
            ml_score = float(self.model.predict_proba(row_df)[0, 1])
            ml_pred = int(ml_score >= self.threshold)

        # Détermination du verdict mutuellement exclusif pour les règles Wazuh (100500-100504)
        if bypass:
            verdict = "policy_bypass"
            self.stats["policy_bypass"] += 1
        elif ml_status == "out_of_scope":
            verdict = "out_of_scope"
            self.stats["out_of_scope"] += 1
        elif ml_status != "ready":
            verdict = "invalid_input"
            self.stats["invalid_input"] += 1
        elif ml_pred == 1:
            verdict = "attack_confirmed"
            self.stats["attack_confirmed"] += 1
        else:
            verdict = "benign_fp_candidate"
            self.stats["benign_fp_candidate"] += 1

        # Résumé comportemental léger du flux pour l'explicabilité SOC dans Wazuh
        flow_raw = event.get("flow") if isinstance(event.get("flow"), dict) else {}
        t_start = parse_utc_timestamp(flow_raw.get("start"))
        t_end = parse_utc_timestamp(flow_raw.get("end"))
        dur_s = round(max((t_end - t_start).total_seconds(), 0.0), 6) if (t_start and t_end) else 0.0
        flow_summary: dict[str, Any] = {
            "duration_s": round(feats["duration_s"], 6) if feats is not None else dur_s,
            "pkts_toserver": int(flow_raw.get("pkts_toserver") or 0),
            "pkts_toclient": int(flow_raw.get("pkts_toclient") or 0),
            "bytes_toserver": int(flow_raw.get("bytes_toserver") or 0),
            "bytes_toclient": int(flow_raw.get("bytes_toclient") or 0),
            "flow_state": str(flow_raw.get("state") or "unknown").lower(),
        }

        ml_block: dict[str, Any] = {
            "model_version": self.model_version,
            "ml_status": ml_status,
            "ml_threshold": round(self.threshold, 6),
            "ml_verdict": verdict,
            "policy_bypass": bypass,
            "shadow_mode": True,
            "keep_alert": True,
        }
        if ml_reason:
            ml_block["ml_reason"] = ml_reason
        if ml_score is not None:
            ml_block["ml_score"] = round(ml_score, 6)
        if ml_pred is not None:
            ml_block["ml_pred"] = ml_pred

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        doc: dict[str, Any] = {
            "timestamp": str(event.get("timestamp") or now_iso),
            "event_type": "ml_triage",
            "flow_id": key,
            "src_ip": str(event.get("src_ip") or ""),
            "dest_ip": str(event.get("dest_ip") or ""),
            "proto": str(event.get("proto") or "").upper(),
            "app_proto": str(event.get("app_proto") or "unknown"),
            "alert_count": alert_info["count"],
            "alert_signature": alert_info["primary_signature"],
            "alert_category": alert_info["primary_category"],
            "alert_signatures": alert_info["signatures"],
            "alert_categories": alert_info["categories"],
            "alert_signature_ids": alert_info["signature_ids"],
            "flow_summary": flow_summary,
            "ml_triage": ml_block,
        }

        # Typage strict OpenSearch : ports uniquement s'ils sont des entiers valides (jamais "" sur ICMP)
        src_port = event.get("src_port")
        if isinstance(src_port, int) and not isinstance(src_port, bool):
            doc["src_port"] = src_port
        dest_port = event.get("dest_port")
        if isinstance(dest_port, int) and not isinstance(dest_port, bool):
            doc["dest_port"] = dest_port
        if isinstance(alert_info["primary_signature_id"], int):
            doc["alert_signature_id"] = alert_info["primary_signature_id"]
        if isinstance(alert_info["min_severity"], int):
            doc["alert_min_severity"] = alert_info["min_severity"]

        return doc

    def handle_line(self, raw_line: str) -> dict[str, Any] | None:
        line = raw_line.strip()
        if not line:
            return None
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            self.stats["malformed_json"] += 1
            return None
        if not isinstance(event, dict):
            return None

        etype = event.get("event_type")
        if etype == "alert":
            self.register_alert(event)
            return None
        if etype == "flow":
            return self.process_flow(event)
        return None


def ensure_readable_output(path: Path) -> None:
    """Crée le dossier parent et assure des droits lisibles (0644) pour wazuh-agent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def run_replay(engine: ShadowTriageEngine, eve_path: Path, output_path: Path) -> int:
    ensure_readable_output(output_path)
    t0 = time.perf_counter()
    written = 0
    with eve_path.open("r", encoding="utf-8-sig", errors="replace") as fin, output_path.open(
        "w", encoding="utf-8"
    ) as fout:
        for line in fin:
            result = engine.handle_line(line)
            if result is not None:
                fout.write(json.dumps(result, ensure_ascii=False) + "\n")
                written += 1
    dt = time.perf_counter() - t0
    print(f"[REPLAY TERMINÉ] {eve_path} -> {output_path} en {dt:.2f} s ({written:,} flux alertés enrichis)")
    print("[STATS]", json.dumps(engine.stats, indent=2, ensure_ascii=False))
    return 0


def run_tail(
    engine: ShadowTriageEngine,
    eve_path: Path,
    output_path: Path,
    from_start: bool = False,
    poll_interval: float = 0.2,
    stats_interval: float = 60.0,
) -> int:
    """Suit eve.json en continu comme 'tail -F' (gère création tardive, rotation logrotate et troncature)."""
    ensure_readable_output(output_path)
    stop = False

    def _handle_signal(signum, _frame):
        nonlocal stop
        print(f"[INFO] Signal {signum} reçu, arrêt propre...", file=sys.stderr, flush=True)
        stop = True

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    print(
        f"[START] Mode Shadow actif | modèle={engine.model_version} | seuil={engine.threshold:.6f} "
        f"| entrée={eve_path} -> sortie={output_path}",
        flush=True,
    )

    last_stats = time.monotonic()
    fin = None
    cur_inode = None
    first_open = True

    try:
        with output_path.open("a", encoding="utf-8") as fout:
            while not stop:
                if fin is None:
                    if not eve_path.exists():
                        time.sleep(poll_interval)
                        continue
                    fin = eve_path.open("r", encoding="utf-8-sig", errors="replace")
                    st = os.fstat(fin.fileno())
                    cur_inode = st.st_ino
                    if first_open and not from_start:
                        fin.seek(0, os.SEEK_END)
                    first_open = False

                line = fin.readline()
                if line:
                    result = engine.handle_line(line)
                    if result is not None:
                        fout.write(json.dumps(result, ensure_ascii=False) + "\n")
                        fout.flush()
                else:
                    # Vérifier rotation de fichier (inode changé) ou troncature (logrotate copytruncate)
                    try:
                        st_path = os.stat(eve_path)
                        if st_path.st_ino != cur_inode or st_path.st_size < fin.tell():
                            print("[INFO] Rotation ou troncature de eve.json détectée, réouverture...", flush=True)
                            fin.close()
                            fin = None
                            cur_inode = None
                            continue
                    except FileNotFoundError:
                        fin.close()
                        fin = None
                        cur_inode = None
                        continue

                    now = time.monotonic()
                    if (now - last_stats) >= stats_interval:
                        engine._purge_expired(now)
                        print(
                            f"[HEARTBEAT] pending_flows={len(engine.pending_alerts)} | stats={json.dumps(engine.stats)}",
                            flush=True,
                        )
                        last_stats = now
                    time.sleep(poll_interval)
    finally:
        if fin is not None:
            fin.close()

    print("[STOP] Arrêt propre terminé. Stats finales :", json.dumps(engine.stats), flush=True)
    return 0


def run_self_test(engine: ShadowTriageEngine) -> int:
    """Test autonome vérifiant chargement du modèle, TCP, ICMP out_of_scope et bypass SQLi."""
    print(f"[SELF-TEST] Modèle={engine.model_version} | Features={len(engine.feature_cols)} | Seuil={engine.threshold:.6f}")

    synthetic_events = [
        # 1) Flux TCP normal alerté -> ml_status=ready
        {"event_type": "alert", "flow_id": 1001, "alert": {"signature": "ET INFO HTTP Test", "category": "Misc", "signature_id": 1, "severity": 3}},
        {"event_type": "flow", "flow_id": 1001, "timestamp": "2026-12-15T10:00:05.000000+0000",
         "src_ip": "192.0.2.10", "src_port": 51234, "dest_ip": "192.0.2.20", "dest_port": 80, "proto": "TCP", "app_proto": "http",
         "flow": {"start": "2026-12-15T10:00:00.000000+0000", "end": "2026-12-15T10:00:01.200000+0000", "state": "closed",
                  "pkts_toserver": 10, "pkts_toclient": 12, "bytes_toserver": 1600, "bytes_toclient": 9800}},
        # 2) Flux ICMP alerté -> ml_status=out_of_scope, keep_alert=True
        {"event_type": "alert", "flow_id": 1002, "alert": {"signature": "GPL ICMP Ping", "category": "Misc", "signature_id": 2, "severity": 3}},
        {"event_type": "flow", "flow_id": 1002, "timestamp": "2026-12-15T10:00:06.000000+0000",
         "src_ip": "192.0.2.10", "dest_ip": "192.0.2.20", "proto": "ICMP",
         "flow": {"start": "2026-12-15T10:00:05.000000+0000", "end": "2026-12-15T10:00:05.001000+0000", "state": "new",
                  "pkts_toserver": 1, "pkts_toclient": 1, "bytes_toserver": 84, "bytes_toclient": 84}},
        # 3) Flux TCP SQL Injection -> policy_bypass=True, keep_alert=True
        {"event_type": "alert", "flow_id": 1003, "alert": {"signature": "ET WEB_SPECIFIC_APPS Possible SQL Injection", "category": "Web Application Attack", "signature_id": 3, "severity": 1}},
        {"event_type": "flow", "flow_id": 1003, "timestamp": "2026-12-15T10:00:07.000000+0000",
         "src_ip": "192.0.2.55", "src_port": 44123, "dest_ip": "192.0.2.20", "dest_port": 80, "proto": "TCP", "app_proto": "http",
         "flow": {"start": "2026-12-15T10:00:06.000000+0000", "end": "2026-12-15T10:00:06.350000+0000", "state": "closed",
                  "pkts_toserver": 8, "pkts_toclient": 7, "bytes_toserver": 1350, "bytes_toclient": 4100}},
        # 4) Régression non-bypass : "from one source" ne doit PAS déclencher le mot-clé "rce"
        {"event_type": "alert", "flow_id": 1004, "alert": {"signature": "ITS IDS - Burst of TCP SYN packets from one source", "category": "Attempted Denial of Service", "signature_id": 1098203, "severity": 2}},
        {"event_type": "flow", "flow_id": 1004, "timestamp": "2026-12-15T10:00:08.000000+0000",
         "src_ip": "192.0.2.51", "src_port": 50532, "dest_ip": "192.0.2.160", "dest_port": 8080, "proto": "TCP", "app_proto": "http",
         "flow": {"start": "2026-12-15T10:00:07.900000+0000", "end": "2026-12-15T10:00:07.950000+0000", "state": "closed",
                  "pkts_toserver": 6, "pkts_toclient": 4, "bytes_toserver": 412, "bytes_toclient": 328}},
        # 5) Politique critique ITS : Telnet (port 23) -> policy_bypass=True malgré profil TCP court
        {"event_type": "alert", "flow_id": 1005, "alert": {"signature": "ITS IDS - Telnet connection attempt [DETECTED]", "category": "", "signature_id": 1098208, "severity": 1}},
        {"event_type": "flow", "flow_id": 1005, "timestamp": "2026-12-16T05:33:30.000000+0000",
         "src_ip": "192.0.2.239", "src_port": 64376, "dest_ip": "192.0.2.160", "dest_port": 23, "proto": "TCP", "app_proto": "unknown",
         "flow": {"start": "2026-12-16T05:33:27.958000+0000", "end": "2026-12-16T05:33:30.000000+0000", "state": "closed",
                  "pkts_toserver": 5, "pkts_toclient": 5, "bytes_toserver": 330, "bytes_toclient": 270}},
    ]

    outputs = []
    for ev in synthetic_events:
        res = engine.handle_line(json.dumps(ev))
        if res is not None:
            outputs.append(res)
            print(json.dumps(res, ensure_ascii=False))

    assert len(outputs) == 5, f"5 sorties attendues, obtenu {len(outputs)}"
    assert isinstance(outputs[0]["flow_id"], str) and "flow_summary" in outputs[0]
    assert outputs[0]["alert_signature"] == "ET INFO HTTP Test"
    assert outputs[0]["ml_triage"]["ml_status"] == "ready" and outputs[0]["ml_triage"]["keep_alert"] is True
    assert "src_port" not in outputs[1] and "dest_port" not in outputs[1]
    assert outputs[1]["ml_triage"]["ml_verdict"] == "out_of_scope" and outputs[1]["ml_triage"]["keep_alert"] is True
    assert outputs[2]["ml_triage"]["ml_verdict"] == "policy_bypass" and outputs[2]["ml_triage"]["keep_alert"] is True
    assert outputs[3]["ml_triage"]["policy_bypass"] is False
    assert outputs[4]["ml_triage"]["ml_verdict"] == "policy_bypass" and outputs[4]["ml_triage"]["keep_alert"] is True
    print("[OK] Self-test 100 % réussi : parité v1_1, OpenSearch/Wazuh, fail-open ICMP, bypass SQLi/Telnet et non-régression 'source' validés.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Service de triage ML Suricata -> Wazuh (mode shadow).")
    parser.add_argument("--model", type=Path, required=True, help="Chemin vers modele_rf_v1_1.joblib")
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"), help="Fichier eve.json Suricata")
    parser.add_argument("--output", type=Path, default=Path("/var/log/suricata/eve_ml_shadow.json"), help="Fichier JSON enrichi pour Wazuh")
    parser.add_argument("--replay", action="store_true", help="Rejouer eve.json du début à la fin puis quitter")
    parser.add_argument("--from-start", action="store_true", help="En mode continu, lire depuis le début au démarrage")
    parser.add_argument("--self-test", action="store_true", help="Exécuter un test unitaire rapide du modèle et du routage")
    parser.add_argument("--ttl", type=float, default=900.0, help="Durée de rétention des alertes en attente de flow (secondes)")
    parser.add_argument("--threshold", type=float, default=None, help="Surcharger le seuil du bundle (optionnel)")
    args = parser.parse_args()

    engine = ShadowTriageEngine(
        model_path=args.model,
        alert_ttl_s=args.ttl,
        threshold_override=args.threshold,
    )

    if args.self_test:
        return run_self_test(engine)
    if args.replay:
        return run_replay(engine, args.eve, args.output)
    return run_tail(engine, args.eve, args.output, from_start=args.from_start)


if __name__ == "__main__":
    raise SystemExit(main())
