# Triage : distinguer bruit, test et incident

## Cas connu : STUN/Tailscale

Les SIDs communautaires `2016149` et `2016150` correspondent à des échanges STUN. Sur Ubuntu, `tailscaled` a été observé à l'écoute du port UDP `41641` ; la signature DERP `2071656` apparaît aussi. Il s'agit vraisemblablement de connectivité distante attendue. Conserver les événements bruts et noter ce contexte dans le rapport. **Ne pas désactiver toutes les règles INFO ni classer toute destination Internet comme sûre.**

## Cas à qualifier : SSDP `2019102`

Cette signature a indiqué « Possible SSDP Amplification Scan » avec `192.0.2.160` comme source et `192.0.2.1` comme destination. Le nom seul ne permet pas de conclure. Sur Ubuntu :

```bash
sudo jq -c '
  select(.event_type=="alert" and .alert.signature_id==2019102)
  | {timestamp,flow_id,src_ip,src_port,dest_ip,dest_port,proto,
     signature:.alert.signature,category:.alert.category,
     severity:.alert.severity,action:.alert.action}
' /var/log/suricata/eve.json | tail -n 5
```

Pour un `flow_id` choisi dans ce résultat, rechercher les événements liés :

```bash
FLOW_ID=REMPLACER_PAR_LE_FLOW_ID
sudo jq -c --argjson id "$FLOW_ID" '
  select(.flow_id==$id)
  | {timestamp,event_type,src_ip,src_port,dest_ip,dest_port,proto,
     alert:.alert.signature,flow,http,dns}
' /var/log/suricata/eve.json
```

En présence de journaux tournés, chercher aussi dans les fichiers conservés selon la politique de rotation. Relever la fréquence, le protocole/port, l'heure, la relation avec un service légitime et la qualité de la capture. Ne pas lancer de contre-scan sur la passerelle.

## Fiche de décision

Pour chaque cas, écrire : `SID`, plage UTC, source/destination, nombre d'événements, `flow_id`, contexte système connu, hypothèses alternatives, conclusion (`attendu`, `suspect à investiguer` ou `indéterminé`), personne ayant validé et action décidée. Une conclusion « attendu » n'efface pas l'événement. Si l'information manque, conserver `indéterminé` et demander à l'équipe réseau de confirmer le rôle du service.

## Tuning progressif

Mesurer d'abord les volumes par SID, puis cibler précisément une source, une destination ou un cas de test. Avant toute modification active : sauvegarder la règle, expliquer le changement, valider avec `sudo suricata -T -c /etc/suricata/suricata.yaml`, redémarrer/recharger selon la procédure ITS, refaire le test positif **et** un test normal. Ne pas transformer le nom d'une règle en verdict automatique.
