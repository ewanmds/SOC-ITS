# ITS SOC

Projet de supervision réseau avec Suricata, EveBox, Wazuh, Slack et triage ML en mode shadow.

| Dossier | Contenu |
| --- | --- |
| [suricata](suricata/) | Règles locales IDS et IPS, contrôles de santé et collecte de preuves |
| [evebox](evebox/) | Configuration du visualiseur EVE |
| [deploy](deploy/) | Unit?s systemd, rotation des journaux et supervision Slack |
| [wazuh](wazuh/) | Règles locales et intégration Slack personnalisée |
| [ml](ml/) | Triage des événements EVE, serveur HTTP et dashboard |

## Ouvrir le dashboard

Ouvrir `ml/dashboard_ml_shadow.html` depuis le disque pour lancer la démonstration intégrée. Pour consulter un journal enrichi sur une machine de développement, démarrer le serveur sur la boucle locale.

```sh
cd ml
python serveur_dashboard_ml.py --host 127.0.0.1 --file /chemin/vers/eve_ml_shadow.json
```

L’interface est disponible sur http://127.0.0.1:8088. Les liens vers EveBox utilisent une adresse d’exemple à adapter. Le triage ML nécessite un modèle compatible fourni séparément et les dépendances de `ml/requirements.txt`. Utiliser uniquement un fichier Joblib provenant d’une source de confiance.

## Déploiement

Suricata génère les événements EVE. EveBox permet de les examiner et Wazuh applique les règles de sélection avant les notifications Slack. Le score ML aide à prioriser l’analyse. Le verdict IPS est établi séparément par Suricata inline.

Adapter les chemins et les adresses au site, puis valider les règles avec `suricata -T` et `wazuh-analysisd -t` avant tout chargement. Configurer les destinations Slack localement dans `/etc/its-soc/`. Les journaux, identifiants, webhooks, données de capture et modèles entraînés sont conservés hors du dépôt.


Les fichiers proviennent des configurations du labo Ubuntu. Les adresses d?exemple doivent ?tre remplac?es avant un d?ploiement. Importer les ?l?ments de `wazuh/ossec.excerpts.xml` dans les sections existantes de Wazuh. Les fichiers de destination Slack sont ? cr?er localement. Les logs, certificats et ?tats des services restent sur le serveur.

Versions relev?es sur Ubuntu

- Suricata 7.0.3 et suricata-update 1.3.0
- EveBox 0.30.0
- Wazuh Manager, Indexer et Dashboard 4.14.9

Le bundle ML a ?t? copi? depuis `/opt/ml-triage`. Son empreinte SHA-256 est fournie avec le fichier. Les r?gles communautaires Suricata sont fournies par le paquet ou t?l?charg?es via suricata-update.
