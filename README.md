# ITS SOC

Projet de supervision réseau avec Suricata, EveBox, Wazuh, Slack et triage ML en mode shadow.

| Dossier | Contenu |
| --- | --- |
| [suricata](suricata/) | Règles locales IDS et IPS, contrôles de santé et collecte de preuves |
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
