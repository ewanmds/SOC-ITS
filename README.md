# ITS SOC

A network security monitoring lab built with Suricata, EveBox, Wazuh, Slack, and machine learning in shadow mode.

| Directory | Contents |
| --- | --- |
| [suricata](suricata/) | IDS and IPS rules, sensor configuration, health checks, and evidence collection scripts |
| [evebox](evebox/) | EveBox configuration for viewing Suricata EVE events |
| [wazuh](wazuh/) | Local rules, decoders, EVE log collection settings, and custom Slack integration |
| [ml](ml/) | EVE event triage, trained Random Forest model, HTTP server, and dashboard |
| [deploy](deploy/) | systemd units and timers, log rotation, and notification scripts |

## How it works

Suricata writes security events to EVE JSON. Analysts investigate them in EveBox, while Wazuh applies local rules and sends selected alerts to Slack. The ML score helps prioritize flows for review. The inline Suricata sensor records whether traffic was blocked.

## Deployment

Replace the example addresses and adapt file paths to your environment. Merge the entries in `wazuh/ossec.excerpts.xml` into the existing Wazuh configuration. Validate the rules with `suricata -T` and `wazuh-analysisd -t` before loading them.

Configure Slack destinations locally in `/etc/its-soc/`. Webhook URLs, credentials, certificates, packet captures, logs, and service state are kept outside the repository.

The repository includes the model bundle from `/opt/ml-triage` and its SHA-256 checksum. Suricata community rules are supplied by the package or downloaded with `suricata-update`.

## Versions used in the Ubuntu lab

- Suricata 7.0.3 and suricata-update 1.3.0
- EveBox 0.30.0
- Wazuh Manager, Indexer, and Dashboard 4.14.9
