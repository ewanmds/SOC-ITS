# ITS SOC

A network security monitoring lab built with Suricata, EveBox, Wazuh, Slack, and machine learning in shadow mode.

## [ITS SOC Knowledge Transfer Guide](docs/ITS-SOC-Knowledge-Transfer.pdf)

**[Open the 13-page PDF](docs/ITS-SOC-Knowledge-Transfer.pdf)** · [Download the guide](https://raw.githubusercontent.com/ewanmds/SOC-ITS/main/docs/ITS-SOC-Knowledge-Transfer.pdf)

Start here to operate the lab. Pages 3–4 cover port mirroring and adding `ens224` to Suricata while keeping `ens192` for management.

<a href="docs/ITS-SOC-Knowledge-Transfer.pdf"><img src="docs/knowledge-transfer-preview.png" width="320" alt="Open the ITS SOC operator guide — first page and table of contents"></a>

## Repository contents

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
