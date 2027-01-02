# SIEM products

A SIEM collects the logs of a whole company, looks for attacks in them and keeps
them for audits. The firewall writes its log the way the common products expect
it, so they know at once what is a source address, a policy or a blocked attack.
Choose the format of the log server:

| Product | Format | Written as |
| --- | --- | --- |
| Splunk | `splunk` | Fields of the Common Information Model (CIM) |
| Microsoft Sentinel, ArcSight | `cef` | Common Event Format, version 0 |
| Elastic Security, Elasticsearch | `ecs` | JSON, Elastic Common Schema 9.2 |
| IBM QRadar | `leef` | Log Event Extended Format 1.0 |
| Amazon Security Lake, and others that read OCSF | `ocsf` | JSON, Open Cybersecurity Schema Framework 1.1 |
| Anything else | `text` | Syslog with fields such as `policy=guest-web` |

=== "Web interface"

    1. **Alerts and automation › Telemetry**: choose **Add log server**.
    2. Give the address of your product or of its collector, and choose the product under **Written for**.
    3. Under **What to send**, add **connection** if you also want an entry with the traffic of every connection. **Save to draft**, then commit.

    ![A log server for Splunk](images/gui/siem/telemetry+splunk.png)

=== "Command line"

    ```
    fw# set telemetry log-server splunk host splunk.example.com port 6514 protocol tls format splunk
    fw# set telemetry log-server splunk kind policy kind ips kind threat kind malware kind web kind system kind audit kind connection
    fw# commit
    fw> show telemetry
    ```

`show telemetry` tells whether the entries arrive. Use `tls` when the way to the
collector is not entirely yours. If the collector made its own certificate, put it in
`certificate`.

## Splunk

1. Copy the folder [`integrations/splunk/kvguard`](https://github.com/azrtydxb/Kuvryn-Guard/tree/main/integrations/splunk/kvguard)
   to `etc/apps` on your search heads, indexers and heavy forwarders, and restart Splunk. This add-on tags the
   entries for the data models Network Traffic, Intrusion Detection, Authentication and Change.
2. Receive the entries with the source type `ngfw`. For a small installation, a TCP or TLS
   input of Splunk is enough. Splunk advises against that in production: let rsyslog or
   syslog-ng write the entries to a file, and a forwarder read it.
3. Search for `sourcetype=ngfw action=blocked`, or `tag=network tag=communicate`.

In entries about traffic, `bytes_out` is what the side that began the connection sent, and
`bytes_in` what it received. An entry of the kind `connection` has the action `teardown`, so
counting allowed connections does not count them twice.

## Microsoft Sentinel

Sentinel gets CEF through a Linux machine with the Azure Monitor Agent.

1. In Sentinel, install **Common Event Format** from the Content hub, and open the connector **Common Event Format (CEF) via AMA**.
2. Make a data collection rule for your Linux machine. The firewall uses the facility `LOG_LOCAL0`. Choose the level `LOG_INFO` for it, or higher to leave out allowed connections.
3. Run the command that the page shows on the Linux machine. It then listens on port 514.
4. Add it to the firewall:

=== "Web interface"

    **Alerts and automation › Telemetry**: **Add log server**, and choose **Microsoft Sentinel or ArcSight (CEF)** under **Written for**.

    ![A log server for Sentinel](images/gui/siem/telemetry+sentinel.png)

=== "Command line"

    ```
    fw# set telemetry log-server sentinel host 192.168.1.30 port 514 protocol tcp format cef
    ```

The entries are in the table `CommonSecurityLog`. Up to version 0.2.12 the product in them was `NG Firewall`, so
searches that somebody saved need the new name:

```
CommonSecurityLog | where DeviceProduct == "Kuvryn Guard" and DeviceAction == "deny"
```

The policy is in `DeviceCustomString1`, the zones are in `DeviceCustomString2` and `DeviceCustomString3`, and
the app is in `DeviceCustomString4`. IPv6 addresses are in `DeviceCustomIPv6Address2` (source) and
`DeviceCustomIPv6Address3` (destination), because CEF has `src` and `dst` for IPv4 only. `SentBytes` is what the
side that began the connection sent.

ArcSight reads the same format: point the log server to a SmartConnector for syslog.

## Elastic

Filebeat or Elastic Agent receives one JSON object per line. For Filebeat:

```yaml
filebeat.inputs:
  - type: tcp
    host: "0.0.0.0:5140"
    max_message_size: 1MiB
    # ssl.enabled, ssl.certificate and ssl.key for TLS
    processors:
      - decode_json_fields:
          fields: [message]
          target: ""
          overwrite_keys: true
          add_error_key: true
```

=== "Web interface"

    **Alerts and automation › Telemetry**: **Add log server**, and choose **Elastic (ECS)** under **Written for**.

    ![A log server for Elastic](images/gui/siem/telemetry+elastic.png)

=== "Command line"

    ```
    fw# set telemetry log-server elastic host 192.168.1.40 port 5140 protocol tcp format ecs
    ```

Search for `event.module: ngfw and event.type: denied`. What the schema has no name for is below `ngfw`,
such as `ngfw.list` for the list of threat blocking.

## IBM QRadar

1. Add a log source of the type **Universal LEEF** with the host name of the firewall as its identifier. For encryption, choose the protocol **TLS Syslog** and copy its certificate to `certificate` on the firewall.
2. Add the log server as below.
3. QRadar shows events of a new product as unknown until you map them once. Map each
   identifier below to a category under **Log Activity**.

=== "Web interface"

    **Alerts and automation › Telemetry**: **Add log server**, and choose **IBM QRadar (LEEF)** under **Written for**.

    ![A log server for QRadar](images/gui/siem/telemetry+qradar.png)

=== "Command line"

    ```
    fw# set telemetry log-server qradar host 192.168.1.50 protocol tls format leef
    ```

## Amazon Security Lake and other readers of OCSF

Security Lake takes files in the format Parquet, not a stream. A collector that reads JSON lines and writes
Parquet, such as Fluent Bit, Vector or your own function, goes in between. The entries already have the version
of OCSF that Security Lake asks for, 1.1.0, so the collector does not need to translate anything.

=== "Web interface"

    **Alerts and automation › Telemetry**: **Add log server**, and choose **Amazon Security Lake and others (OCSF)** under **Written for**.

    ![A log server for Security Lake](images/gui/siem/telemetry+lake.png)

=== "Command line"

    ```
    fw# set telemetry log-server lake host 192.168.1.60 port 5140 protocol tls format ocsf
    ```

## Identifiers

Rules in a SIEM look for these. They stay the same in later versions. CEF, LEEF, `event_id` in Splunk,
`event.code` in ECS and `metadata.event_code` in OCSF have them:

| Identifier | What happened |
| --- | --- |
| `policy-allow`, `policy-deny`, `policy-reject` | A policy that logs decided about a connection |
| `connection-end` | A connection ended. Has its traffic, and the addresses after NAT |
| `ips-2010935` | Intrusion prevention found something. The number is that of the signature |
| `web-942100` | The web application firewall found something. The number is that of the rule |
| `threat-blocked` | Threat blocking stopped traffic with a listed address |
| `malware-found` | A download has malware. `signature` or the rule name says which |
| `audit-sign-in`, `audit-sign-in-failed`, `audit-sign-out` | Somebody signed in or out, or tried to |
| `audit-action` | An administrator did something. The message says what, with the changes of a commit |
| `system-firewall-offline`, and so on | A system event. What follows is the kind of event |

The severity goes from 0 to 10: 2 for allowed and denied connections, 4 for something to know, 6 for a failed
sign-in or a minor attack, 8 for a major and 10 for a critical one.

## When a product reads entries wrongly

- `header` chooses what stands before each entry: `rfc5424`, `rfc3164` or `none`.
- `framing` chooses how entries on `tls` and `tcp` are kept apart: `line` or `length`.

Without them, each format has what its product expects.

## What was tested

- **Elastic**: with Elasticsearch and Filebeat 9.2, with the settings above. Elasticsearch accepted every kind of entry
  with only the fields and types of the official schema allowed.
- **CEF**: read without errors by Filebeat, and passed on unchanged by rsyslog, which is what stands in front of
  Sentinel. Not tested in Sentinel or ArcSight themselves.
- **OCSF**: every kind of entry follows the official schema, versions 1.1, 1.2 and 1.10. Not tested in Security Lake.
- **Splunk**: Splunk Enterprise 10 with the add-on and a TCP input read the time, the name of the firewall, all fields and the
  tags of every kind of entry. The data models of the Common Information Model add-on were not part of the test.
- **QRadar**: made from IBM's documentation, not tested with the product.

The firewall does not send to the web services of these products itself, such as the HTTP Event Collector of
Splunk or the Logs Ingestion API of Azure. The formats say nothing about certification: standards such as ISO 27001
judge a company and its processes, and the log is one of the things an auditor asks for.
