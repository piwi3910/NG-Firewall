# Telemetry

The firewall can tell your monitoring tools what it does. Each of these is off
until you set it:

=== "Web interface"

    **Alerts and automation › Telemetry**: under **Destinations**, add log servers and flow collectors. OpenTelemetry and SNMP have their own parts on the page.
    **Save to draft** at each part.

    ![The page Telemetry](images/gui/telemetry/telemetry.png)

=== "Command line"

    ```
    fw# set telemetry log-server siem host logs.example.com protocol tls
    fw# set telemetry flow-collector ntop host 192.168.1.20 port 2055
    fw# set telemetry open-telemetry enabled url https://collector.example.com:4318
    fw# set telemetry snmp enabled zone inside user librenms password a-long-password
    fw# commit
    fw> show telemetry
    ```

- **Log servers** get syslog (RFC 5424) with fields such as
  `policy=guest-web action=deny source=192.168.20.10`, and `app` when the app is
  known. The kinds are `policy`
  for policies that log, `ips`, `malware`, `threat`, `web`, `system`, `audit` and `connection`, an entry with
  the traffic of each connection when it ends. The last is only sent when asked for.
  With `format`, entries are written for Splunk, Microsoft Sentinel, Elastic, QRadar or
  others: see [SIEM products](siem.md).
- **Flow collectors** get IPFIX over UDP, with the interfaces, the bytes on the
  fast path and the addresses before and after NAT. A connection that goes on is
  reported every minute.
- **OpenTelemetry** gets measurements and, with `log`, log entries as OTLP over
  HTTP in JSON.
- **SNMP** is read-only. Version 3 users need SHA-256 and AES-128. A `community`
  turns on version 2c, which does not encrypt.
- **Prometheus** can read `https://<firewall>:4443/api/v1/metrics` with an API key of
  the role `metrics`: `token add <user> prometheus metrics`. Features such as
  clusters, SD-WAN lines, mobile connections, the UPS, DNS filtering, decryption,
  threat blocking and the AI assistant have measurements while you use them. The
  score of the [security check](security-check.md) is there too.

A destination that is away never slows the firewall down. Entries wait in memory,
up to a limit, and `show telemetry` counts what was lost.

## Traces of DNS queries

While [DNS filtering](dns-filtering.md) is on, its resolver can send an OpenTelemetry trace of single queries, to see why a
name resolves slowly. Traces hold the names that your devices look up.

=== "Web interface"

    **Alerts and automation › Telemetry**, part **DNS query tracing**: **Change**, and enter the **OTLP trace endpoint**.

    ![DNS query tracing](images/gui/telemetry/telemetry~dns-query-tracing.png)

=== "Command line"

    ```
    fw# set dns-filter enabled
    fw# set dns-filter option resolver.otlp_endpoint value http://192.168.1.20:4317
    fw# set dns-filter option resolver.trace_sample_one_in value 100
    ```

**Trace sampling** traces one of so many queries, and 0 none. Queries slower than **Trace threshold**, 100 ms unless set, are
always traced.

## More settings

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `open-telemetry authorization` | Value of the Authorization header, such as Bearer and a key |
| `open-telemetry no-metrics` | Do not send measurements, only logs |
| `snmp location` | Where this firewall is, for the SNMP system group |
| `snmp contact` | Who looks after it |
