# Incidents

An internet line that fails causes ten alerts: the line, the VPN, the monitors, the
dynamic DNS service. Incident detection watches all of them, puts what belongs
together in one incident, and says what the probable cause is. It also finds
trouble that raises no alert by itself, such as latency that is far from usual.

It runs on the firewall, with statistics and fixed rules and without a language
model. The model of the [assistant](assistant.md) can look for the root cause of an
incident and propose a fix. Nothing changes without your approval.

It is on for a new firewall. After an update from an older version, turn it on:

=== "Web interface"

    **Alerts and automation › Incidents**: choose **On**.

    ![The page Incidents](images/gui/incidents/incidents.png)

=== "Command line"

    ```
    fw# set incidents enabled
    fw# commit
    fw> show incidents
    ```

## What it detects

| Source | Signals |
| --- | --- |
| Event | What the firewall reports: links, internet lines, VPN sites, [monitors](monitoring.md#monitors), services, [load balancers](load-balancer.md), modules, containers, certificates, backups, [hardware](hardware.md), cluster members, attacks and [unusual behaviour](unusual-behaviour.md) |
| Metric | Deviations from the baseline: latency and packet loss of internet lines, SD-WAN lines and monitors, traffic that stops on a busy interface, packet errors, processor, memory, temperature, connections and blocked connections |
| Log | An error of a service with a pattern that it never wrote before, and a burst of a known one |
| Forecast | A file system that is full within 7 days, and latency that is higher than earlier in the week |

- A baseline needs 6 hours of measurements. After three days the firewall also knows what is usual at
  this time of the day, so a backup every night is no deviation.
- A deviation counts when it lasts for 3 minutes, and one of latency when it lasts for 10. Peaks do not.
- Log patterns are learned for 24 hours first.
- `sensitivity` sets how far from usual is too far, as a multiple of the robust standard deviation: `low` is
  9, `normal` is 6 and `high` is 4. For latency it is half of that, because small deviations that last say more
  there than large ones that are over soon.

=== "Web interface"

    **Alerts and automation › Incidents**, part **Settings**: choose the **Sensitivity**.

    ![Settings of incident detection](images/gui/incidents/incidents~settings.png)

=== "Command line"

    ```
    fw# set incidents sensitivity low
    fw# commit
    ```

## How it finds the cause

The firewall knows what depends on what: a VLAN on its port, a tunnel on the internet, a device on the
switch that it is connected to. The [network map](devices.md) and the configuration say so.

- Signals within 10 minutes belong together when one depends on the other. The cause is the one that most others
  depend on.
- If two devices on the same switch stop and nothing else does, the switch is the suspect, also when it reports
  nothing.
- An incident is over after 10 quiet minutes. If the same happens within 30 minutes, it goes on.

It is a conclusion from rules and not proof. What the firewall does not know, such as a cable between two
switches without LLDP, it cannot take into account.

## How it decides

| Decision | When |
| --- | --- |
| `alert` | It is critical, it affects three or more things, or it is a fault that began after a commit that has to do with it |
| `show` | Other faults, several weak signals together, and a weak one that lasts for over 30 minutes |
| `ignore` | One weak signal that stands alone. The filter **All** shows it |

An alert is a [notification](notifications.md) of the kind `incident`, a minute after the start, so that it has what
follows from the first signal. An incident with one event that raises an alert by itself sends no second one.

## Work on an incident

=== "Web interface"

    **Details** shows the signals, what is affected and the commit before it. There:

    - **Analyze** lets the assistant look for the root cause.
    - **Roll back** returns to the version before the commit.
    - **Confirm** says that it was worth knowing, **False alarm** that it was not.

    ![The details of an incident](images/gui/incidents/incidents!details.png)

=== "Command line"

    `show incidents` has the name of each:

    ```
    fw> show incidents k3v9q2m7xw4a
    fw> incident analyze k3v9q2m7xw4a
    fw> incident real k3v9q2m7xw4a
    fw> incident false-alarm k3v9q2m7xw4a
    ```

A security incident links to what the [threat center](threat-center.md) found at that time.

After a false alarm, the same signals raise no alert for 30 days. Your verdicts stay on the firewall together with the facts
of each incident, as examples for a trained model in a later version.

## After a commit

Faults that begin within 10 minutes after a commit show the commit. After several commits, that is the last one that is
related, or else the last one. A commit is **related** when it changed the thing that
fails, something that this depends on, or the policies, routes or NAT towards it. Then the incident raises an alert and
offers to roll back. To be safe without looking, commit with
[automatic undo](configuration.md).

## Root cause analysis by the assistant

Set up the [assistant](assistant.md) first, with any service that is compatible with OpenAI, also one of your own.
It gets the signals of the incident, and can read the status and the logs as in any conversation. A proposed fix waits for
your approval.

With `analysis automatic`, the firewall asks by itself for each incident that raises an alert, or that has signals of
several kinds. It does so at most 10 times in 24 hours. Only an administrator can choose this, because it
sends data to that service.

=== "Web interface"

    **Alerts and automation › Incidents**, part **Settings**: set **Root cause analysis** to **Automatic**.

    ![Automatic analysis](images/gui/incidents/incidents~settings--automatic.png)

=== "Command line"

    ```
    fw# set incidents analysis automatic
    fw# commit
    ```

Names of devices and messages in logs can come from strangers, who could try to give the assistant orders in them. So they go
along as data, apart from the question, and they never decide what the firewall does.

## Why statistics and not a trained model

We tried two small models for time series of IBM, Granite TinyTimeMixer R2 and TSPulse R1 (on a part of the data), on two
kinds of measurements, always at the same number of false alarms:

- Latency of 84 real internet lines over 11 days, with 672 added faults: the models found about as much as the statistics on
  calm lines, and much less on busy ones. They look back 17 hours, so they probably miss what is usual at this time of the day.
- Load of 124 web services with known faults, mostly of a few minutes: the models found more than the statistics, but a simple
  comparison with the last hour found about as much as the models.

So the firewall keeps the statistics, which need no extra package. The same data showed that latency must deviate for 10
minutes rather than 3: 83% instead of 60% of the added faults were found, with 0.13 instead of 0.32 other alarms for each line
and day. The price is that a deviation is known after 10 minutes, that a shorter one is not an incident, and that fewer cases
of jitter are found. A line that fails is reported at once, as before.

## Limits

- Each member of a [cluster](cluster.md) detects its own incidents.
- The baselines come from the [history](dashboards.md) of the last 24 hours and the days before. A firewall that was off for long learns
  again.
- It keeps 500 incidents, for 30 days at most.
- Detection works without the assistant and without the internet.
