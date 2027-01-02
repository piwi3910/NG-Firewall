# Reports

What do people and devices on your network use, what is stopped, and which policies do you need? With
reporting on, the firewall counts every connection by website, app, device, user, country and policy.

## Turn it on

A new firewall has it on. After an update of an older one, turn it on once.

=== "Web interface"

    **Traffic and logs › Reports**, view **Settings**: choose **On**, then commit. The first records show after a minute.

    ![The settings](images/gui/reports/reports.settings.png)

=== "Command line"

    ```
    fw# set reporting enabled
    fw# commit
    ```

| Setting | Meaning |
| --- | --- |
| `reporting keep-days 30` | How long to keep records. 90 days unless you say otherwise |
| `reporting no-sites` | Never write down websites and servers. Apps, devices and policies still show |

All records stay on the firewall. It keeps totals and not each connection: steps of ten minutes for a
day, of an hour for a week, and whole days after that. Of a website only its name is known, never the
page. Tell the people on your network that you do this, because the law may ask for it.

## Read a report

=== "Web interface"

    **Traffic and logs › Reports** begins with an overview. Each kind of report has a list of its own. Click a value to see
    only that, such as one device, and then its websites. **Export CSV** gives the list to a program
    for tables.

    ![The overview of the reports](images/gui/reports/reports.png)

=== "Command line"

    ```
    fw> show report websites
    fw> show report apps week device:tablet
    fw> show report blocked month
    ```

| Report | Answers |
| --- | --- |
| Websites, Apps | What is used, how much, by how many devices |
| Devices and users | Who uses the line, and for what |
| Policies | Which policy decides about what, and what no policy matched |
| Blocked | What was refused, to whom |
| Attacks, Threats | What [intrusion prevention](intrusion-prevention.md) and [threat blocking](threat-blocking.md) found |
| SSL inspection | What was [opened](decryption.md), what was not, and why |
| Published services | Requests to your own servers, their answers and where visitors come from |
| Load balancer | Requests, errors, response time and availability of the [backends](load-balancer.md#cards-and-reports) |

Filters and sorting work [as in the log](monitoring.md#filter-and-sort), also with `and`, `or`, `not`
and brackets. The fields are `device:`, `user:`, `site:`, `app:`, `category:`,
`port:`, `country:`, `policy:`, `from:`, `to:`, `direction:` (`out`, `in`, `between`) and
`action:blocked`.

## Block something you see

=== "Web interface"

    **Traffic and logs › Log**, view **All traffic**, shows every connection as it happens. Click one, then **Block**. Choose
    the website, the app, the port or all traffic, and one device, a user or everyone. **Block now**
    puts the rule in force at once and ends connections that are open. The shield next to a row of a
    report does the same.

    ![The rule for a connection](images/gui/reports/_block.png)

    **Edit before applying** puts the rule into your draft and opens it, so you can change it before you commit.

=== "Command line"

    ```
    fw> show log connection device:tablet
    ```

Block now commits only this rule. Other changes in your draft wait, and there is no question to confirm
it. Each such rule is a normal policy with the description "Made from the log". More websites
for the same device go into the same policy. To take it back, delete the policy or go back in the history.

A website stands for everything below its name. It is an own [app](apps.md), so browsers that hide the
name (encrypted client hello) get through. [DNS filtering](dns-filtering.md) helps against those.

## Suggestions

**Protection › Security posture**, part **Traffic recommendations**, or `show report suggestions month`, points out:

- policies that nothing uses, and policies that allow every service while only a few are used
- traffic that is refused again and again because no policy matches
- file sharing, remote control and VPN apps, and passwords sent without encryption
- devices that ask other DNS servers, and devices that are new
- traffic that is not recognised or not inspected

Where a rule helps, a button makes it. Nothing changes by itself.

![Recommendations from the traffic](images/gui/reports/security-check~traffic-recommendations.png)

## Get it by email

<!-- pictures: set alert mail type email server mail.example.com:587 sender fw@example.com recipient admin@example.com -->

The report goes to the recipients of a [channel](notifications.md) that sends email, on Monday at seven unless you
choose something else:

=== "Web interface"

    **Traffic and logs › Reports**, view **Settings**: choose the channel under **Email channel**, and **Frequency**. A button
    there sends it now.

    ![The report by email](images/gui/reports/reports.settings~settings.png)

=== "Command line"

    ```
    fw# set reporting email mail
    fw# set reporting every month
    ```

To send it on other days, such as every first Monday, choose a [time range](time-ranges.md) under **Or when a time range
begins** or with `reporting during`.

## All reports on the command line

```
fw> show report devices
fw> show report users
fw> show report countries
fw> show report ports
fw> show report services
fw> show report policies
fw> show report inspection
fw> show report attacks
fw> show report threats
```

Each takes a period (`hour`, `day`, `week`, `month`, `quarter` or `year`) and a [search](monitoring.md#filter-and-sort).
`test report` sends the report by email now.

```
fw> test report
```

## Good to know

- Traffic to the firewall itself, such as DNS, is not counted. Its log entries still show.
- The list of all connections holds the latest 10,000 and is empty after a restart. Policies with their
  log setting on write to the log, which is kept.
- To count apps, the first data of each connection is looked at. After that it takes the fast path.
- Each member of a cluster counts what passes through it.
- Countries come from [IP Geolocation by DB-IP](https://db-ip.com).
