# Time ranges

A time range is a window of time with a name, such as school days, every third Friday night or the days of
your holidays. You make it once, and everything that depends on times can use it. All times are in the time zone of the
firewall, `set system time-zone`.

## Every third Friday

=== "Web interface"

    1. **Policies and objects › Time ranges**: **Add time range**, and give it a name such as `maintenance`.
    2. Under **Repeats**, choose **On a weekday of the month**. Then choose **Third** and **Fri**.
    3. Enter when it begins and ends. An end before the start is on the next day.
    4. The calendar and **Next times** show when it holds. Save, and then commit.

    ![Every third Friday](images/gui/time-ranges/time-ranges+maintenance.png)

=== "Command line"

    ```
    fw# set time-range maintenance period night day friday week third start 22:00 end 02:00
    fw# commit
    fw# exit
    fw> show time-ranges
    ```

`week` takes `first`, `second`, `third`, `fourth` and `last`. Several are possible, such as the first and the third Monday.

## Dates

=== "Web interface"

    Under **Repeats**, choose **On chosen dates**, and click the days in the calendar. Hold Shift to choose all days in between.
    For a day that comes every month, such as the 1st and the 15th, choose **On a day of the month**.

    ![Dates of your choice](images/gui/time-ranges/time-ranges+moving.png)

    ![The first and the fifteenth](images/gui/time-ranges/time-ranges+twice-a-month.png)

=== "Command line"

    ```
    fw# set time-range moving period days date 2030-03-19 date 2030-03-20 date 2030-03-25 start 08:00 end 18:00
    fw# set time-range twice-a-month period nights day-of-month 1 day-of-month 15 start 01:00 end 05:00
    fw# set time-range month-end period evening day-of-month last start 18:00
    fw# set time-range christmas period days day-of-month 25 day-of-month 26 month december
    ```

- A month without a chosen day, such as the 31st, is skipped. `last` is the last day of every month.
- `month` limits everything but dates to some months.
- A time range can have several periods, and holds in each of them. So it can have every Saturday and some dates too.

## Where to use it

| Where | What it does |
| --- | --- |
| [Policies](policies.md#policies-with-hours), `policy ... during` | The policy holds only then |
| [Updates](updates.md#set-times-and-automatic-updates), `updates install-during` and `check-during` | Installs, or looks for versions, only then. Work begins while the range holds, and one that lasts for days gives a new chance every day |
| [Schedules](monitoring.md#schedules), `schedule ... during` | Runs when the range begins. With a time or minutes, runs only while it holds |
| [Speed tests](internet-lines.md), `internet-line ... during` | Tests when the range begins, and then as often as chosen while it holds |
| [Report by email](reports.md#get-it-by-email), `reporting during` | Sends the report each time the range begins |
| [Notifications](notifications.md), `notification-rule ... during` and `alert ... during` | Messages only go out then |
| [Watchdog](watchdog.md#it-does-not-go-on-forever), `watchdog rule ... during` | Repairs only then. What fails before waits until the range begins |

For updates in the night after every third Friday:

=== "Web interface"

    **System › Updates**, below **Channel and times**: choose what happens **When there is a new version**, and then the time range
    under **Or install in a time range**.

    ![Updates in a time range](images/gui/time-ranges/updates~channel-and-times.png)

=== "Command line"

    ```
    fw# set time-range maintenance period night day friday week third start 22:00 end 02:00
    fw# set updates automatic restart install-during maintenance
    ```

The list of time ranges shows what uses each of them and when it begins next.

## What it cannot do

- There are no exceptions, such as every Friday but not on holidays. For policies, put one for the exception above.
- It does not know public holidays. Enter them as dates.
- The end of a user, guest or VPN client is a single moment and is set there.
