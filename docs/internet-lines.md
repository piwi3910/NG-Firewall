# Speedtest

The firewall can measure your internet connection: its speed now and then, and its delay, lost packets and
outages all the time. You see whether you get what the provider promised, and have the dates at hand when you
complain.

=== "Web interface"

    1. **Traffic and logs › Speedtest**: choose **Add WAN interface** and the interface of the connection, such as `eth0`.
    2. Enter the speeds that the provider promises. Without them nobody is told when the line is slow.
    3. Commit. **Test now** starts a test, and the graphs fill from then on.

    ![A line with the speeds of its contract](images/gui/internet-lines/internet-lines+eth0.png)

=== "Command line"

    ```
    fw# set internet-line eth0 download 1000 upload 500
    fw# commit
    fw# exit
    fw> test speed eth0
    fw> show internet-lines
    ```

## Speed

- A test takes about 20 seconds and fills the line meanwhile. On a line of 1 Gbit/s it moves about 1 GB. On a
  mobile connection that you pay by volume, set **Test schedule** to **Manual only**.
- It runs once a day in the night by itself, every 6 hours, every hour or never, as you choose. A
  [time range](time-ranges.md) limits that to times of your choice.
- The other side is Cloudflare, which sees the public address of the line as with any website. For a server of
  your own, install [LibreSpeed](https://github.com/librespeed/speedtest) somewhere and enter its address. The
  result can't be better than the connection of that server. Cloudflare refuses tests that come too often.
- The firewall measures the connection itself, without the Wi-Fi and the devices behind it. So when the firewall
  gets the full speed and your laptop does not, look at the Wi-Fi.
- With [bufferbloat control (SQM)](bandwidth.md#bufferbloat-control-sqm) on, the result can't be higher than its limits, and the
  test says so.
- **Line was in use** means that others used more than a tenth of it just before the test. The line can be faster
  than the result, so such a test never leads to a message about a slow line.
- On very fast lines, the processor of the firewall can be the limit.

## Delay while the line is full

Many lines get slow to answer while they are full, and calls and games suffer. Each test shows the delay of the
idle line and of the full one, and the page warns when it rises by more than 30 ms. **Apply 95% of measured speed** puts
the result in the draft as the rates of bufferbloat control (SQM). Those are set on the page **Policies and objects › Traffic shaping**,
see [Bufferbloat control (SQM)](bandwidth.md#bufferbloat-control-sqm). The page takes the newest test without SQM and
without other traffic on the line.

## Outages

Every 10 seconds the firewall asks 9.9.9.9 for an answer, through this line, and 1.1.1.1 when that one is silent.
After 5 questions in a row without an answer, about 20 seconds, it is an outage. You can enter another address to
ask, which is then the only one.

**Last 30 days** tells how much of the time the line worked. Time when the firewall was off does not count, neither
as working nor as an outage.

This only measures. To use a second line when the first one fails, see [SD-WAN](sd-wan.md).

## Messages

The event `line` tells about outages, their end, and a line that is slower than 70 percent of the promise in two
tests in a row. See [Notifications](notifications.md). A message about an outage arrives when some way to the
internet works again.

`alert-below` of a line sets when two slow tests in a row raise an alert, in percent of the promised speed. It is 70
unless set.

## What it remembers

The last 500 tests and 200 outages of each line. They stay on this firewall and are not part of a backup of the
configuration. In a [cluster](cluster.md), the member that uses the line measures it.
