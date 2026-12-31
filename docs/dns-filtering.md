# DNS filtering

Blocks the names of advertising, malware and other sites for every device that
asks the firewall, so for all zones with `dns` access. It is off until you turn
it on, and uses nothing until then.

=== "Web interface"

    1. **Firewall › DNS filtering**: choose **On** under **DNS filtering (Nexora)** and commit. The page shows when it runs, usually after one to two minutes.
    2. When the filter runs, its own screens appear below on the same page, under **Nexora: lists, categories and questions**. Choose there what to
       block for whom, and add lists and groups of devices. A change in them works at once, without a commit.

    ![The switch of DNS filtering](images/gui/dns-filtering/dns-filtering~dns-filtering-nexora.png)

=== "Command line"

    ```
    fw# set dns-filter enabled
    fw# set dns-filter accept-terms
    fw# set dns-filter category malware for everyone
    fw# set dns-filter category adult for groups
    fw# set dns-filter list mine url https://example.com/names.txt
    fw# set dns-filter group kids network 192.168.1.32/28 category adult
    fw# commit
    fw# exit
    fw> show dns-filter
    ```

- It is [Nexora](https://github.com/azrtydxb/nexora) in a container. Its screens
  are on the DNS filtering page, with the questions of each device. They need no
  sign-in of their own.
- A change in those screens works at once and is saved in the configuration as
  its own version. A draft that somebody works on keeps its other changes. The
  screens wait while a commit is not confirmed. What a central server manages
  goes back at once when somebody changes it there.
- While the filter does not answer, devices get answers without it within a few
  seconds. The filter does not need Kubernetes to go on.
- Local names, forwarders and encrypted DNS work the same with and without it.
- `set dns-filter intercept` also catches devices that ask another DNS server.
  It cannot catch encrypted DNS, such as in some browsers.
- Some lists are only free for non-commercial use, also one of those against malware. Categories that
  use them need `accept-terms`.
- It keeps the last 50,000 questions in memory, not on disk.
