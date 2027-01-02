# Hardware

The firewall watches the machine it runs on: processor, memory, temperatures, fans, power, drives
and network cards. There is nothing to switch on.

=== "Web interface"

    **System › Hardware** shows what happens now and, in graphs, the last hour, day, week or month.

    ![The page Hardware](images/gui/hardware/hardware.png)

=== "Command line"

    ```
    fw> show hardware
    fw> show hardware processor
    fw> show hardware memory
    fw> show hardware sensors
    fw> show hardware drives
    fw> show hardware ports
    fw> show hardware acceleration
    ```

Without a part, `show hardware` begins with what needs attention.

## Processor and memory

![Processor and memory](images/gui/hardware/_processor.png)

**Packet processing** is the work of Linux for traffic. When one thread is at 100% with it while others rest, a
single connection or a network card with one queue is the limit. **Packets dropped** are those for which the
processor had no time.

Memory in **Page cache** is free when programs need it. The number of errors shows only with ECC memory.

## Temperatures, fans and power

![Temperatures and fans](images/gui/hardware/_sensors.png)

What is there depends on the machine. Virtual machines have no sensors. A connector without a fan is
left out, and so are voltages of the mainboard that have no name, because nobody knows what they measure.

Fans show when Debian has a driver for the chip that measures them, which many small machines
lack. The page then says so, and `show hardware sensors` also lists the chips that were found and the drivers
that were tried.

## Drives

![Drives](images/gui/hardware/_drives.png)

The firewall asks each drive about its health twice an hour. **Wear (percentage used)** is how much of the writing that the maker
planned for is done. It can pass 100% while the drive still works. To keep everything on two
drives, see [Mirrored drives](drives.md).

SD cards report nothing about themselves, and neither do most drives in USB cases and virtual machines.
A disk that sleeps is not woken up, and shows its last answer.

## Network cards

![Network cards](images/gui/hardware/_ports.png)

| Number | Means |
| --- | --- |
| Damaged | Packets with errors. Mostly the cable, the module or the port of the switch |
| Missed | The firewall was too busy to take them from the card |
| Dropped | Linux had no use for them, such as protocols that nobody here speaks. Some are normal |
| Link lost | How often the cable was unplugged, or the other end restarted |

The icon of a port says what fits in: a copper cable (RJ45), an SFP or QSFP module, Wi-Fi or a mobile network. It is green
when the port has a link. The page **Network › Interfaces** and the dashboard **Network** use the same icons. The firewall
asks the network card, so an empty SFP port shows as one too. A copper module in an SFP port stays an SFP port. Cards that do
not tell, which are mostly those of virtual machines, show as copper here and as `-` in `show hardware ports`.

The maker and model of each card, such as Intel I226-V or Realtek RTL8125, also show on the page **Network › Interfaces**, in the
menus that choose an interface and in `show interfaces`, and the search finds a port by them. So you know which socket on the machine is which. The names come from
a list on the firewall, which needs no internet. A card that is not in it shows its PCI or USB number.

For SFP and QSFP modules that measure, it shows temperature, voltage and light.

## Acceleration

**System › Hardware › Acceleration** and `show hardware acceleration` list what makes this machine faster, and
whether it is in use. *Ready* starts as soon as something needs it, and *off* says what keeps it from being used.

![Accelerations of this machine](images/gui/hardware/_acceleration.png)

| Acceleration | What the firewall does with it |
| --- | --- |
| Fast path (nftables flowtable) | Always on, except on ports with [traffic shaping](home-network.md#calls-and-games-on-a-busy-line) |
| Early drop in the driver (XDP) | With [threat blocking](threat-blocking.md), on ports that only carry the internet. Each port has a [switch](home-network.md#xdp-and-other-offloads) |
| Checksums and segmentation (GRO, TSO) | On where the card has it |
| UDP receive offload (GRO) | Linux forwards UDP packets of a connection together, such as those of QUIC and WireGuard. On for ports with several receive queues, where one stream got 76 percent faster. Intrusion prevention still sees each packet |
| Receive queues (RSS) | The card spreads connections over the cores. Linux does it for ports with fewer than four queues, and with PPPoE |
| Encryption in the processor (AES) | IPsec, OpenVPN, TLS and decryption |
| IPsec in the network card | Used for IPsec tunnels when the card has it, such as some of Intel and NVIDIA. The processor does what the card cannot |
| Pattern matching (Hyperscan, Vectorscan) | Intrusion prevention |
| Hardware virtualization (KVM) | Virtual machines, with a network queue for each of their processors |
| TRIM for SSDs | Once a week |

Left off or left out on purpose:

- **Flow offload to the network card**. Only few cards for data centers and router chips forward connections by themselves, and ordinary cards
  from Intel and Realtek do not. Such traffic would also be invisible to inspection, shaping and reports.
- **UDP receive offload (GRO) on ports with one receive queue**, where it made UDP 7 percent slower.
- **Threads for network cards, and lists for TCP (GRO fraglist)**. Both were slower in our measurements.
- **Kernel TLS and the OpenVPN kernel module** need newer versions than Debian 13 has.

### What costs speed

Measured in a virtual machine with three processor cores that shared a computer with the senders. The numbers only compare the
settings with each other. A real machine is faster.

| | One TCP connection | Small packets | One UDP stream |
| --- | --- | --- | --- |
| Fast path | 12.8 Gbit/s | 0.43 million/s | 6.0 Gbit/s |
| Without the fast path, as with priorities or a bandwidth in a policy | 9.2 Gbit/s | 0.14 million/s | 1.7 Gbit/s |

- **Intrusion prevention** is the most expensive feature. It inspects the beginning of a connection, and the rest takes the fast path. See
  [its numbers](intrusion-prevention.md).
- **Traffic shaping** takes the whole port off the fast path. Use it where the internet line is the bottleneck.
- **Jumbo frames** brought 16.7 instead of 4.8 Gbit/s in the same virtual machine with one connection. See [Jumbo frames](home-network.md#jumbo-frames).
- A packet without load took 0.1 to 0.2 milliseconds there and back in all cases, most of it in the virtual network.

## Power profile

An idle core of the processor sleeps, and a deep sleep takes longer to leave. That is why a single packet after a pause can take longer
than one under load. The profile chooses between power and delay:

=== "Web interface"

    **System › System**: choose **Low latency** as the **Power profile**.

    ![The power profile](images/gui/hardware/system~firewall.png)

=== "Command line"

    ```
    fw# set system power-profile low-latency
    ```

| Profile | Effect |
| --- | --- |
| `balanced` (default) | Linux decides about sleep states and clock |
| `low-latency` | Only sleep states that take up to 2 µs to leave, the clock stays high, and PCI Express does not save power |

The page **Acceleration** lists the sleep states of the processor and how long it takes to leave each one. Their longest time
is about what the profile can save per packet. What it costs differs by machine: compare the power
of the processor under **Temperatures and fans** before and after, if the machine measures it. An idle mini PC with an AMD processor took 22 instead of 15.5 watts. In a virtual machine the host decides, and the profile does little.

## What the firewall can do

Settings that this machine has no hardware for are left out of the web interface and of the choices on the command
line. The firewall looks when it starts and again all the time, so a modem or UPS that you connect counts at once.

=== "Web interface"

    **System › Hardware › What it can do** lists what is here, and the reason for what is not.

    ![What this machine can do](images/gui/hardware/_capabilities.png)

=== "Command line"

    ```
    fw> show capabilities
    ```

| Left out | Unless there is |
| --- | --- |
| Interfaces of the type Mobile | A 4G or 5G modem |
| A UPS on a USB cable | A UPS that the program NUT knows. One on the network, or that another machine shares, needs nothing |
| PTP with time stamps in hardware. Without, [PTP](time.md#precise-time-with-ptp) uses software | A network card with a clock |
| GPS receiver, pulse and hardware clock as time sources | A serial port or USB receiver, a PPS device, a PTP clock |
| The page Drives | A second drive |
| Letting the network card drop blocked senders | A card whose driver can |
| Modules and containers, with the pages that need them | 2 GB of memory |
| Virtual machines | Hardware virtualization, turned on in the BIOS |

A commit also refuses such settings when they are new, and so does the API. The same goes for a network port that
is not there, and for packets (MTU) larger than the card can send. **What was set up before stays**: when a part breaks or is
unplugged, when you restore a backup on another machine, go back to an earlier version, edit the configuration file or get settings
from a central server. The review before a commit, the page Hardware and `show capabilities` name these
settings. They have no effect until the hardware is there.

What the firewall cannot find out, it offers.

## Alerts

Choose the event `hardware` for a [notification](notifications.md), or no event at all to get everything. You hear when

- a processor, drive, network card or module is too hot. The limit is what the part reports itself, or
  95 °C for a processor that reports none,
- a fan stops while something is at 60 °C or more,
- a drive reports errors, is worn out or expects to fail,
- 95% of the memory is in use, or ECC memory finds errors,
- a port has many damaged or missed packets, or works at half duplex.

Something must last for half a minute before it counts, and you hear again when it is over. The same problems
stand at the top of the page Hardware and of every dashboard. Full disks have the event `storage`.

## Send it elsewhere

Fans, power, drive health and errors of the ports are among the measurements for Prometheus and
OpenTelemetry, with names that begin with `kvguard_`. See [Telemetry](telemetry.md).

## Limits

- The limits for alerts cannot be changed.
- Each member of a [cluster](cluster.md) shows its own machine.
- The list of programs is only measured while somebody looks at it, and has no past.
