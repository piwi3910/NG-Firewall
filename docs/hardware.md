# Hardware

The firewall watches the machine it runs on: processor, memory, temperatures, fans, power, drives
and network cards. There is nothing to switch on.

=== "Web interface"

    **Firewall itself › Hardware** shows what happens now and, in graphs, the last hour, day, week or month.

    ![The page Hardware](images/gui/hardware/hardware.png)

=== "Command line"

    ```
    fw> show hardware
    fw> show hardware processor
    fw> show hardware memory
    fw> show hardware sensors
    fw> show hardware drives
    fw> show hardware ports
    ```

Without a part, `show hardware` begins with what needs attention.

## Processor and memory

![Processor and memory](images/gui/hardware/_processor.png)

**For packets** is the work of Linux for traffic. When one thread is at 100% with it while others rest, a
single connection or a network card with one queue is the limit. **Packets lost** are those for which the
processor had no time.

Memory in **Copies of files** is free when programs need it. The number of errors shows only with ECC memory.

## Temperatures, fans and power

![Temperatures and fans](images/gui/hardware/_sensors.png)

What is there depends on the machine. Virtual machines have no sensors. A connector without a fan is
left out, and so are voltages of the mainboard that have no name, because nobody knows what they measure.

Fans show when Debian has a driver for the chip that measures them, which many small machines
lack. The page then says so, and `show hardware sensors` also lists the chips that were found and the drivers
that were tried.

## Drives

![Drives](images/gui/hardware/_drives.png)

The firewall asks each drive about its health twice an hour. **Used life** is how much of the writing that the maker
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

For SFP and QSFP modules that measure, it shows temperature, voltage and light.

## Alerts

Choose the event `hardware` for a [notification](notifications.md), or no event at all to get everything. You hear when

- a processor, drive, network card or module is too hot. The limit is what the part reports itself, or
  95 °C for a processor that reports none,
- a fan stops while something is at 60 °C or more,
- a drive reports errors, is worn out or expects to fail,
- 95% of the memory is in use, or ECC memory finds errors,
- a port has many damaged or missed packets, or works at half duplex.

Something must last for half a minute before it counts, and you hear again when it is over. The same problems
stand at the top of the pages Hardware and Overview. Full disks have the event `storage`.

## Send it elsewhere

Fans, power, drive health and errors of the ports are among the measurements for Prometheus and
OpenTelemetry, with names that begin with `ngfw_`. See [Telemetry](telemetry.md).

## Limits

- The limits for alerts cannot be changed.
- Each member of a [cluster](cluster.md) shows its own machine.
- The list of programs is only measured while somebody looks at it, and has no past.
