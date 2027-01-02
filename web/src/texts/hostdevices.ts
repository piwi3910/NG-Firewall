import type { Topic } from "../help";

/** Help behind the question marks of pages/hostdevices.tsx, and of the devices of a container or machine. */
export const texts = {
  hostDevices: { doc: "host-devices", text: "USB devices, Bluetooth adapters and GPUs of the firewall that containers and virtual machines may use, such as a Zigbee coordinator for Home Assistant.\n\nAn entry only names a device. A container or virtual machine gets it when you select it there. Each device loosens the isolation of that workload from the firewall a little." },
  name: { doc: "host-devices", text: "Lowercase letters, digits and dashes, such as `zigbee`. Containers and virtual machines refer to the device by this name." },
  device: { doc: "host-devices#which-device-it-is", text: "The device by vendor ID, product ID and serial number, such as `usb:10c4:ea60:0001`. It is found at any port and after a restart.\n\nA device without a serial number of its own is bound to its port, such as `usb:10c4:ea60@1-2`.\n\nA GPU has no serial number, such as `gpu:1002:13c0`." },
  connected: { doc: "host-devices#what-can-be-used", text: "What is connected to the firewall now. Drives, interfaces, the UPS, time sources and consoles that the firewall uses itself cannot be passed through." },
  containerDevices: { doc: "host-devices", text: "Devices of the firewall that the program may use. It finds a USB device at the path it has on the firewall, such as `/dev/ttyUSB0` and below `/dev/serial/by-id`.\n\nBluetooth is reached over D-Bus at `/run/dbus`, and several containers can share an adapter.\n\nA GPU is at `/dev/dri/renderD128`, with `/dev/kfd` for ROCm on AMD. Several containers can share it." },
  path: { doc: "host-devices#where-a-program-finds-it", text: "An additional path for the device in the container, such as `/dev/ttyACM0`. Not for Bluetooth and GPUs." },
  machineDevices: { doc: "host-devices#virtual-machines", text: "Devices that are passed through to the machine as a whole. A device that is connected while the machine runs is available after the machine is restarted." },
} satisfies Record<string, Topic>;
