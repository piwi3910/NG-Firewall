import type { Topic } from "../help";

/** Help behind the question marks of pages/workloadbackup.tsx. */
export const texts = {
  vmAndPodBackup: { doc: "vm-backup", text: "Backs up virtual machines, containers and pods with their volumes, using Velero. The configuration of the firewall has its own backups." },
  destinations: { doc: "vm-backup#destinations", text: "Storage for the backups outside this firewall. Give each firewall a separate folder, so that they do not overwrite each other." },
  off: { doc: "vm-backup", text: "No backups and no restores. Velero does not run. Existing backups stay at the destination." },
  on: { doc: "vm-backup#set-it-up", text: "Schedules are active. Velero needs about 165 MB of memory, and more while a backup runs." },
  destination: { doc: "vm-backup#destinations", text: "Destination for the backups of this schedule." },
  containers: { doc: "vm-backup#schedules", text: "Containers with their pods and volumes. If you select neither a container nor a virtual machine, everything is included, also what you add later." },
  virtualMachines: { doc: "vm-backup#schedules", text: "Virtual machines with all their disks." },
  time: { doc: "vm-backup#schedules", text: "Local time of the firewall, such as `02:30`. Empty runs when a time range begins." },
  days: { doc: "vm-backup#schedules", text: "Weekdays on which the schedule runs. Empty means every day." },
  during: { doc: "time-ranges", text: "Runs only within these time ranges. Without a time, it runs once when one begins." },
  keep: { doc: "vm-backup#schedules", text: "Retention: number of backups to keep, 1 to 1000. The default is 14. Data is deduplicated, so each takes only the space of what changed." },
  password: { doc: "vm-backup#set-it-up", text: "Encryption passphrase, at least 10 characters. Without it, no backup can be restored, not even by this firewall after a new installation. Store it elsewhere. A new passphrase starts a new set of backups." },
  name: { doc: "vm-backup#restore", text: "Container or virtual machine to restore from this backup." },
  as: { doc: "vm-backup#restore", text: "Restores a copy under this name with an address of its own, next to the original. Empty restores in place, which overwrites the current data." },
} satisfies Record<string, Topic>;
