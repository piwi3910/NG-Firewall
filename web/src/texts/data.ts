import type { Topic } from "../help";

/** Help about the data of containers and virtual machines. */
export const texts = {
  orphaned: { doc: "virtual-machines#delete-one", text: "Volumes of containers and disks of virtual machines that nothing in the running configuration or in the draft uses. They stay when a container, virtual machine or single disk is deleted without its data.\n\nProvisioned is the size of the files, which for a disk is the size that the machine sees. Used is the space on the drive of the firewall." },
  erase: { doc: "virtual-machines#delete-one", text: "Deletes all volumes and disks of it from this firewall. This happens when the commit is confirmed, or at the commit itself without a confirm timeout. If the commit is rolled back, nothing is lost.\n\nAfterwards, rolling back to an earlier version restores the settings but no longer the data. Only a backup does." },
  keep: { doc: "virtual-machines#delete-one", text: "The volumes and disks stay on this firewall as orphaned volumes and go on taking space. A container or virtual machine with the same name uses them again. Delete them later under Orphaned volumes." },
} satisfies Record<string, Topic>;
