import type { Topic } from "../help";

/** Help behind the question marks of pages/drives.tsx. */
export const texts = {
  drives: { doc: "drives", text: "Mirrors the system and its data on two drives (RAID 1), so that the firewall keeps running when one fails. A mirror does not replace a backup." },
} satisfies Record<string, Topic>;
