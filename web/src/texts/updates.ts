import type { Topic } from "../help";

/** Help behind the question marks of pages/updates.tsx. */
export const texts = {
  updates: { doc: "updates", text: "Signed updates of Kuvryn Guard, the base OS and modules. An update that fails its health check is rolled back automatically." },
  partitions: { doc: "updates#the-other-partition", text:
      "Two system partitions, A and B. The firewall runs from one. The other is the standby partition, with an earlier version or a copy of the running one.\n" +
      "- Updates without a restart change the active partition\n" +
      "- Updates with a restart are installed on the standby partition, which becomes active\n" +
      "- Switch to: restarts from the standby partition\n" +
      "- Synchronize: copies the running version to the standby partition now, and replaces the version there. Traffic goes on\n\n" +
      "Without Synchronize, the copy is made by the next update once the standby partition is five updates or a week behind. " +
      "Synchronize is not offered while an installed version waits for a restart, because that version would be lost." },
  channel: { doc: "updates#channels", text: 
      "Versions that this firewall gets:\n" +
      "- Every release: the default\n" +
      "- Major: only the first of each major version\n" +
      "- Security: only releases with security fixes for the version in use\n" +
      "- Nightly: also unreleased builds, for tests\n" +
      "\n" +
      "The base OS and modules have their own updates and do not depend on it.",
  },
  checkTime: { doc: "updates#set-times-and-automatic-updates", text: "Local time at which the firewall checks for versions. Empty checks once a day at no fixed time." },
  checkDays: { doc: "updates#set-times-and-automatic-updates", text: "Weekdays on which it checks. Empty means every day." },
  checkDuring: { doc: "time-ranges", text: "Checks only within these time ranges, in place of a time." },
  automatic: { doc: "updates#set-times-and-automatic-updates", text: 
      "- Notify only: the default\n" +
      "- Install: installs updates that need no restart, and prepares the others until you restart\n" +
      "- Install and restart: also restarts, which interrupts all traffic for some minutes\n" +
      "\n" +
      "A version that was rolled back is not tried again.",
  },
  installTime: { doc: "updates#set-times-and-automatic-updates", text: "Local time of the installation. Most versions need no restart. One that does interrupts all traffic for one or two minutes, unless a cluster takes over." },
  installDays: { doc: "updates#set-times-and-automatic-updates", text: "Weekdays on which updates may be installed. Empty means every day." },
  installDuring: { doc: "time-ranges", text: "Maintenance windows in place of a time. An installation begins only while one is active." },
  url: { doc: "updates#without-internet", text: "URL of your own update mirror. Empty uses the releases on GitHub. Updates have to be signed in any case." },
  disabled: { doc: "updates#without-internet", text: "Turns off all checks for new versions, for example in an isolated network. Security fixes then have to be installed by hand." },
} satisfies Record<string, Topic>;
