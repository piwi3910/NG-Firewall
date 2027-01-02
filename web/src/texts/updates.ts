import type { Topic } from "../help";

/** Help behind the question marks of pages/updates.tsx. */
export const texts = {
  updates: { doc: "updates", text: "Signed updates of Kuvryn Guard, the base OS and modules. An update that fails its health check is rolled back automatically." },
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
