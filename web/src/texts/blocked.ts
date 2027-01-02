import type { Topic } from "../help";

/** Help behind the question marks of pages/blocked.tsx. */
export const texts = {
  automaticBlocklist: { doc: "automatic-blocks", text: "Blocks external sources for a limited time after brute force or attack attempts, comparable to fail2ban." },
  off: { doc: "automatic-blocks", text: "Repeated failed sign-ins only delay further attempts by some minutes." },
  on: { doc: "automatic-blocks", text: "Drops all traffic from and to the source, before the policies, until the time expires." },
  zones: { doc: "automatic-blocks", text: "External zones. Sources in other zones are never blocked here. For internal devices there is quarantine." },
  reasons: { doc: "automatic-blocks", text: 
      "Triggers:\n" +
      "- Sign-in: repeated failed sign-ins at the web interface, SSH or the SSH bastion\n" +
      "- Attack: a major or critical signature of intrusion prevention\n" +
      "\n" +
      "Empty uses sign-in only.",
  },
  minutes: { doc: "automatic-blocks", text: "Duration in minutes after the last attempt, 1 to 525600. The default is 60." },
  exceptions: { doc: "automatic-blocks", text: "Address objects that are never blocked, such as your office. Use it to make sure that you cannot lock yourself out." },
  address: { doc: "automatic-blocks", text: "IP address of the source, such as `203.0.113.5`.\n\nThe block takes effect at once, without a commit. To block a source permanently, use a policy." },
  minutes2: { doc: "automatic-blocks", text: "Duration in minutes. Empty uses the one in the settings." },
  text: { doc: "automatic-blocks", text: "Reason, for the log and the list." },
} satisfies Record<string, Topic>;
