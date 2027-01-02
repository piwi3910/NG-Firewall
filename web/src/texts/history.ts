import type { Topic } from "../help";

/** Help behind the question marks of pages/history.tsx. */
export const texts = {
  history: { doc: "configuration#versions", text: "All committed versions of the configuration. Compare them, or roll back to any of them. A rollback is a new commit." },
  password: { doc: "configuration#make-a-copy", text: "Passphrase that encrypts the secrets in the file, such as VPN keys, at least 10 characters. Without one, only this firewall can read them, so the file is of little use after a new installation." },
  password2: { doc: "configuration#use-a-copy", text: "Passphrase with which the file was exported." },
} satisfies Record<string, Topic>;
