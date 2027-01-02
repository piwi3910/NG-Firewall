import type { Topic } from "../help";

/** Help behind the question marks of pages/signin.tsx. */
export const texts = {
  code: { doc: "install#5-first-sign-in", text: "One-time code from the local console of the firewall. It proves physical access." },
  password: { doc: "install#5-first-sign-in", text: "Password of the user `admin`, at least 10 characters. Use a password manager." },
  code2: { doc: "users", text: "Time-based one-time password (TOTP) from the authenticator app, or one of the recovery codes, each of which works once." },
} satisfies Record<string, Topic>;
