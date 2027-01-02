import type { Topic } from "../help";

/** Help behind the question marks of pages/account.tsx. */
export const texts = {
  code: { doc: "users", text: "The 6-digit time-based one-time password (TOTP) that your authenticator app shows now. It changes every 30 seconds, so check the clock of the phone if codes are refused." },
  new: { doc: "users", text: "At least 10 characters. Length matters more than special characters, so a passphrase or a password manager is best. Other sessions of yours have to sign in again." },
  name: { text: "What the token is for, such as `backup-script` or `prometheus`. The audit log shows it with every change made with the token." },
  role: { doc: "users", text: "Limits the token to a lower role than your own. Give a program only what it needs, such as `viewer` to read or `metrics` for Prometheus. Without a choice it has the same role as you, and loses it when you do." },
  days: { doc: "users", text: "Number of days until the token expires. Empty means that it is valid until you delete it. Programs send a token as `Authorization: Bearer <token>`, and the CLI reads it from `KVGUARD_TOKEN`." },
  sessionUsername: { doc: "users", text: "You are signed in through an external identity provider, which manages your password and MFA." },
} satisfies Record<string, Topic>;
