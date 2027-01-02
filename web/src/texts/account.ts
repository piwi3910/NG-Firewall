import type { Topic } from "../help";

/** Help behind the question marks of pages/account.tsx. */
export const texts = {
  code: { doc: "users", text: "The 6-digit time-based one-time password (TOTP) that your authenticator app shows now. It changes every 30 seconds, so check the clock of the phone if codes are refused." },
  new: { doc: "users", text: "At least 10 characters. Length matters more than special characters, so a passphrase or a password manager is best. Other sessions of yours have to sign in again." },
  sessionUsername: { doc: "users", text: "You are signed in through an external identity provider, which manages your password and MFA." },
} satisfies Record<string, Topic>;
