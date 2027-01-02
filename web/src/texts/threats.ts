import type { Topic } from "../help";

/** Help behind the question marks of pages/threats.tsx. */
export const texts = {
  threatBlocking: { doc: "threat-blocking", text: "IP reputation: drops traffic from and to addresses on threat feeds, before the policies are evaluated. Private addresses are never blocked.\n\nFeeds are downloaded after the commit and updated regularly. They need very little memory." },
  off: { doc: "threat-blocking", text: "Only the policies decide. Feeds can still be used in policies as address objects." },
  zones: { doc: "threat-blocking", text: "External zones. Inbound traffic from listed addresses is dropped there, and no other zone can connect to a listed address." },
  lists: { doc: "threat-blocking", text: "Address objects to block: the feeds above, and others, such as a feed of your own or a country object." },
  exceptions: { doc: "threat-blocking", text: "Allowlist: address objects that are never dropped here, also if a feed contains them. The policies still apply to them." },
  earlyDrop: { doc: "threat-blocking", text: "Drops packets with XDP in the driver of the network card, before the network stack, which saves much processor time in an attack. Automatic uses it where the driver supports it. Turn it off if the card misbehaves." },
} satisfies Record<string, Topic>;
