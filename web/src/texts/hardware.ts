import type { About } from "../help";

export const texts = {
  acceleration: { doc: "hardware#acceleration", text: "Hardware offloads and kernel fast paths, read from the drivers and the processor.\n- Active: in use now\n- Ready: starts as soon as a feature needs it\n- Off: supported, but a setting or another feature keeps it off. Details says why\n- Not available: this hardware or its driver lacks it" },
} satisfies Record<string, About>;
