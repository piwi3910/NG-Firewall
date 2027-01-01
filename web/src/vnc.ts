import { type RefObject, useEffect, useRef, useState } from "react";

type Rfb = InstanceType<typeof import("@novnc/novnc").default>;

/** The address of a WebSocket on the server of this page. */
export const socketAt = (path: string) => `${window.location.protocol === "http:" ? "ws" : "wss"}://${window.location.host}${path}`;

/**
 * Shows a screen in a box, connected to a WebSocket. The state is "opening", "open" or why it is not open. `wants` has
 * what the computer asks for before it shows anything, for `answer`.
 */
export function useVnc(box: RefObject<HTMLDivElement | null>, path: string, closed: string) {
  const screen = useRef<Rfb | null>(null);
  const [state, setState] = useState<"opening" | "open" | string>("opening");
  const [wants, setWants] = useState<string[]>([]);
  const [round, setRound] = useState(0);
  useEffect(() => {
    let gone = false;
    setState("opening");
    setWants([]);
    const start = async () => {
      // Only who opens a screen loads the program for it.
      const { default: RFB } = await import("@novnc/novnc");
      if (gone) return;
      const socket = new WebSocket(socketAt(path));
      let why = "";
      socket.addEventListener("close", (e) => (why ||= e.reason));
      const rfb = new RFB(box.current!, socket);
      screen.current = rfb;
      rfb.scaleViewport = true;
      rfb.background = "transparent";
      rfb.addEventListener("connect", () => setState("open"));
      rfb.addEventListener("credentialsrequired", (e) => setWants((e as CustomEvent<{ types: string[] }>).detail.types));
      rfb.addEventListener("securityfailure", () => (why = "The computer does not accept this password."));
      rfb.addEventListener("disconnect", () => {
        screen.current = null;
        if (gone) return;
        setWants([]);
        setState(why || closed);
      });
    };
    start().catch(() => gone || setState("The screen cannot be loaded. Load the page again."));
    return () => {
      gone = true;
      screen.current?.disconnect();
      screen.current = null;
    };
  }, [box, path, closed, round]);
  const open = state === "open";
  // Only once it shows. Without this, Escape would close the window instead of going to the computer.
  useEffect(() => {
    if (open) screen.current?.focus();
  }, [open]);
  const answer = (given: Record<string, string>) => {
    setWants([]);
    screen.current?.sendCredentials(given as { username: string; password: string; target: string });
  };
  return { screen, state, wants, answer, again: () => setRound((n) => n + 1) };
}
