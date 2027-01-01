import { useEffect, useRef, useState } from "react";
import { Button, Dialog, Notice } from "./ui";

type Rfb = InstanceType<typeof import("@novnc/novnc").default>;

/** Screen, keyboard and mouse of a virtual machine. */
export function MachineScreen({ name, onClose }: { name: string; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const screen = useRef<Rfb | null>(null);
  const [state, setState] = useState<"opening" | "open" | string>("opening");
  const [round, setRound] = useState(0);
  useEffect(() => {
    let gone = false;
    setState("opening");
    const start = async () => {
      // Only who opens a screen loads the program for it.
      const { default: RFB } = await import("@novnc/novnc");
      if (gone) return;
      const socket = new WebSocket(`${window.location.protocol === "http:" ? "ws" : "wss"}://${window.location.host}/api/v1/virtual-machines/${encodeURIComponent(name)}/screen`);
      let why = "";
      socket.addEventListener("close", (e) => (why = e.reason));
      const rfb = new RFB(box.current!, socket);
      screen.current = rfb;
      rfb.scaleViewport = true;
      rfb.background = "transparent";
      rfb.addEventListener("connect", () => setState("open"));
      rfb.addEventListener("disconnect", () => {
        screen.current = null;
        if (!gone) setState(why || "The screen is closed. The machine may be restarting.");
      });
    };
    start().catch(() => gone || setState("The screen cannot be loaded. Load the page again."));
    return () => {
      gone = true;
      screen.current?.disconnect();
      screen.current = null;
    };
  }, [name, round]);
  const open = state === "open";
  // Only once it shows. Without this, Escape would close the window instead of going to the machine.
  useEffect(() => {
    if (open) screen.current?.focus();
  }, [open]);
  return (
    <Dialog wide title={`Screen of ${name}`} onClose={onClose}>
      <div className="space-y-3">
        {state === "opening" && <p className="text-soft">Opening…</p>}
        {state !== "opening" && !open && (
          <Notice tone="warn">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex-1">{state}</span>
              <Button onClick={() => setRound(round + 1)}>Connect again</Button>
            </div>
          </Notice>
        )}
        <div ref={box} data-private className={`h-[min(68dvh,720px)] overflow-hidden border border-line bg-page ${open ? "" : "hidden"}`} />
        {open && (
          <div className="flex flex-wrap items-center gap-3">
            <Button
              onClick={() => {
                screen.current?.sendCtrlAltDel();
                screen.current?.focus();
              }}
            >
              Send Ctrl Alt Del
            </Button>
            <p className="text-xs text-soft">Keys go to the machine while its screen is selected.</p>
          </div>
        )}
      </div>
    </Dialog>
  );
}
