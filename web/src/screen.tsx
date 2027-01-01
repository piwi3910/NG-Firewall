import { useRef } from "react";
import { Button, Dialog, Notice } from "./ui";
import { useVnc } from "./vnc";

/** Screen, keyboard and mouse of a virtual machine. */
export function MachineScreen({ name, onClose }: { name: string; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const { screen, state, again } = useVnc(box, `/api/v1/virtual-machines/${encodeURIComponent(name)}/screen`, "The screen is closed. The machine may be restarting.");
  const open = state === "open";
  return (
    <Dialog wide title={`Screen of ${name}`} onClose={onClose}>
      <div className="space-y-3">
        {state === "opening" && <p className="text-soft">Opening…</p>}
        {state !== "opening" && !open && (
          <Notice tone="warn">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex-1">{state}</span>
              <Button onClick={again}>Connect again</Button>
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
