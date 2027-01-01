import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { client, samePath, take } from "./api";
import { live } from "./scope";
import { Switch, when } from "./ui";

/** What monitors, schedules and the watchdog turned on or off, until somebody or something puts it back. */
const useSwitched = () => useQuery({ queryKey: ["switched"], queryFn: () => take(client.GET("/status/switched")), refetchInterval: 15000, enabled: live });

/** A change of the draft that turns an entry on or off. On is how it is without the property. */
export function setOff(item: { disabled?: unknown }, off: boolean) {
  if (off) item.disabled = true;
  else delete item.disabled;
}

/** Dims a row that is off, but not its switch and buttons. Its first cell dims itself. */
export const offRow = (off: unknown) => (off ? "[&>td:not(:first-child):not(:last-child)]:opacity-50" : "");

/** Says that an entry is off, and which action did so. path is its place in the configuration. */
export function OffNote({ off, path, className = "" }: { off: boolean; path: string[]; className?: string }) {
  const by = useSwitched().data?.find((s) => s.path.length === path.length && samePath(s.path, path) && s.on === !off);
  if (!off && !by) return null;
  return (
    <span className={`text-xs text-soft ${className}`} title={by && when(by.time)}>
      turned {off ? "off" : "on"}
      {by && ` by ${by.by}`}
    </span>
  );
}

/** The first cell of a row, with a switch in front that turns the entry on or off. */
export function Turn({ name, off, path, disabled, onTurn, children }: { name: string; off: boolean; path: string[]; disabled: boolean; onTurn: (off: boolean) => void; children: ReactNode }) {
  return (
    <div className="flex items-start gap-2.5">
      <span className="flex h-6 shrink-0 items-center">
        <Switch on={!off} label={`${name} is used`} title={off ? "Turned off. Click to use it" : "In use. Click to turn it off"} disabled={disabled} onClick={() => onTurn(!off)} />
      </span>
      <div className="min-w-0 pt-0.5">
        <div className={off ? "opacity-50" : ""}>{children}</div>
        <OffNote off={off} path={path} />
      </div>
    </div>
  );
}
