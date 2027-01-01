import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { useLocation } from "react-router";
import { Button } from "./ui";

/** The program that this page runs. Its name changes with its content. */
const mine = document.querySelector<HTMLScriptElement>('script[type="module"][src]')?.getAttribute("src");

/**
 * An update of the firewall does not reach pages that are open already, and
 * many people never close them. So look whether the firewall has another
 * program now. Going to another page then loads it, and a button does so at once.
 */
export function Fresh({ keep }: { keep: boolean }) {
  const { pathname } = useLocation();
  const was = useRef(pathname);
  const old = useQuery({
    queryKey: ["program"],
    queryFn: async () => {
      const r = await fetch("/", { cache: "no-cache" });
      const page = r.ok ? await r.text() : "";
      // Another answer says nothing, and what was known before stays.
      if (!page.includes('type="module"')) throw new Error("not the web interface");
      return Boolean(mine) && !page.includes(`"${mine}"`);
    },
    refetchInterval: 60_000,
    refetchOnWindowFocus: true,
    retry: false,
  }).data;
  useEffect(() => {
    if (was.current === pathname) return;
    was.current = pathname;
    // An open dialog can hold what somebody typed.
    if (old && !keep && !document.querySelector("dialog[open]")) window.location.reload();
  }, [pathname, old, keep]);
  if (!old) return null;
  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line bg-raised px-4 py-2 md:px-6">
      <p>
        <strong>The firewall was updated.</strong> This page is still the one from before.
      </p>
      <Button look="main" onClick={() => window.location.reload()}>
        Load the new one
      </Button>
    </div>
  );
}
