import type { FileInfo } from "@devolutions/iron-remote-desktop-rdp";
import type { FileTransferProvider, IronError, UserInteraction } from "@devolutions/iron-remote-desktop";
import { ClipboardList, Download, Upload } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { socketAt } from "../src/vnc";
import { type App, SignIn, Warning } from "./parts";

type Rdp = typeof import("@devolutions/iron-remote-desktop-rdp");
type Provider = InstanceType<Rdp["RdpFileTransferProvider"]>;

/** Numbers of internal/portal/rdp.go. */
const troubles: Record<number, string> = {
  16384: "This computer does not answer. It may be off, or not allow remote desktop.",
  16385: "This computer does not speak RDP.",
  16386: "This computer refuses the kinds of sign-in that are safe here.",
  16387: "This computer has no network level authentication. Ask an administrator of the firewall.",
  16388: "This computer does not encrypt remote desktop with TLS.",
  16389: "This computer does not encrypt remote desktop with TLS 1.2 or newer.",
};

const closed = "The connection to the computer is closed.";

/** Why a computer does not open. Some only hang up after a wrong password. */
function explain(e: unknown) {
  const x = e as Partial<IronError>;
  if (typeof x?.kind !== "function") return "The program for this screen cannot be loaded. Load the page again.";
  const kind = x.kind();
  if (kind === 1 || kind === 2) return "The computer does not accept this username and password.";
  if (kind === 3) return "The computer does not let this account in with remote desktop.";
  if (kind === 4 || kind === 5) return troubles[x.rdcleanpathDetails?.()?.errorCode ?? 0] ?? "The firewall does not open this computer. Load the page again.";
  return "The computer ended the sign-in. Check the username and password, and whether this account may use remote desktop.";
}

/** An account as Windows writes it: name, DOMAIN\name or name@domain. */
function account(given: string) {
  const [domain, name] = given.split("\\");
  return name === undefined ? { username: given } : { username: name, domain };
}

/** Keyboards that Windows knows, by the language of the browser. Otherwise the computer uses its own. */
const keyboards: Record<string, number> = {
  cs: 0x405, da: 0x406, de: 0x407, "de-ch": 0x807, el: 0x408, "en-gb": 0x809, es: 0x40a, fi: 0x40b, fr: 0x40c, "fr-be": 0x80c, "fr-ch": 0x100c, hu: 0x40e,
  it: 0x410, ja: 0x411, nb: 0x414, "nl-be": 0x813, no: 0x414, pl: 0x415, pt: 0x816, "pt-br": 0x416, ro: 0x418, ru: 0x419, sk: 0x41b, sv: 0x41d, tr: 0x41f, uk: 0x422,
};

function keyboard() {
  const language = navigator.language.toLowerCase();
  return keyboards[language] ?? keyboards[language.split("-")[0]!];
}

/** How many pixels the computer should draw, so that text is sharp. Some computers only take even numbers. */
function sizeOf(box: HTMLElement) {
  const scale = Math.min(window.devicePixelRatio || 1, 3);
  const even = (n: number) => Math.min(8192, Math.max(200, Math.round(n * scale))) & ~1;
  return { width: even(box.clientWidth), height: even(box.clientHeight), percent: Math.max(100, Math.round(scale * 100)) };
}

function save(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
}

/** The screen of a computer with RDP. The program for it is WebAssembly, and only loads here. */
export function Desktop({ app }: { app: App }) {
  const box = useRef<HTMLDivElement>(null);
  const ui = useRef<UserInteraction | null>(null);
  const files = useRef<Provider | null>(null);
  const [given, setGiven] = useState<Record<string, string>>();
  const [state, setState] = useState<"asks" | "opening" | "open" | string>("asks");
  const [note, setNote] = useState("");
  const [offered, setOffered] = useState<FileInfo[]>([]);
  const open = state === "open";

  useEffect(() => {
    if (!given) return;
    const at = box.current!;
    let gone = false;
    let end = () => {};
    setState("opening");
    setNote("");
    setOffered([]);
    const start = async () => {
      const [rdp] = await Promise.all([import("@devolutions/iron-remote-desktop-rdp"), import("@devolutions/iron-remote-desktop")]);
      await rdp.init("ERROR");
      if (gone) return;
      const el = document.createElement("iron-remote-desktop") as HTMLElement & { module: unknown };
      el.setAttribute("scale", "fit");
      el.setAttribute("flexcenter", "true");
      el.style.cssText = "display:block;width:100%;height:100%";
      el.module = rdp.Backend;
      const ready = new Promise<UserInteraction>((done) => el.addEventListener("ready", (e) => done((e as CustomEvent<{ irgUserInteraction: UserInteraction }>).detail.irgUserInteraction), { once: true }));
      at.replaceChildren(el);
      end = () => el.remove();
      const u = await ready;
      if (gone) return;
      end = () => {
        ui.current = null;
        files.current = null;
        u.shutdown();
        el.remove();
      };
      if (app.files) {
        const provider = new rdp.RdpFileTransferProvider();
        provider.on("files-available", (list) => setOffered(list.filter((f) => !f.isDirectory)));
        provider.on("upload-progress", (p) => setNote(`Copying ${p.fileName}: ${Math.round(p.percentage)}%`));
        provider.on("upload-complete", (f) => setNote(`${f.name} is copied.`));
        provider.on("error", (x) => setNote(x.fileName ? `${x.fileName} could not be copied.` : "The files could not be copied."));
        // Its types keep two things private that the other package asks for.
        u.enableFileTransfer(provider as unknown as FileTransferProvider);
        files.current = provider;
      }
      const { width, height, percent } = sizeOf(at);
      const config = u
        .configBuilder()
        .withDestination(app.name)
        .withProxyAddress(socketAt(`/api/rdp?${new URLSearchParams({ name: app.name })}`))
        .withAuthToken("portal") // the firewall knows the user from the cookie
        .withDesktopSize({ width, height })
        .withExtension(rdp.credentialsCallback(() => ({ password: given.password ?? "", ...account(given.username ?? "") })))
        .withExtension(rdp.displayControl(true))
        .withExtension(rdp.desktopScaleFactor(percent))
        .withExtension(rdp.colorDepth(32));
      const layout = keyboard();
      if (layout) config.withExtension(rdp.keyboardLayout(layout));
      const session = await u.connect(config.build());
      if (gone) return u.shutdown();
      ui.current = u;
      setState("open");
      u.setVisibility(true);
      let later = 0;
      const resized = new ResizeObserver(() => {
        clearTimeout(later);
        later = window.setTimeout(() => {
          if (!at.clientHeight) return;
          const now = sizeOf(at);
          u.resize(now.width, now.height, now.percent);
        }, 400);
      });
      resized.observe(at);
      try {
        await session.run().catch(() => {});
        if (!gone) setState(closed);
      } finally {
        clearTimeout(later);
        resized.disconnect();
        ui.current = null;
      }
    };
    start().catch((e: unknown) => {
      if (!gone) setState(explain(e));
    });
    return () => {
      gone = true;
      end();
    };
  }, [given, app.name, app.files]);

  const upload = async () => {
    const provider = files.current;
    if (!provider) return;
    const list = await provider.showFilePicker({ multiple: true }).catch(() => []);
    if (!list.length) return;
    provider.uploadFiles(list).completion.catch(() => {}); // the event error says it
    setNote("Now paste in a folder on the computer, with Ctrl V.");
  };
  const download = async (f: FileInfo, n: number) => {
    setNote(`Copying ${f.name}…`);
    try {
      save(await files.current!.downloadFile(f, n).completion, f.name);
      setNote(`${f.name} is copied.`);
    } catch {
      setNote(`${f.name} could not be copied.`);
    }
  };
  const clipboard = async (what: "sendClipboardData" | "saveRemoteClipboardData") => {
    try {
      await ui.current?.[what]();
      setNote(what === "sendClipboardData" ? "Now paste on the computer." : "Copied to this device.");
    } catch {
      setNote(what === "sendClipboardData" ? "There is nothing to paste, or the browser does not allow it." : "Nothing new was copied on the computer, or the browser does not allow it.");
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 p-3">
      {state === "asks" && <SignIn app={app} wants={["username", "password"]} onAnswer={setGiven} />}
      {state === "opening" && <p className="text-soft">Opening…</p>}
      {!["asks", "opening", "open"].includes(state) && <Warning again={() => setState("asks")}>{state}</Warning>}
      <div ref={box} data-private className={`min-h-0 flex-1 overflow-hidden ${open ? "" : "invisible"} ${state === "asks" ? "absolute size-px" : ""}`} />
      {open && (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="az-btn az-btn--secondary" onClick={() => ui.current?.ctrlAltDel()}>
            Send Ctrl Alt Del
          </button>
          <button type="button" className="az-btn az-btn--secondary" onClick={() => ui.current?.metaKey()}>
            Windows key
          </button>
          <button type="button" className="az-btn az-btn--secondary" title="Chrome and Edge keep both clipboards the same by themselves" onClick={() => void clipboard("sendClipboardData")}>
            <ClipboardList size={16} aria-hidden /> Paste from this device
          </button>
          <button type="button" className="az-btn az-btn--secondary" onClick={() => void clipboard("saveRemoteClipboardData")}>
            Copy to this device
          </button>
          {app.files && (
            <button type="button" className="az-btn az-btn--secondary" onClick={() => void upload()}>
              <Upload size={16} aria-hidden /> Upload files
            </button>
          )}
          {offered.map((f, n) => (
            <button key={n} type="button" className="az-btn az-btn--secondary max-w-60" onClick={() => void download(f, n)}>
              <Download size={16} aria-hidden /> <span className="truncate">{f.name}</span>
            </button>
          ))}
          <span role="status" className="text-sm text-soft">
            {note || (app.files && "Files that you copy on the computer appear here.")}
          </span>
        </div>
      )}
    </div>
  );
}
