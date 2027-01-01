import { useQuery } from "@tanstack/react-query";
import { Download, Undo2, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { ApiError, type Config, client, take, useAction, useHistory, useRights } from "../api";
import { Changes, GoBack } from "../commit";
import { Input, type Item } from "../form";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";

function Detail({ version, onBack, onClose }: { version: number; onBack?: () => void; onClose: () => void }) {
  const d = useQuery({ queryKey: ["version", version], queryFn: () => take(client.GET("/config/history/{version}", { params: { path: { version } } })) });
  return (
    <Dialog side title={`Version ${version}`} onClose={onClose}>
      {d.data ? (
        <div className="space-y-4">
          <p className="text-soft">
            {d.data.info.user}, {when(d.data.info.time)}
          </p>
          {d.data.info.comment && <p>{d.data.info.comment}</p>}
          {onBack && (
            <Button look="main" onClick={onBack}>
              <Undo2 size={16} /> Go back to this version
            </Button>
          )}
          <h3 className="text-sm font-medium text-ink-2">What this version changed</h3>
          <Changes list={d.data.changes} none="This version has no recorded changes." />
        </div>
      ) : (
        <p className="text-soft">{d.error?.message ?? "Loading…"}</p>
      )}
    </Dialog>
  );
}

const blank = {} as Config;

function Backup({ onClose }: { onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const save = useAction(async () => {
    const password = String(item.password ?? "");
    if (password !== String(item.again ?? "")) throw new ApiError("The passwords differ.", 0);
    const file = await take(client.POST("/config/backup", { body: { password } }));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([file.text], { type: "text/plain" }));
    a.download = file.name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  });
  return (
    <Dialog title="Download a backup" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(undefined, { onSuccess: onClose });
        }}
      >
        <p className="text-soft">The running configuration as a readable text file. Logs, recordings and the data of containers are not in it.</p>
        {save.error && <Notice tone="bad">{save.error.message}</Notice>}
        <Input
          field={{ key: "password", label: "Password for the file", type: "password", help: "At least 10 characters. It protects the secrets in the file, such as VPN keys. Without a password, only this firewall can read them, so the file is of little use after a new installation" }}
          item={item}
          config={blank}
          onChange={(password) => setItem({ ...item, password })}
        />
        <Input field={{ key: "again", label: "Repeat the password", type: "password" }} item={item} config={blank} onChange={(again) => setItem({ ...item, again })} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={save.isPending}>
            Download
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function Restore({ file, onClose }: { file: { name: string; text: string }; onClose: () => void }) {
  const [item, setItem] = useState<Item>({});
  const load = useAction(() => take(client.PUT("/config/draft/file", { body: { text: file.text, password: String(item.password ?? "") } })));
  const locked = file.text.includes("\n# Protected with a password, ");
  return (
    <Dialog title="Load a configuration file" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          load.mutate(undefined, { onSuccess: onClose });
        }}
      >
        <p className="text-soft">{file.name} replaces the draft. Nothing changes until you commit it. On another machine, the network ports can have other names, which you change before.</p>
        {load.error && <Notice tone="bad">{load.error.message}</Notice>}
        {locked && <Input field={{ key: "password", label: "Password the file was made with", type: "password" }} item={item} config={blank} onChange={(password) => setItem({ password })} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={load.isPending}>
            Load into draft
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function History() {
  const h = useHistory();
  const { manage, operate } = useRights();
  const [saving, setSaving] = useState(false);
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [back, setBack] = useState<number | null>(null);
  const running = h.data?.find((v) => v.current)?.version;
  return (
    <>
      <PageHead title="History" about="Every committed version. You can go back to any of them.">
        {manage && (
          <Button onClick={() => setSaving(true)}>
            <Download size={16} /> Download a backup
          </Button>
        )}
        {operate && (
          <Button onClick={() => input.current?.click()}>
            <Upload size={16} /> Load a file
          </Button>
        )}
        <input
          ref={input}
          type="file"
          aria-label="Configuration file"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            void f?.text().then((text) => setFile({ name: f.name, text }));
          }}
        />
      </PageHead>
      {h.error && <Notice tone="bad">{h.error.message}</Notice>}
      <Panel>
        <Table sorts head={["Version", "Time", "User", "Comment", ""]} empty="Nothing committed yet.">
          {(h.data ?? []).map((v) => (
            <tr key={v.version}>
              <Cell>
                <span className="mr-2 font-medium tabular-nums">{v.version}</span>
                {v.current && <Tag tone={v.confirmBy ? "warn" : "good"}>{v.confirmBy ? "waiting for confirmation" : "running"}</Tag>}
              </Cell>
              <Cell sort={v.time} className="whitespace-nowrap">{when(v.time)}</Cell>
              <Cell>{v.user}</Cell>
              <Cell>{v.comment}</Cell>
              <Cell className="w-0 py-1">
                <div className="flex justify-end gap-1 whitespace-nowrap">
                  {operate && !v.current && (
                    <Button look="quiet" onClick={() => setBack(v.version)}>
                      <Undo2 size={16} /> Go back to this version
                    </Button>
                  )}
                  <Button look="quiet" onClick={() => setOpen(v.version)}>
                    View
                  </Button>
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {saving && <Backup onClose={() => setSaving(false)} />}
      {file && <Restore file={file} onClose={() => setFile(null)} />}
      {open !== null && (
        <Detail
          version={open}
          onBack={
            operate && open !== running
              ? () => {
                  setBack(open);
                  setOpen(null);
                }
              : undefined
          }
          onClose={() => setOpen(null)}
        />
      )}
      {back !== null && <GoBack version={back} onClose={() => setBack(null)} />}
    </>
  );
}
