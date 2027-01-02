import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import { Input, type Field, type Item } from "../form";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, CopyButton, Dialog, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, nameColumn, nameField } from "./collections";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
export const types: Record<string, string> = {
  sftp: "SFTP, such as a NAS or server with SSH",
  ftps: "FTPS, an FTP server with encryption",
  ftp: "FTP without encryption, not recommended",
  smb: "SMB, a shared folder of Windows or a NAS",
  nfs: "NFS, a shared folder of Linux or a NAS",
  webdav: "WebDAV, such as Nextcloud or a NAS",
  s3: "S3, such as Amazon, Backblaze or MinIO",
  "google-drive": "Google Drive",
  onedrive: "Microsoft OneDrive",
  dropbox: "Dropbox",
};
const clouds = ["google-drive", "onedrive", "dropbox"];
export const isCloud = is(...clouds);

/** The settings of any place outside that takes copies. */
export const placeFields: Field[] = [
  nameField,
  { key: "type", label: "Kind of place", type: "choice", options: () => Object.entries(types).map(([value, label]) => ({ value, label })) },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "With a port if it is not 22", show: is("sftp") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "With a port if it is not 21. With port 990, the connection is encrypted from the start", show: is("ftps") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "Everybody on the way can read the password and the copies. Use this only inside your own network, and encrypt everything", show: is("ftp") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "With a port if it is not 445", show: is("smb") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "It must offer NFS version 3. Nothing is encrypted on the way", show: is("nfs") },
  { key: "share", label: "Shared folder", placeholder: "backups", help: "Only its name, without the server", show: is("smb") },
  { key: "share", label: "Exported path", placeholder: "/volume1/backups", help: "Allow the address of this firewall there", show: is("nfs") },
  { key: "url", label: "Address of the folder", placeholder: "https://cloud.example.com/remote.php/dav/files/firewall/backups", show: is("webdav") },
  { key: "url", label: "Address of the service", placeholder: "https://s3.eu-central-1.amazonaws.com", show: is("s3") },
  { key: "bucket", label: "Bucket", show: is("s3") },
  { key: "region", label: "Region", placeholder: "us-east-1", show: is("s3") },
  { key: "clientId", label: "Client ID", show: is("google-drive"), help: "From an OAuth client of the type TVs and Limited Input devices, which you make once in the Google Cloud console. The documentation shows the steps" },
  { key: "clientSecret", label: "Client secret", type: "password", show: is("google-drive") },
  { key: "clientId", label: "Application (client) ID", show: is("onedrive"), help: "From an app registration in Microsoft Entra that allows public client flows. The documentation shows the steps" },
  { key: "tenant", label: "Directory (tenant) ID", show: is("onedrive"), help: "Of your organization. Empty for a personal account" },
  { key: "clientId", label: "App key", show: is("dropbox"), help: "From an app with access to its own folder, which you make once in the Dropbox App Console. The documentation shows the steps" },
  { key: "folder", label: "Folder", placeholder: "backups/firewall", show: is("sftp", "ftps", "ftp", "s3"), help: "Empty means the first one the user sees. SFTP and FTP need one that exists" },
  { key: "folder", label: "Folder in it", placeholder: "firewall", show: is("smb", "nfs"), help: "One that exists. Empty means the shared folder itself" },
  { key: "folder", label: "Folder", placeholder: "Kuvryn Guard", show: is("google-drive"), help: "The firewall makes it" },
  { key: "folder", label: "Folder", show: is("onedrive", "dropbox"), help: "In the folder of the app. Empty means directly in there" },
  { key: "username", label: "User name", show: is("sftp", "ftps", "ftp", "webdav") },
  { key: "username", label: "User name", placeholder: "firewall", show: is("smb"), help: "In a Windows domain: DOMAIN\\user" },
  { key: "username", label: "Access key", show: is("s3") },
  { key: "password", label: "Password", type: "password", show: is("sftp"), help: "Without one, the firewall signs in with its own key, shown on this page" },
  { key: "password", label: "Password", type: "password", show: is("ftps", "ftp", "smb", "webdav") },
  { key: "password", label: "Secret key", type: "password", show: is("s3") },
  { key: "filePassword", label: "Password that protects the copies", type: "password", help: "At least 10 characters. You need it to use a copy, so keep it somewhere else too" },
  {
    key: "encrypt", label: "Encrypt", type: "choice",
    options: () => [
      { value: "secrets", label: "Only passwords and keys, the rest can be read" },
      { value: "everything", label: "Everything, for a place you do not run yourself" },
    ],
  },
  { key: "keep", label: "Copies to keep", type: "number", placeholder: "30" },
  { key: "hostKey", label: "Key of the server", placeholder: "ssh-ed25519 AAAA…", show: is("sftp"), more: true, help: "Empty means the one it shows first" },
  { key: "certificate", label: "SHA-256 fingerprint of its certificate", show: is("webdav", "s3", "ftps"), more: true, help: "Only for a server that made its own certificate" },
  disabledField,
];

const codeField: Field = { key: "code", label: "Code that the page shows at the end" };

/** Signs in with a browser that can be anywhere, since the firewall may have no public address. */
export function SignIn({ name, workloads, onClose }: { name: string; /** The place is for containers and virtual machines. */ workloads?: boolean; onClose: () => void }) {
  const [code, setCode] = useState("");
  const begin = useAction(() => take(client.POST("/tools/backup-sign-in", { body: { name, workloads } })));
  const finish = useAction((given?: string) => take(client.POST("/tools/backup-sign-in/finish", { body: { name, id: begin.data?.id ?? "", code: given, workloads } })));
  const { mutate: start } = begin;
  useEffect(() => start(undefined), [start]);
  const to = begin.data;
  const done = finish.data?.done ?? false;
  const error = begin.error ?? finish.error;
  const { mutate: look } = finish;
  const waiting = Boolean(to && !to.returnsCode && !done && !error);
  const asking = finish.isPending;
  useEffect(() => {
    if (!waiting || asking) return;
    const t = setTimeout(() => look(undefined), 5000);
    return () => clearTimeout(t);
  }, [waiting, asking, look]);
  return (
    <Dialog title={`Sign in for ${name}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          finish.mutate(code);
        }}
      >
        {error && <Notice tone="bad">{error.message}</Notice>}
        {begin.isPending && <p className="text-soft">Asking the service…</p>}
        {done && <Notice tone="good">Signed in. Commit the draft to start storing copies.</Notice>}
        {to && !done && (
          <>
            <p>
              Open{" "}
              <a className="break-all underline" href={to.address} target="_blank" rel="noreferrer">
                {to.returnsCode ? "this page of the service" : to.address}
              </a>{" "}
              on any device{to.code ? " and enter this code:" : ", allow the access, and copy the code it shows."}
            </p>
            {to.code && <p data-private className="rounded-md border border-line bg-panel p-3 text-center font-mono text-xl select-all">{to.code}</p>}
            {to.returnsCode && <Input field={codeField} item={{ code }} config={{} as never} onChange={(v) => setCode(String(v ?? ""))} />}
            {waiting && <p className="text-sm text-soft">Waiting for you to finish there. The code works until {when(to.expires)}.</p>}
          </>
        )}
        <div className="flex justify-end gap-2">
          {error && (
            <Button type="button" onClick={() => (setCode(""), finish.reset(), begin.mutate(undefined))}>
              Begin again
            </Button>
          )}
          {to?.returnsCode && !done ? (
            <Button look="main" type="submit" disabled={!code.trim() || finish.isPending}>
              Finish
            </Button>
          ) : (
            <Button look={done ? "main" : "plain"} type="button" onClick={onClose}>
              Close
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}

export const where = (i: Item) => (isCloud(i) ? types[String(i.type)] : [i.server ?? i.url, i.share].filter(Boolean).join(i.type === "nfs" ? ":" : "/"));

export function Backups() {
  const [signing, setSigning] = useState("");
  const { manage } = useRights();
  const status = useQuery({ queryKey: ["backups"], queryFn: () => take(client.GET("/status/backups")), refetchInterval: 5000, enabled: onFirewall });
  const copy = useAction((name: string) => take(client.POST("/tools/backup-copy", { body: { name } })));
  const forget = useAction((name: string) => take(client.DELETE("/tools/backup-key/{name}", { params: { path: { name } } })));
  const error = status.error ?? forget.error;
  return (
    <CollectionPage
      name="backups"
      noun="place"
      title="Backups"
      about="Stores a copy of the configuration of this firewall somewhere else after every commit. The data of containers and virtual machines has a backup of its own, on the page VM and pod backup. Loading a copy on the History page brings it back, also on another machine."
      empty="No places yet. The configuration is only on this firewall."
      fresh={() => ({ name: "", type: "sftp", encrypt: "secrets" })}
      columns={[
        nameColumn,
        { head: "Place", cell: (i) => <span className="break-all">{where(i)}</span> },
        { head: "Keeps", cell: (i) => `${String(i.keep ?? 30)} copies` },
        {
          head: "Test", live: true,
          cell: (i) => (
            <div className="flex flex-wrap gap-2">
              {(!isCloud(i) || Boolean(i.token)) && (
                <Button className="whitespace-nowrap" disabled={!manage || copy.isPending || scope.kind === "shared"} onClick={() => copy.mutate(String(i.name))}>
                  Store a copy now
                </Button>
              )}
              {isCloud(i) && (
                <Button className="whitespace-nowrap" look={i.token ? "quiet" : "main"} disabled={!manage || scope.kind === "shared"} onClick={() => setSigning(String(i.name))}>
                  {i.token ? "Sign in again" : "Sign in"}
                </Button>
              )}
            </div>
          ),
        },
      ]}
      fields={placeFields}
    >
      {signing && <SignIn name={signing} onClose={() => setSigning("")} />}
      <div className="mt-4 empty:hidden">
        {copy.isPending && <p className="text-sm text-soft">Storing a copy at {copy.variables}…</p>}
        {copy.isSuccess && <Notice tone="good">{`Stored as ${copy.data.file ?? "a new file"}.`}</Notice>}
        {copy.error && (
          <Notice tone="bad">
            {copy.variables}: {copy.error.message}
          </Notice>
        )}
      </div>
      {onFirewall && (
        <>
          {error && <Notice tone="bad">{error.message}</Notice>}
          <Panel title="Copies" className="mt-4">
            <Table head={["Place", "State", "Newest copy", "Copies", ""]} empty="A place appears here after the commit.">
              {(status.data?.places ?? []).map((p) => (
                <tr key={p.name}>
                  <Cell>{p.name}</Cell>
                  <Cell>
                    <Tag tone={p.error ? "bad" : p.current ? "good" : "warn"}>{p.error ? "fault" : p.current ? "up to date" : "waiting"}</Tag>
                    {p.error && <p className="mt-1 max-w-md text-xs break-words text-bad">{p.error}</p>}
                  </Cell>
                  <Cell>
                    {p.file ? (
                      <>
                        Version {p.version}, {when(p.time!)}
                        <p className="mt-0.5 font-mono text-xs break-all text-soft">{p.file}</p>
                      </>
                    ) : (
                      "none"
                    )}
                  </Cell>
                  <Cell>{p.copies ?? 0}</Cell>
                  <Cell>
                    {p.hostKey && manage && (
                      <Button look="quiet" title="Only when the server was installed again" disabled={forget.isPending} onClick={() => forget.mutate(p.name)}>
                        Forget the server key
                      </Button>
                    )}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          {status.data && (
            <Panel title="Key of this firewall" className="mt-4">
              <div className="space-y-2 p-4 text-sm">
                <p className="text-soft">For SFTP without a password. Put this line into the file .ssh/authorized_keys of the user on the server.</p>
                <p className="font-mono text-xs break-all">{status.data.publicKey}</p>
                <CopyButton text={status.data.publicKey} />
              </div>
            </Panel>
          )}
        </>
      )}
    </CollectionPage>
  );
}
