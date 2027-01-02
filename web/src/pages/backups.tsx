import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import { Input, type Field, type Item } from "../form";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, CopyButton, Dialog, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, nameColumn, nameField } from "./collections";
import { texts } from "../texts/backups";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
export const types: Record<string, string> = {
  sftp: "SFTP (SSH)",
  ftps: "FTPS (FTP over TLS)",
  ftp: "FTP (plaintext, not recommended)",
  smb: "SMB/CIFS",
  nfs: "NFS",
  webdav: "WebDAV",
  s3: "S3-compatible object storage",
  "google-drive": "Google Drive",
  onedrive: "Microsoft OneDrive",
  dropbox: "Dropbox",
};
const clouds = ["google-drive", "onedrive", "dropbox"];
export const isCloud = is(...clouds);

/** The settings of any place outside that takes copies. */
export const placeFields: Field[] = [
  nameField,
  { key: "type", label: "Protocol", help: texts.type, type: "choice", options: () => Object.entries(types).map(([value, label]) => ({ value, label })) },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server, show: is("sftp") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server2, show: is("ftps") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server3, show: is("ftp") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server4, show: is("smb") },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server5, show: is("nfs") },
  { key: "share", label: "Share", placeholder: "backups", help: texts.share, show: is("smb") },
  { key: "share", label: "Export path", placeholder: "/volume1/backups", help: texts.share2, show: is("nfs") },
  { key: "url", label: "URL", help: texts.url, placeholder: "https://cloud.example.com/remote.php/dav/files/firewall/backups", show: is("webdav") },
  { key: "url", label: "Endpoint URL", help: texts.url2, placeholder: "https://s3.eu-central-1.amazonaws.com", show: is("s3") },
  { key: "bucket", label: "Bucket", help: texts.bucket, show: is("s3") },
  { key: "region", label: "Region", help: texts.region, placeholder: "us-east-1", show: is("s3") },
  { key: "clientId", label: "Client ID", show: is("google-drive"), help: texts.clientId },
  { key: "clientSecret", label: "Client secret", help: texts.clientSecret, type: "password", show: is("google-drive") },
  { key: "clientId", label: "Application (client) ID", show: is("onedrive"), help: texts.clientId2 },
  { key: "tenant", label: "Directory (tenant) ID", show: is("onedrive"), help: texts.tenant },
  { key: "clientId", label: "App key", show: is("dropbox"), help: texts.clientId3 },
  { key: "folder", label: "Directory", placeholder: "backups/firewall", show: is("sftp", "ftps", "ftp", "s3"), help: texts.folder },
  { key: "folder", label: "Path prefix", placeholder: "firewall", show: is("smb", "nfs"), help: texts.folder2 },
  { key: "folder", label: "Directory", placeholder: "Kuvryn Guard", show: is("google-drive"), help: texts.folder3 },
  { key: "folder", label: "Directory", show: is("onedrive", "dropbox"), help: texts.folder4 },
  { key: "username", label: "Username", help: texts.username, show: is("sftp", "ftps", "ftp", "webdav") },
  { key: "username", label: "Username", placeholder: "firewall", show: is("smb"), help: texts.username2 },
  { key: "username", label: "Access key", help: texts.username3, show: is("s3") },
  { key: "password", label: "Password", type: "password", show: is("sftp"), help: texts.password },
  { key: "password", label: "Password", help: texts.password2, type: "password", show: is("ftps", "ftp", "smb", "webdav") },
  { key: "password", label: "Secret key", help: texts.password3, type: "password", show: is("s3") },
  { key: "filePassword", label: "Encryption passphrase", type: "password", help: texts.filePassword },
  {
    key: "encrypt", label: "Encrypt", help: texts.encrypt, type: "choice",
    options: () => [
      { value: "secrets", label: "Secrets only" },
      { value: "everything", label: "Entire file" },
    ],
  },
  { key: "keep", label: "Retention (copies)", help: texts.keep, type: "number", placeholder: "30" },
  { key: "hostKey", label: "Host key", placeholder: "ssh-ed25519 AAAA…", show: is("sftp"), more: true, help: texts.hostKey },
  { key: "certificate", label: "Certificate fingerprint (SHA-256)", show: is("webdav", "s3", "ftps"), more: true, help: texts.certificate },
  disabledField,
];

const codeField: Field = { key: "code", label: "Authorization code", help: texts.code };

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
              Start over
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
      noun="destination"
      title="Backups"
      about={texts.backups}
      empty="No destinations yet. The configuration is only on this firewall."
      fresh={() => ({ name: "", type: "sftp", encrypt: "secrets" })}
      columns={[
        nameColumn,
        { head: "Destination", cell: (i) => <span className="break-all">{where(i)}</span> },
        { head: "Retention", cell: (i) => `${String(i.keep ?? 30)} copies` },
        {
          head: "Test", live: true,
          cell: (i) => (
            <div className="flex flex-wrap gap-2">
              {(!isCloud(i) || Boolean(i.token)) && (
                <Button className="whitespace-nowrap" disabled={!manage || copy.isPending || scope.kind === "shared"} onClick={() => copy.mutate(String(i.name))}>
                  Back up now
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
          <Panel title="Backups" className="mt-4">
            <Table head={["Destination", "State", "Last backup", "Backups", ""]} empty="Destinations appear here after the commit.">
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
                      <Button look="quiet" title="Only if the server was reinstalled" disabled={forget.isPending} onClick={() => forget.mutate(p.name)}>
                        Clear host key
                      </Button>
                    )}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
          {status.data && (
            <Panel title="SSH public key of this firewall" about={{ doc: "configuration#store-copies-somewhere-else-by-itself", text: "Public key for SFTP without a password. Add this line to `~/.ssh/authorized_keys` of the user on the server." }} className="mt-4">
              <div className="space-y-2 p-4 text-sm">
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
