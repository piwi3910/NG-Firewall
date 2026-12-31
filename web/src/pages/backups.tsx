import { useQuery } from "@tanstack/react-query";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import type { Field, Item } from "../form";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, CopyButton, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, nameColumn, nameField } from "./collections";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));
const types: Record<string, string> = { sftp: "SFTP, such as a NAS or server with SSH", webdav: "WebDAV, such as Nextcloud or a NAS", s3: "S3, such as Amazon, Backblaze or MinIO" };

const fields: Field[] = [
  nameField,
  { key: "type", label: "Kind of place", type: "choice", options: () => Object.entries(types).map(([value, label]) => ({ value, label })) },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: "With a port if it is not 22", show: is("sftp") },
  { key: "url", label: "Address of the folder", placeholder: "https://cloud.example.com/remote.php/dav/files/firewall/backups", show: is("webdav") },
  { key: "url", label: "Address of the service", placeholder: "https://s3.eu-central-1.amazonaws.com", show: is("s3") },
  { key: "bucket", label: "Bucket", show: is("s3") },
  { key: "region", label: "Region", placeholder: "us-east-1", show: is("s3") },
  { key: "folder", label: "Folder", placeholder: "backups/firewall", show: is("sftp", "s3"), help: "Empty means the first one the user sees. SFTP needs one that exists" },
  { key: "username", label: "User name", show: is("sftp", "webdav") },
  { key: "username", label: "Access key", show: is("s3") },
  { key: "password", label: "Password", type: "password", show: is("sftp"), help: "Without one, the firewall signs in with its own key, shown on this page" },
  { key: "password", label: "Password", type: "password", show: is("webdav") },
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
  { key: "certificate", label: "SHA-256 fingerprint of its certificate", show: is("webdav", "s3"), more: true, help: "Only for a server that made its own certificate" },
  disabledField,
];

export function Backups() {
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
      about="Stores a copy of the configuration somewhere else after every commit. Loading a copy on the History page brings it back, also on another machine."
      empty="No places yet. The configuration is only on this firewall."
      fresh={() => ({ name: "", type: "sftp", encrypt: "secrets" })}
      columns={[
        nameColumn,
        { head: "Place", cell: (i) => <span className="break-all">{String(i.server ?? i.url ?? "")}</span> },
        { head: "Keeps", cell: (i) => `${String(i.keep ?? 30)} copies` },
        {
          head: "Test", live: true,
          cell: (i) => (
            <Button className="whitespace-nowrap" disabled={!manage || copy.isPending || scope.kind === "shared"} onClick={() => copy.mutate(String(i.name))}>
              Store a copy now
            </Button>
          ),
        },
      ]}
      fields={fields}
    >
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
          <Panel title="Copies" className="mt-6">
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
            <Panel title="Key of this firewall" className="mt-6">
              <div className="space-y-2 p-5 text-sm">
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
