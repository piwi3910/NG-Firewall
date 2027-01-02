import { useId, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { Link } from "react-router";
import { renderSVG } from "uqr";
import { type Config, home, take, useAction, useSession } from "../api";
import { type Field, Input, type Item } from "../form";
import { Lines } from "../lines";
import { Button, Cell, IconButton, Notice, PageHead, Panel, Table, when } from "../ui";
import { roles } from "./access";
import { texts } from "../texts/account";

const none = {} as Config;
const codeField: Field = { key: "code", label: "One-time code (TOTP)", help: texts.code, placeholder: "123456" };

function Password() {
  const [item, setItem] = useState<Item>({});
  const [done, setDone] = useState(false);
  const form = useId();
  const change = useAction(() => take(home.POST("/password", { body: { current: String(item.current ?? ""), new: String(item.new ?? "") } })));
  const differ = item.new !== item.again;
  const fields: Field[] = [
    { key: "current", label: "Current password", type: "password" },
    { key: "new", label: "New password", type: "password", help: texts.new },
    { key: "again", label: "Confirm new password", type: "password" },
  ];
  return (
    <Panel
      title="Password"
      actions={
        <Button type="submit" form={form} disabled={!item.current || !item.new || differ || change.isPending}>
          Change password
        </Button>
      }
    >
      <form
        id={form}
        className="@container space-y-3 px-4 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          change.mutate(undefined, { onSuccess: () => (setItem({}), setDone(true)) });
        }}
      >
        {change.error && <Notice tone="bad">{change.error.message}</Notice>}
        {done && <Notice tone="good">Password changed. Other sessions are signed out.</Notice>}
        <Lines fields={fields}>
          {(f) => <Input key={f.key} field={f} item={item} config={none} onChange={(v) => (setDone(false), setItem({ ...item, [f.key]: v }))} problems={f.key === "again" && item.again && differ ? ["The passwords differ"] : []} />}
        </Lines>
      </form>
    </Panel>
  );
}

/** Sets up or turns off the second factor. onDone runs after the user saw the recovery codes. */
export function TwoFactor({ on, onDone }: { on: boolean; onDone?: () => void }) {
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<{ secret: string; url: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const off = useAction(() => take(home.DELETE("/two-factor", { body: { code } })));
  const run = async (f: () => Promise<void>) => {
    setError("");
    setBusy(true);
    await f().catch((e: Error) => setError(e.message));
    setBusy(false);
  };
  const input = <Input field={codeField} item={{ code }} config={none} onChange={(v) => setCode(String(v))} />;
  return (
    <Panel title="Multi-factor authentication (MFA)">
      <div className="space-y-4 p-4">
        {(error || off.error) && <Notice tone="bad">{error || off.error?.message}</Notice>}
        {recovery ? (
          <>
            <Notice tone="good">MFA is enabled.</Notice>
            <p>Keep these codes in a safe place. Each works once if you lose the app. They are not shown again.</p>
            <pre data-private className="rounded-md bg-raised p-3">{recovery.join("\n")}</pre>
            <div className="flex justify-end">
              <Button look="main" onClick={() => (setRecovery(null), setSetup(null), setCode(""), onDone?.())}>
                I have saved the recovery codes
              </Button>
            </div>
          </>
        ) : setup ? (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => setRecovery((await take(home.PUT("/two-factor", { body: { code } }))).codes));
            }}
          >
            <p>Scan the QR code with an authenticator app (TOTP), then enter the code.</p>
            <img alt="QR code for an authenticator app" className="size-48 rounded-md" src={`data:image/svg+xml,${encodeURIComponent(renderSVG(setup.url, { border: 2 }))}`} />
            <p className="text-soft">
              Or enter the secret manually: <code data-private className="break-all">{setup.secret}</code>
            </p>
            {input}
            <div className="flex justify-end">
              <Button look="main" type="submit" disabled={!code || busy}>
                Enable
              </Button>
            </div>
          </form>
        ) : on ? (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              off.mutate(undefined, { onSuccess: () => setCode("") });
            }}
          >
            <p>Signing in with your password also needs a code from your authenticator app.</p>
            {input}
            <div className="flex justify-end">
              <Button look="danger" type="submit" disabled={!code || off.isPending}>
                Disable
              </Button>
            </div>
          </form>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="min-w-0 flex-1 basis-60">With a second factor, a stolen password is not enough to sign in. You need an authenticator app on your phone.</p>
              <Button look="main" disabled={busy} onClick={() => void run(async () => setSetup(await take(home.POST("/two-factor"))))}>
                Set up
              </Button>
            </div>
          </>
        )}
      </div>
    </Panel>
  );
}

function Tokens({ user }: { user: string }) {
  const me = useMe(user);
  const [item, setItem] = useState<Item>({});
  const [made, setMade] = useState("");
  const add = useAction(() =>
    take(home.POST("/users/{name}/tokens", { params: { path: { name: user } }, body: { name: String(item.name ?? ""), role: (item.role as "viewer" | undefined) || undefined, days: (item.days as number | undefined) || undefined } })),
  );
  const drop = useAction((token: string) => take(home.DELETE("/users/{name}/tokens/{token}", { params: { path: { name: user, token } } })));
  const fields: Field[] = [
    { key: "name", label: "Name", help: texts.name, placeholder: "backup-script" },
    { key: "role", label: "Maximum role", help: texts.role, type: "choice", none: "Same as your role", options: () => roles },
    { key: "days", label: "Lifetime (days)", help: texts.days, type: "number", placeholder: "Until you delete it" },
  ];
  return (
    <Panel title="API tokens" actions={<Link to="/api-docs" className="text-sm text-link">API documentation</Link>}>
      <Table head={["Name", "Role", "Expires", "Last used", ""]} empty="None. A token lets a program use the API as you.">
        {(me.data?.tokens ?? []).map((t) => (
          <tr key={t.name}>
            <Cell>{t.name}</Cell>
            <Cell>{t.role ?? "yours"}</Cell>
            <Cell>{t.expires ? when(t.expires) : "never"}</Cell>
            <Cell>{t.lastUsed ? when(t.lastUsed) : "—"}</Cell>
            <Cell className="w-0 py-1">
              <IconButton label={`Delete ${t.name}`} disabled={drop.isPending} onClick={() => drop.mutate(t.name)}>
                <Trash2 size={16} />
              </IconButton>
            </Cell>
          </tr>
        ))}
      </Table>
      <form
        className="@container space-y-4 border-t border-line p-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(undefined, { onSuccess: (t) => (setMade(t.token), setItem({})) });
        }}
      >
        {(add.error ?? drop.error) && <Notice tone="bad">{(add.error ?? drop.error)?.message}</Notice>}
        {made && (
          <Notice tone="good">
            Copy the token now. It is not shown again.
            <code data-private className="mt-1 block break-all">{made}</code>
          </Notice>
        )}
        <Lines fields={fields}>
          {(f) => <Input key={f.key} field={f} item={item} config={none} onChange={(v) => (setMade(""), setItem({ ...item, [f.key]: v }))} />}
        </Lines>
        <div className="flex justify-end">
          <Button type="submit" disabled={!item.name || add.isPending}>
            Create token
          </Button>
        </div>
      </form>
    </Panel>
  );
}

const useMe = (user: string) => useQuery({ queryKey: ["users"], queryFn: () => take(home.GET("/users")), select: (all) => all.find((u) => u.name === user) });

export function Account() {
  const session = useSession().data;
  const me = useMe(session?.username ?? "");
  if (!session) return null;
  if (!session.account) return <PageHead title={session.username} about={texts.sessionUsername} />;
  return (
    <>
      <PageHead title="Your account" about={session.username} />
      <div className="space-y-4">
        {me.data?.password && <Password />}
        {me.data && me.data.password && <TwoFactor on={me.data.twoFactor} />}
        <Tokens user={session.username} />
      </div>
    </>
  );
}
