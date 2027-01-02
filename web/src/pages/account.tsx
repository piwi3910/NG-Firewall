import { useId, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { renderSVG } from "uqr";
import { type Config, home, take, useAction, useSession } from "../api";
import { type Field, Input, type Item } from "../form";
import { Lines } from "../lines";
import { Button, Notice, PageHead, Panel } from "../ui";
import { Keys } from "./apikeys";

const none = {} as Config;
const codeField: Field = { key: "code", label: "One-time code (TOTP)", placeholder: "123456" };

function Password() {
  const [item, setItem] = useState<Item>({});
  const [done, setDone] = useState(false);
  const form = useId();
  const change = useAction(() => take(home.POST("/password", { body: { current: String(item.current ?? ""), new: String(item.new ?? "") } })));
  const differ = item.new !== item.again;
  const fields: Field[] = [
    { key: "current", label: "Current password", type: "password" },
    { key: "new", label: "New password", type: "password", help: "At least 10 characters" },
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

const useMe = (user: string) => useQuery({ queryKey: ["users"], queryFn: () => take(home.GET("/users")), select: (all) => all.find((u) => u.name === user) });

export function Account() {
  const session = useSession().data;
  const me = useMe(session?.username ?? "");
  if (!session) return null;
  if (!session.account) return <PageHead title={session.username} about="You signed in through an outside service. Your password and second factor are managed there." />;
  return (
    <>
      <PageHead title="Your account" about={session.username} />
      <div className="space-y-4">
        {me.data?.password && <Password />}
        {me.data && me.data.password && <TwoFactor on={me.data.twoFactor} />}
        <Keys user={session.username} />
      </div>
    </>
  );
}
