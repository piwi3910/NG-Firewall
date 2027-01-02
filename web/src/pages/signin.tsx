import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, type Config, home, take } from "../api";
import { type Field, Input, type Item } from "../form";
import { Button, Notice } from "../ui";

const refusals: Record<string, string> = {
  "no-role": "This account does not manage the firewall. Sign in on the SSL VPN portal instead",
  "not-allowed": "This account may not sign in here. Ask an administrator of the firewall",
  "no-email": "The service did not confirm your mail address",
  expired: "Signing in took too long. Try again",
  unreachable: "The firewall cannot reach the sign-in service. Sign in with a password on the firewall",
  failed: "The sign-in service did not let you in. Try again",
};

function refusal() {
  const code = new URLSearchParams(location.search).get("error");
  return code ? (refusals[code] ?? refusals.failed) : "";
}

export function SignIn() {
  const cache = useQueryClient();
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => take(home.GET("/setup")), retry: 2 });
  const [item, setItem] = useState<Item>({ username: "admin" });
  const [error, setError] = useState(refusal);
  const [needsCode, setNeedsCode] = useState(false);
  const outside = useQuery({ queryKey: ["sign-in"], queryFn: () => take(home.GET("/sign-in")) });
  const [busy, setBusy] = useState(false);
  const first = setup.data?.required === true;
  const fields: Field[] = first
    ? [
        { key: "code", label: "Setup code", help: "The screen connected to the firewall shows it" },
        { key: "password", label: "New password for admin", type: "password", help: "At least 10 characters" },
        { key: "again", label: "Repeat the password", type: "password" },
      ]
    : [
        { key: "username", label: "User name" },
        { key: "password", label: "Password", type: "password" },
        ...(needsCode ? [{ key: "code", label: "Code from your authenticator app", help: "Or one of your recovery codes" }] : []),
      ];
  const value = (k: string) => String(item[k] ?? "");
  const send = async () => {
    setError("");
    if (first && value("password") !== value("again")) return setError("The passwords differ");
    setBusy(true);
    try {
      if (first) await take(home.POST("/setup", { body: { code: value("code"), password: value("password") } }));
      const session = await take(home.POST("/session", { body: { username: first ? "admin" : value("username"), password: value("password"), code: value("code") || undefined } }));
      const { token: _, ...rest } = session;
      history.replaceState(null, "", location.pathname);
      cache.setQueryData(["session"], rest);
    } catch (e) {
      const ask = e instanceof ApiError && e.reason === "code-needed";
      if (ask) setNeedsCode(true);
      setError(ask ? "" : (e as Error).message);
      setBusy(false);
      void setup.refetch();
    }
  };
  return (
    <main className="grid min-h-dvh place-items-center p-4">
      <form
        className="az-card w-full max-w-md space-y-5 p-8 max-sm:p-6"
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
      >
        <div className="grid justify-items-center gap-4 text-center">
          <img src="/logo.webp" alt="" className="size-28" />
          {/* The logo says the name. */}
          <h1 className={first ? "font-display text-2xl leading-tight font-semibold tracking-[-0.035em]" : "sr-only"}>{first ? "Set up Kuvryn Guard" : "Kuvryn Guard"}</h1>
        </div>
        {(error || setup.error) && <Notice tone="bad">{error || setup.error?.message}</Notice>}
        {setup.data && (
          <>
            {fields.map((f) => (
              <Input key={f.key} field={f} item={item} config={{} as Config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
            ))}
            <Button look="main" type="submit" className="az-btn--lg w-full" disabled={busy}>
              {first ? "Set password and sign in" : "Sign in"}
            </Button>
            {!first &&
              outside.data?.map((o) => (
                <Button key={o.name} className="w-full" onClick={() => location.assign(`/api/v1/sign-in/${o.name}`)}>
                  Sign in with {o.label}
                </Button>
              ))}
          </>
        )}
      </form>
    </main>
  );
}
