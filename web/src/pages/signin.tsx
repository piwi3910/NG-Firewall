import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { type Config, client, take } from "../api";
import { type Field, Input, type Item } from "../form";
import { Button, Notice } from "../ui";

export function SignIn() {
  const cache = useQueryClient();
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => take(client.GET("/setup")), retry: 2 });
  const [item, setItem] = useState<Item>({ username: "admin" });
  const [error, setError] = useState("");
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
      ];
  const value = (k: string) => String(item[k] ?? "");
  const send = async () => {
    setError("");
    if (first && value("password") !== value("again")) return setError("The passwords differ");
    setBusy(true);
    try {
      if (first) await take(client.POST("/setup", { body: { code: value("code"), password: value("password") } }));
      const session = await take(client.POST("/session", { body: { username: first ? "admin" : value("username"), password: value("password") } }));
      cache.setQueryData(["session"], { username: session.username, expires: session.expires });
    } catch (e) {
      setError((e as Error).message);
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
        <div className="flex items-center gap-3">
          <img src="/icon.svg" alt="" className="size-10" />
          <h1 className="font-display text-2xl leading-tight font-semibold tracking-[-0.035em]">{first ? "Set up NG Firewall" : "NG Firewall"}</h1>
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
          </>
        )}
      </form>
    </main>
  );
}
