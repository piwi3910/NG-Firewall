import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { type LucideIcon, Activity, ArrowLeftRight, Boxes, Cable, Clock, LogOut, Network, Plug, Route as RouteIcon, Settings, Shield, Smartphone, ScrollText, KeyRound, Tags, Users as UsersIcon } from "lucide-react";
import { type ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes as Pages } from "react-router";
import { ApiError, client, take, useRights, useSession, useStatus } from "./api";
import { CommitBar } from "./commit";
import "./index.css";
import { Account, TwoFactor } from "./pages/account";
import { Audit, Devices, SignInSettings, Users } from "./pages/access";
import { Addresses, Dhcp, Interfaces, Nat, Policies, Routes, Services, Zones } from "./pages/collections";
import { History } from "./pages/history";
import { Overview } from "./pages/overview";
import { SignIn } from "./pages/signin";
import { System } from "./pages/system";
import { Button, PageHead } from "./ui";

const menu: { to: string; label: string; icon: LucideIcon; page: ReactNode; group?: string; manage?: boolean }[] = [
  { to: "/", label: "Overview", icon: Activity, page: <Overview /> },
  { to: "/policies", label: "Policies", icon: Shield, page: <Policies />, group: "Firewall" },
  { to: "/nat", label: "NAT", icon: ArrowLeftRight, page: <Nat /> },
  { to: "/addresses", label: "Address objects", icon: Tags, page: <Addresses /> },
  { to: "/services", label: "Services", icon: Plug, page: <Services /> },
  { to: "/interfaces", label: "Interfaces", icon: Cable, page: <Interfaces />, group: "Network" },
  { to: "/zones", label: "Zones", icon: Boxes, page: <Zones /> },
  { to: "/routes", label: "Static routes", icon: RouteIcon, page: <Routes /> },
  { to: "/dhcp", label: "DHCP", icon: Network, page: <Dhcp /> },
  { to: "/users", label: "Users and groups", icon: UsersIcon, page: <Users />, group: "Access", manage: true },
  { to: "/devices", label: "Devices", icon: Smartphone, page: <Devices /> },
  { to: "/sign-in", label: "Sign-in", icon: KeyRound, page: <SignInSettings />, manage: true },
  { to: "/audit", label: "Audit record", icon: ScrollText, page: <Audit />, manage: true },
  { to: "/system", label: "System", icon: Settings, page: <System />, group: "Firewall itself" },
  { to: "/history", label: "History", icon: Clock, page: <History /> },
];

function Shell({ user }: { user: string }) {
  const cache = useQueryClient();
  const status = useStatus();
  const { look, manage } = useRights();
  const shown = menu.filter((m) => look && (manage || !m.manage));
  const leave = async () => {
    await take(client.DELETE("/session")).catch(() => {});
    cache.clear();
  };
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[14rem_1fr]">
      <nav aria-label="Main" className="border-line bg-panel max-md:border-b md:sticky md:top-0 md:flex md:h-dvh md:flex-col md:overflow-y-auto md:border-r">
        <div className="flex items-center gap-2.5 px-4 py-4">
          <img src="/icon.svg" alt="" className="size-7" />
          <span className="truncate font-semibold">{status.data?.hostname ?? "NG Firewall"}</span>
        </div>
        <ul className="flex gap-1 px-2 max-md:overflow-x-auto max-md:pb-2 md:flex-1 md:flex-col md:gap-0.5">
          {shown.map((m) => (
            <li key={m.to}>
              {m.group && <p className="mt-4 mb-1 px-3 text-xs text-soft max-md:hidden">{m.group}</p>}
              <NavLink
                to={m.to}
                end={m.to === "/"}
                className={({ isActive }) => `flex min-h-9 items-center gap-2.5 rounded-md px-3 whitespace-nowrap ${isActive ? "bg-raised font-semibold text-accent" : "hover:bg-raised"}`}
              >
                <m.icon size={16} /> {m.label}
              </NavLink>
            </li>
          ))}
        </ul>
        <div className="flex items-center justify-between border-line px-4 py-2 md:border-t">
          <NavLink to="/account" className="truncate py-2 text-soft hover:text-ink">
            {user}
          </NavLink>
          <Button look="quiet" onClick={leave}>
            <LogOut size={16} /> Sign out
          </Button>
        </div>
      </nav>
      <div className="min-w-0">
        {look && <CommitBar />}
        <main className="mx-auto max-w-7xl p-5 md:p-8">
          <Pages>
            {shown.map((m) => (
              <Route key={m.to} path={m.to} element={m.page} />
            ))}
            <Route path="/account" element={<Account />} />
            {!look && <Route path="/" element={<Account />} />}
            <Route path="*" element={<PageHead title="Page not found" about="Choose a page from the menu." />} />
          </Pages>
        </main>
      </div>
    </div>
  );
}

function App() {
  const session = useSession();
  if (session.isPending) return null;
  if (!session.data) return <SignIn />;
  if (session.data.needsTwoFactor) {
    return (
      <main className="mx-auto max-w-xl space-y-5 p-5 md:p-8">
        <PageHead title="Set up your second factor" about="This firewall asks everyone with a password for a second factor." />
        <TwoFactor on={false} onDone={() => void cache.resetQueries()} />
        <Button look="quiet" onClick={() => void take(client.DELETE("/session")).finally(() => cache.resetQueries())}>
          <LogOut size={16} /> Sign out
        </Button>
      </main>
    );
  }
  return <Shell user={session.data.username} />;
}

const cache: QueryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1 } },
  queryCache: new QueryCache({
    // An ended session leads back to the sign-in page.
    onError: (e, q) => {
      if (e instanceof ApiError && e.status === 401 && q.queryKey[0] !== "session") cache.resetQueries({ queryKey: ["session"] });
      // The role changed, or a second factor became necessary.
      if (e instanceof ApiError && e.status === 403) void cache.invalidateQueries({ queryKey: ["session"] });
    },
  }),
});

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <QueryClientProvider client={cache}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
