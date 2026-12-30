import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { type LucideIcon, Activity, ArrowLeftRight, BadgeCheck, Boxes, Building2, Cable, CalendarClock, Clock, Globe, HeartPulse, KeyRound, Layers2, LogOut, Menu, Moon, Network, Plug, Route as RouteIcon, ScrollText, Settings, Shield, Smartphone, Sun, Tags, Users as UsersIcon, X, Zap } from "lucide-react";
import { type ReactNode, StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes as Pages } from "react-router";
import { ApiError, home, take, useRights, useSession, useStatus } from "./api";
import { ScopeBanner, ScopeChoice } from "./central";
import { CommitBar } from "./commit";
import "./index.css";
import { Account, TwoFactor } from "./pages/account";
import { Audit, Devices, SignInSettings, Users } from "./pages/access";
import { Addresses, Dhcp, Interfaces, Nat, Policies, Routes, Services, Zones } from "./pages/collections";
import { Central } from "./pages/central";
import { Cluster } from "./pages/cluster";
import { History } from "./pages/history";
import { Actions, Monitors, Schedules } from "./pages/monitoring";
import { Overview } from "./pages/overview";
import { Certificates, PublishedServices } from "./pages/publish";
import { SignIn } from "./pages/signin";
import { System } from "./pages/system";
import { scope } from "./scope";
import { applyTheme, useTheme } from "./theme";
import { Button, IconButton, PageHead } from "./ui";

const menu: { to: string; label: string; icon: LucideIcon; page: ReactNode; group?: string; manage?: boolean; /** Can be shared with several firewalls. */ share?: boolean }[] = [
  { to: "/", label: "Overview", icon: Activity, page: <Overview /> },
  { to: "/policies", label: "Policies", icon: Shield, page: <Policies />, group: "Firewall", share: true },
  { to: "/nat", label: "NAT", icon: ArrowLeftRight, page: <Nat />, share: true },
  { to: "/addresses", label: "Address objects", icon: Tags, page: <Addresses />, share: true },
  { to: "/services", label: "Services", icon: Plug, page: <Services />, share: true },
  { to: "/published", label: "Published services", icon: Globe, page: <PublishedServices />, group: "Publishing" },
  { to: "/certificates", label: "Certificates", icon: BadgeCheck, page: <Certificates /> },
  { to: "/interfaces", label: "Interfaces", icon: Cable, page: <Interfaces />, group: "Network" },
  { to: "/zones", label: "Zones", icon: Boxes, page: <Zones /> },
  { to: "/routes", label: "Static routes", icon: RouteIcon, page: <Routes />, share: true },
  { to: "/dhcp", label: "DHCP", icon: Network, page: <Dhcp /> },
  { to: "/monitors", label: "Monitors", icon: HeartPulse, page: <Monitors />, share: true },
  { to: "/actions", label: "Actions", icon: Zap, page: <Actions />, share: true },
  { to: "/schedules", label: "Schedules", icon: CalendarClock, page: <Schedules />, share: true },
  { to: "/users", label: "Users and groups", icon: UsersIcon, page: <Users />, group: "Access", manage: true },
  { to: "/devices", label: "Devices", icon: Smartphone, page: <Devices /> },
  { to: "/sign-in", label: "Sign-in", icon: KeyRound, page: <SignInSettings />, manage: true, share: true },
  { to: "/audit", label: "Audit record", icon: ScrollText, page: <Audit />, manage: true },
  { to: "/system", label: "System", icon: Settings, page: <System />, group: "Firewall itself", share: true },
  { to: "/central", label: "Central management", icon: Building2, page: <Central /> },
  { to: "/cluster", label: "Cluster", icon: Layers2, page: <Cluster /> },
  { to: "/history", label: "History", icon: Clock, page: <History /> },
];

function Shell({ user }: { user: string }) {
  const cache = useQueryClient();
  const status = useStatus();
  const { look, manage } = useRights();
  const shown = menu.filter((m) => look && (manage || !m.manage) && (scope.kind !== "shared" || m.share));
  const leave = async () => {
    await take(home.DELETE("/session")).catch(() => {});
    await cache.resetQueries();
  };
  const { theme, toggle } = useTheme();
  const [open, setOpen] = useState(false); // the menu, on a small screen
  const name = scope.kind === "own" ? (status.data?.hostname ?? "NG Firewall") : scope.name;
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[var(--az-sidebar-w)_minmax(0,1fr)]">
      <aside className="az-sidebar max-md:h-auto max-md:w-full max-md:border-r-0 max-md:border-b max-md:px-4 max-md:py-3 md:sticky md:top-0 md:h-dvh md:overflow-y-auto">
        <div className="az-sidebar__brand flex items-center gap-3">
          <img src="/icon.svg" alt="" className="size-8" />
          <span className="min-w-0 flex-1 truncate text-base font-semibold" title={name}>
            {name}
          </span>
          <IconButton label={open ? "Close the menu" : "Open the menu"} aria-expanded={open} aria-controls="menu" className="md:hidden" onClick={() => setOpen(!open)}>
            {open ? <X size={18} /> : <Menu size={18} />}
          </IconButton>
        </div>
        <div id="menu" className={`md:flex md:flex-1 md:flex-col ${open ? "" : "max-md:hidden"}`}>
          <ScopeChoice />
          <nav aria-label="Main" className="mt-7 max-md:mt-3">
            <ul className="az-nav">
              {shown.map((m) => (
                <li key={m.to}>
                  {m.group && <p className="az-eyebrow mt-5 mb-2 px-3.5">{m.group}</p>}
                  <NavLink to={m.to} end={m.to === "/"} onClick={() => setOpen(false)} className={({ isActive }) => `az-nav__item hover:no-underline ${isActive ? "az-nav__item--active" : ""}`}>
                    <m.icon size={17} aria-hidden /> {m.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
          <div className="az-sidebar__foot pt-6">
            <div className="az-profile">
              <span className="az-avatar" aria-hidden>
                {user.slice(0, 2).toUpperCase()}
              </span>
              <span className="az-profile__meta">
                {scope.kind === "own" ? (
                  <NavLink to="/account" onClick={() => setOpen(false)} title="Your account">
                    <b>{user}</b>
                  </NavLink>
                ) : (
                  <b>{user}</b>
                )}
              </span>
              <IconButton label={theme === "dark" ? "Use light colours" : "Use dark colours"} onClick={toggle}>
                {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </IconButton>
              <IconButton label="Sign out" onClick={leave}>
                <LogOut size={15} />
              </IconButton>
            </div>
          </div>
        </div>
      </aside>
      <div className="min-w-0">
        <ScopeBanner />
        {look && <CommitBar />}
        <main className="mx-auto max-w-[var(--az-content-max)] p-5 md:p-9">
          <Pages>
            {shown.map((m) => (
              <Route key={m.to} path={m.to} element={m.page} />
            ))}
            {scope.kind === "own" && <Route path="/account" element={<Account />} />}
            {scope.kind === "shared" && look && <Route path="/" element={<Navigate to="/policies" replace />} />}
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
        <Button look="quiet" onClick={() => void take(home.DELETE("/session")).finally(() => cache.resetQueries())}>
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

applyTheme();

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <QueryClientProvider client={cache}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
