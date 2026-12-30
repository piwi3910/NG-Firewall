import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { type LucideIcon, Activity, AppWindow, ArrowLeftRight, AtSign, BadgeCheck, Bell, Boxes, Bug, Cable, CalendarClock, Cast, ChartNoAxesColumn, Clock, Container, Gauge, Globe, HeartPulse, KeyRound, Layers, List, LockOpen, LogOut, Menu, Moon, Network, Plug, Puzzle, Route as RouteIcon, ScrollText, Settings, Shield, Smartphone, Split, SquareTerminal, Stethoscope, Sun, Tags, Users as UsersIcon, Waypoints, X, Zap } from "lucide-react";
import { type ReactNode, StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes as Pages } from "react-router";
import { ApiError, client, take, useRights, useSession, useStatus } from "./api";
import { CommitBar } from "./commit";
import "./index.css";
import { Account, TwoFactor } from "./pages/account";
import { Audit, Devices, SignInSettings, Users } from "./pages/access";
import { Apps } from "./pages/apps";
import { Addresses, Dhcp, Interfaces, Nat, Policies, Routes, Services, Zones } from "./pages/collections";
import { Bastion } from "./pages/bastion";
import { Alerts } from "./pages/alerts";
import { Decryption, InstallCertificate } from "./pages/decryption";
import { History } from "./pages/history";
import { Ips } from "./pages/ips";
import { Log } from "./pages/log";
import { Containers, Modules } from "./pages/modules";
import { Actions, Monitors, Schedules } from "./pages/monitoring";
import { Discovery, DynamicDns, Shaping } from "./pages/home";
import { Overview } from "./pages/overview";
import { Certificates, PublishedServices } from "./pages/publish";
import { PolicyRoutes, Protocols, Vrfs } from "./pages/routing";
import { SignIn } from "./pages/signin";
import { System } from "./pages/system";
import { LiveTraffic, Troubleshoot } from "./pages/tools";
import { Vpn } from "./pages/vpn";
import { applyTheme, useTheme } from "./theme";
import { Button, IconButton, PageHead } from "./ui";

const menu: { to: string; label: string; icon: LucideIcon; page: ReactNode; group?: string; manage?: boolean }[] = [
  { to: "/", label: "Overview", icon: Activity, page: <Overview /> },
  { to: "/policies", label: "Policies", icon: Shield, page: <Policies />, group: "Firewall" },
  { to: "/nat", label: "NAT", icon: ArrowLeftRight, page: <Nat /> },
  { to: "/addresses", label: "Address objects", icon: Tags, page: <Addresses /> },
  { to: "/services", label: "Services", icon: Plug, page: <Services /> },
  { to: "/apps", label: "Apps", icon: AppWindow, page: <Apps /> },
  { to: "/ips", label: "Intrusion prevention", icon: Bug, page: <Ips /> },
  { to: "/decryption", label: "Decryption", icon: LockOpen, page: <Decryption /> },
  { to: "/log", label: "Log", icon: List, page: <Log /> },
  { to: "/published", label: "Published services", icon: Globe, page: <PublishedServices />, group: "Publishing" },
  { to: "/certificates", label: "Certificates", icon: BadgeCheck, page: <Certificates /> },
  { to: "/interfaces", label: "Interfaces", icon: Cable, page: <Interfaces />, group: "Network" },
  { to: "/zones", label: "Zones", icon: Boxes, page: <Zones /> },
  { to: "/routes", label: "Static routes", icon: RouteIcon, page: <Routes /> },
  { to: "/policy-routes", label: "Policy routes", icon: Split, page: <PolicyRoutes /> },
  { to: "/routing", label: "Routing protocols", icon: Waypoints, page: <Protocols /> },
  { to: "/vrfs", label: "VRFs", icon: Layers, page: <Vrfs /> },
  { to: "/dhcp", label: "DHCP", icon: Network, page: <Dhcp /> },
  { to: "/vpn", label: "VPN", icon: Globe, page: <Vpn /> },
  { to: "/shaping", label: "Traffic shaping", icon: Gauge, page: <Shaping /> },
  { to: "/dynamic-dns", label: "Dynamic DNS", icon: AtSign, page: <DynamicDns /> },
  { to: "/discovery", label: "Discovery and TV", icon: Cast, page: <Discovery /> },
  { to: "/live", label: "Live traffic", icon: ChartNoAxesColumn, page: <LiveTraffic />, group: "Diagnosis" },
  { to: "/troubleshoot", label: "Troubleshoot", icon: Stethoscope, page: <Troubleshoot /> },
  { to: "/alerts", label: "Alerts", icon: Bell, page: <Alerts /> },
  { to: "/monitors", label: "Monitors", icon: HeartPulse, page: <Monitors /> },
  { to: "/actions", label: "Actions", icon: Zap, page: <Actions /> },
  { to: "/schedules", label: "Schedules", icon: CalendarClock, page: <Schedules /> },
  { to: "/containers", label: "Containers", icon: Container, page: <Containers />, group: "Services" },
  { to: "/modules", label: "Modules", icon: Puzzle, page: <Modules /> },
  { to: "/users", label: "Users and groups", icon: UsersIcon, page: <Users />, group: "Access", manage: true },
  { to: "/devices", label: "Devices", icon: Smartphone, page: <Devices /> },
  { to: "/sign-in", label: "Sign-in", icon: KeyRound, page: <SignInSettings />, manage: true },
  { to: "/bastion", label: "SSH bastion", icon: SquareTerminal, page: <Bastion />, manage: true },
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
    await cache.resetQueries();
  };
  const { theme, toggle } = useTheme();
  const [open, setOpen] = useState(false); // the menu, on a small screen
  const name = status.data?.hostname ?? "NG Firewall";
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
                <NavLink to="/account" onClick={() => setOpen(false)} title="Your account">
                  <b>{user}</b>
                </NavLink>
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
        {look && <CommitBar />}
        <main className="mx-auto max-w-[var(--az-content-max)] p-5 md:p-9">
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

applyTheme();

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <QueryClientProvider client={cache}>
      <BrowserRouter>
        <Pages>
          <Route path="/certificate" element={<InstallCertificate />} />
          <Route path="*" element={<App />} />
        </Pages>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
