import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { type LucideIcon, Activity, AppWindow, ArrowLeftRight, AtSign, BadgeCheck, Ban, BatteryCharging, Bell, Boxes, Bug, Building2, Cable, CalendarClock, Cast, ChartNoAxesColumn, Clock, Container, Download, Funnel, Gauge, Globe, HeartPulse, KeyRound, Layers, Layers2, List, LockOpen, LogOut, MapPinned, Menu, Moon, Network, OctagonX, Plug, Puzzle, Radar, Radio, Route as RouteIcon, ScrollText, Settings, Shield, ShieldAlert, ShieldBan, SlidersHorizontal, Smartphone, Sparkles, Split, SquareTerminal, Stethoscope, Store, Sun, Tag, Tags, Users as UsersIcon, Waypoints, Wifi, Workflow, X, Zap } from "lucide-react";
import { type ReactNode, StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes as Pages } from "react-router";
import { ApiError, home, take, useRights, useSession, useStatus } from "./api";
import { Global, ScopeBanner, ScopeChoice } from "./central";
import { CommitBar } from "./commit";
import "./index.css";
import { Account, TwoFactor } from "./pages/account";
import { Audit, Devices, SignInSettings, Users } from "./pages/access";
import { Assistant, AssistantSettings } from "./pages/assistant";
import { Apps } from "./pages/apps";
import { Addresses, Dhcp, Interfaces, Nat, Policies, Routes, Zones } from "./pages/collections";
import { Central } from "./pages/central";
import { Cluster } from "./pages/cluster";
import { Bastion } from "./pages/bastion";
import { RadiusPage } from "./pages/radius";
import { Guests } from "./pages/guests";
import { Alerts } from "./pages/alerts";
import { Dns } from "./pages/dns";
import { Decryption, InstallCertificate } from "./pages/decryption";
import { History } from "./pages/history";
import { Ips } from "./pages/ips";
import { Log } from "./pages/log";
import { Catalog } from "./pages/catalog";
import { Containers, Modules } from "./pages/modules";
import { Actions, Monitors, Schedules } from "./pages/monitoring";
import { Discovery, DynamicDns, Shaping } from "./pages/home";
import { Overview } from "./pages/overview";
import { AddressPlan } from "./pages/plan";
import { Certificates, PublishedServices } from "./pages/publish";
import { Services } from "./pages/services";
import { useServices } from "./services";
import { PolicyRoutes, Protocols, Vrfs } from "./pages/routing";
import { Sdwan } from "./pages/sdwan";
import { TrafficTags } from "./pages/tags";
import { SignIn } from "./pages/signin";
import { System } from "./pages/system";
import { TelemetryPage } from "./pages/telemetry";
import { Blocked } from "./pages/blocked";
import { Decoy } from "./pages/decoy";
import { Quarantine } from "./pages/quarantine";
import { Threats } from "./pages/threats";
import { Updates } from "./pages/updates";
import { type Kind, Makers } from "./making";
import { scope } from "./scope";
import { Ups } from "./pages/ups";
import { LiveTraffic, Troubleshoot } from "./pages/tools";
import { Vpn } from "./pages/vpn";
import { WebFirewall } from "./pages/webfirewall";
import { applyTheme, useTheme } from "./theme";
import { Button, IconButton, PageHead } from "./ui";

const menu: { to: string; label: string; icon: LucideIcon; page: ReactNode; group?: string; manage?: boolean; /** Can be shared with several firewalls. */ share?: boolean; /** Parts of the configuration that this page edits. */ of?: string[] }[] = [
  { to: "/", label: "Overview", icon: Activity, page: <Overview /> },
  { to: "/policies", label: "Policies", icon: Shield, page: <Policies />, group: "Firewall", share: true, of: ["policies"] },
  { to: "/nat", label: "NAT", icon: ArrowLeftRight, page: <Nat />, share: true, of: ["sourceNat", "destinationNat", "nat64"] },
  { to: "/addresses", label: "Address objects", icon: Tags, page: <Addresses />, share: true, of: ["addresses"] },
  { to: "/services", label: "Services", icon: Plug, page: <Services />, share: true, of: ["services"] },
  { to: "/tags", label: "Traffic tags", icon: Tag, page: <TrafficTags />, share: true, of: ["tags", "tagging"] },
  { to: "/apps", label: "Apps", icon: AppWindow, page: <Apps />, share: true, of: ["apps", "system"] },
  { to: "/ips", label: "Intrusion prevention", icon: Bug, page: <Ips />, share: true, of: ["ips"] },
  { to: "/decryption", label: "Decryption", icon: LockOpen, page: <Decryption />, share: true, of: ["decryption"] },
  { to: "/threats", label: "Threat blocking", icon: ShieldBan, page: <Threats />, share: true, of: ["threatBlocking"] },
  { to: "/quarantine", label: "Quarantine", icon: OctagonX, page: <Quarantine />, share: true, of: ["quarantine"] },
  { to: "/decoy", label: "Decoy", icon: Radar, page: <Decoy />, share: true, of: ["decoy"] },
  { to: "/blocked", label: "Automatic blocks", icon: Ban, page: <Blocked />, share: true, of: ["blockAttackers"] },
  { to: "/log", label: "Log", icon: List, page: <Log /> },
  { to: "/published", label: "Published services", icon: Globe, page: <PublishedServices />, group: "Publishing", share: true, of: ["publishedServices"] },
  { to: "/web-firewall", label: "Web firewall", icon: ShieldAlert, page: <WebFirewall />, share: true, of: ["webFirewall"] },
  { to: "/certificates", label: "Certificates", icon: BadgeCheck, page: <Certificates />, share: true, of: ["certificates", "acme", "dnsAccounts"] },
  { to: "/interfaces", label: "Interfaces", icon: Cable, page: <Interfaces />, group: "Network" },
  { to: "/zones", label: "Zones", icon: Boxes, page: <Zones /> },
  { to: "/routes", label: "Static routes", icon: RouteIcon, page: <Routes />, share: true, of: ["routes"] },
  { to: "/policy-routes", label: "Policy routes", icon: Split, page: <PolicyRoutes />, share: true, of: ["policyRoutes"] },
  { to: "/routing", label: "Routing protocols", icon: Waypoints, page: <Protocols />, share: true, of: ["routing"] },
  { to: "/sdwan", label: "SD-WAN", icon: Workflow, page: <Sdwan />, share: true, of: ["sdwan"] },
  { to: "/vrfs", label: "VRFs", icon: Layers, page: <Vrfs /> },
  { to: "/address-plan", label: "Address plan", icon: MapPinned, page: <AddressPlan /> },
  { to: "/dhcp", label: "DHCP", icon: Network, page: <Dhcp />, share: true, of: ["dhcp", "dhcpRelay"] },
  { to: "/dns", label: "DNS", icon: Funnel, page: <Dns />, share: true, of: ["dns", "dnsFilter"] },
  { to: "/vpn", label: "VPN", icon: Globe, page: <Vpn /> },
  { to: "/shaping", label: "Traffic shaping", icon: Gauge, page: <Shaping />, share: true, of: ["shaping", "deviceLimits"] },
  { to: "/dynamic-dns", label: "Dynamic DNS", icon: AtSign, page: <DynamicDns />, share: true, of: ["dynamicDns"] },
  { to: "/discovery", label: "Discovery and TV", icon: Cast, page: <Discovery />, share: true, of: ["mdns", "igmpProxy"] },
  { to: "/live", label: "Live traffic", icon: ChartNoAxesColumn, page: <LiveTraffic />, group: "Diagnosis" },
  { to: "/troubleshoot", label: "Troubleshoot", icon: Stethoscope, page: <Troubleshoot /> },
  { to: "/alerts", label: "Alerts", icon: Bell, page: <Alerts />, share: true, of: ["alerts"] },
  { to: "/monitors", label: "Monitors", icon: HeartPulse, page: <Monitors />, share: true, of: ["monitors"] },
  { to: "/actions", label: "Actions", icon: Zap, page: <Actions />, share: true, of: ["actions"] },
  { to: "/schedules", label: "Schedules", icon: CalendarClock, page: <Schedules />, share: true, of: ["schedules"] },
  { to: "/catalog", label: "App catalogue", icon: Store, page: <Catalog />, group: "Services" },
  { to: "/containers", label: "Containers", icon: Container, page: <Containers />, share: true, of: ["containers"] },
  { to: "/modules", label: "Modules", icon: Puzzle, page: <Modules /> },
  { to: "/users", label: "Users and groups", icon: UsersIcon, page: <Users />, group: "Access", manage: true, share: true, of: ["groups"] },
  { to: "/devices", label: "Devices", icon: Smartphone, page: <Devices />, share: true, of: ["devices"] },
  { to: "/guests", label: "Guest Wi-Fi", icon: Wifi, page: <Guests />, share: true, of: ["guestAccess"] },
  { to: "/sign-in", label: "Sign-in", icon: KeyRound, page: <SignInSettings />, manage: true, share: true, of: ["signIn"] },
  { to: "/radius", label: "Wi-Fi accounts", icon: Wifi, page: <RadiusPage />, share: true, of: ["radius", "radiusClients", "networkAccounts"] },
  { to: "/bastion", label: "SSH bastion", icon: SquareTerminal, page: <Bastion />, manage: true, share: true, of: ["bastion", "sshServers"] },
  { to: "/audit", label: "Audit record", icon: ScrollText, page: <Audit />, manage: true },
  { to: "/assistant", label: "Assistant", icon: Sparkles, page: <Assistant />, group: "Assistant", manage: true },
  { to: "/assistant-settings", label: "Assistant settings", icon: SlidersHorizontal, page: <AssistantSettings />, manage: true, share: true, of: ["assistant"] },
  { to: "/system", label: "System", icon: Settings, page: <System />, group: "Firewall itself", share: true, of: ["system", "ntp"] },
  { to: "/ups", label: "Battery backup", icon: BatteryCharging, page: <Ups /> },
  { to: "/updates", label: "Updates", icon: Download, page: <Updates />, share: true, of: ["updates"] },
  { to: "/central", label: "Central management", icon: Building2, page: <Central /> },
  { to: "/cluster", label: "Cluster", icon: Layers2, page: <Cluster /> },
  { to: "/telemetry", label: "Telemetry", icon: Radio, page: <TelemetryPage />, share: true, of: ["telemetry"] },
  { to: "/history", label: "History", icon: Clock, page: <History /> },
];

/** The pages with the dialogs that menus open to add what is not there yet. */
const makers: Record<Kind, string> = {
  addresses: "/addresses", services: "/services", zones: "/zones", interfaces: "/interfaces", subnets: "/address-plan", vrfs: "/vrfs", users: "/users", groups: "/users",
  devices: "/devices", tags: "/tags", apps: "/apps", monitors: "/monitors", actions: "/actions", certificates: "/certificates", dnsAccounts: "/certificates", "sdwan.lines": "/sdwan", "sdwan.qualities": "/sdwan",
};

function Shell({ user }: { user: string }) {
  const cache = useQueryClient();
  useServices(); // the menus of all pages show them
  const status = useStatus();
  const { look, operate, manage } = useRights();
  const shown = menu.filter((m) => look && (manage || !m.manage) && (scope.kind !== "shared" || m.share));
  const maker = (kind: Kind) => {
    if (!operate) return null;
    // Lines belong to one firewall.
    if (scope.kind === "shared" && (kind === "sdwan.lines" || !menu.some((m) => m.of?.includes(kind.split(".")[0]!)))) return null;
    return shown.find((m) => m.to === makers[kind])?.page;
  };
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
      <Makers value={maker}>
      <div className="min-w-0">
        <ScopeBanner />
        {look && <CommitBar />}
        <main className="mx-auto max-w-[var(--az-content-max)] p-5 md:p-9">
          <Pages>
            {shown.map((m) => (
              <Route
                key={m.to}
                path={m.to}
                element={
                  <>
                    {m.of && <Global of={m.of} />}
                    {m.page}
                  </>
                }
              />
            ))}
            {scope.kind === "own" && <Route path="/account" element={<Account />} />}
            {scope.kind === "shared" && look && <Route path="/" element={<Navigate to="/policies" replace />} />}
            {!look && <Route path="/" element={<Account />} />}
            <Route path="/dns-filtering" element={<Navigate to="/dns" replace />} />
            <Route path="*" element={<PageHead title="Page not found" about="Choose a page from the menu." />} />
          </Pages>
        </main>
      </div>
      </Makers>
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
        <Pages>
          <Route path="/certificate" element={<InstallCertificate />} />
          <Route path="*" element={<App />} />
        </Pages>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
