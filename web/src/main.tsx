import { QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { Activity, ArrowLeftRight, Boxes, Cable, Clock, LogOut, Network, Plug, Route as RouteIcon, Settings, Shield, Tags } from "lucide-react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes as Pages } from "react-router";
import { ApiError, client, take, useSession, useStatus } from "./api";
import { CommitBar } from "./commit";
import "./index.css";
import { Addresses, Dhcp, Interfaces, Nat, Policies, Routes, Services, Zones } from "./pages/collections";
import { History } from "./pages/history";
import { Overview } from "./pages/overview";
import { SignIn } from "./pages/signin";
import { System } from "./pages/system";
import { Button, PageHead } from "./ui";

const menu = [
  { to: "/", label: "Overview", icon: Activity, page: <Overview /> },
  { to: "/policies", label: "Policies", icon: Shield, page: <Policies />, group: "Firewall" },
  { to: "/nat", label: "NAT", icon: ArrowLeftRight, page: <Nat /> },
  { to: "/addresses", label: "Address objects", icon: Tags, page: <Addresses /> },
  { to: "/services", label: "Services", icon: Plug, page: <Services /> },
  { to: "/interfaces", label: "Interfaces", icon: Cable, page: <Interfaces />, group: "Network" },
  { to: "/zones", label: "Zones", icon: Boxes, page: <Zones /> },
  { to: "/routes", label: "Static routes", icon: RouteIcon, page: <Routes /> },
  { to: "/dhcp", label: "DHCP", icon: Network, page: <Dhcp /> },
  { to: "/system", label: "System", icon: Settings, page: <System />, group: "Firewall itself" },
  { to: "/history", label: "History", icon: Clock, page: <History /> },
];

function Shell({ user }: { user: string }) {
  const cache = useQueryClient();
  const status = useStatus();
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
          {menu.map((m) => (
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
          <span className="text-soft">{user}</span>
          <Button look="quiet" onClick={leave}>
            <LogOut size={16} /> Sign out
          </Button>
        </div>
      </nav>
      <div className="min-w-0">
        <CommitBar />
        <main className="mx-auto max-w-7xl p-5 md:p-8">
          <Pages>
            {menu.map((m) => (
              <Route key={m.to} path={m.to} element={m.page} />
            ))}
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
  return <Shell user={session.data.username} />;
}

const cache: QueryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1 } },
  queryCache: new QueryCache({
    // An ended session leads back to the sign-in page.
    onError: (e, q) => {
      if (e instanceof ApiError && e.status === 401 && q.queryKey[0] !== "session") cache.resetQueries({ queryKey: ["session"] });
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
