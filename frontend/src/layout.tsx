import { useState } from "react";
import { NavLink, Outlet, Link, useNavigate } from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  BookOpen,
  BrainCircuit,
  Globe,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Mail,
  Menu,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuth } from "./auth";
import { ErrorBox, Logo } from "./components/ui";
const links = [
  ["/app", "Overview", LayoutDashboard],
  ["/app/url", "URL Scanner", Link2],
  ["/app/email", "Email Scanner", Mail],
  ["/app/history", "Scan History", History],
  ["/app/intelligence", "Threat Intelligence", Globe],
  ["/app/models", "AI Models", BrainCircuit],
  ["/app/api", "API Access", BookOpen],
  ["/app/settings", "Settings", Settings],
] as const;
export default function Layout() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<unknown>();
  return (
    <div className="workspace">
      <aside className={open ? "sidebar open" : "sidebar"}>
        <Link to="/" className="brand">
          <Logo />
        </Link>
        <button
          className="mobile-close icon-button"
          onClick={() => setOpen(false)}
          aria-label="Close menu"
        >
          <X />
        </button>
        <div className="workspace-label">
          SECURITY WORKSPACE <span>PERSONAL</span>
        </div>
        <nav aria-label="Main navigation">
          {links.map(([path, label, Icon]) => (
            <NavLink
              key={path}
              to={path}
              end={path === "/app"}
              onClick={() => setOpen(false)}
            >
              <Icon size={18} />
              {label}
            </NavLink>
          ))}
          {auth.user?.role === "ADMIN" && (
            <NavLink to="/app/admin">
              <ShieldCheck size={18} />
              Administration
            </NavLink>
          )}
        </nav>
        <div className="sidebar-bottom">
          <div className="privacy-card">
            <ShieldCheck size={20} />
            <strong>Private by design</strong>
            <p>
              Links stay unopened.
              <br />
              Your email content stays yours.
            </p>
            <Link to="/privacy">
              Our privacy approach <ArrowUpRight size={14} />
            </Link>
          </div>
          <button
            className="user-chip"
            onClick={() => navigate("/app/settings")}
          >
            <span className="avatar">
              {auth.user?.username.slice(0, 2).toUpperCase()}
            </span>
            <span>
              <strong>{auth.user?.username}</strong>
              <small>{auth.user?.role.toLowerCase()} workspace</small>
            </span>
          </button>
        </div>
      </aside>
      <div className="main-shell">
        <div className="topbar">
          <button
            className="icon-button mobile-menu"
            onClick={() => setOpen(true)}
            aria-label="Open menu"
          >
            <Menu />
          </button>
          <span className="breadcrumb">
            Workspace <span>/</span> Security console
          </span>
          <div className="topbar-right">
            <span className="status-dot" />
            Offline analysis enabled
            <button
              className="icon-button"
              aria-label="Sign out"
              onClick={async () => {
                try {
                  await auth.logout();
                  navigate("/login");
                } catch (e) {
                  setError(e);
                }
              }}
            >
              <LogOut size={18} />
            </button>
          </div>
        </div>
        <main id="main-content">
          <ErrorBox error={error} />
          <Outlet />
        </main>
        <footer className="app-footer">
          <span>
            <Activity size={13} /> PhishGuard AI • Explainable security
          </span>
          <span>Static analysis. Informed decisions.</span>
        </footer>
      </div>
    </div>
  );
}
