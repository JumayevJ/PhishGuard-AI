import { lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import {
  BrowserRouter,
  Navigate,
  Outlet,
  Route,
  Routes,
} from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "./auth";
import { Loading } from "./components/ui";
import Layout from "./layout";
import { AuthPage, PublicPage, RecoveryPage } from "./pages/public";
import "./styles.css";
const Dashboard = lazy(() => import("./pages/dashboard"));
const Scanner = lazy(() => import("./pages/scanners"));
const History = lazy(() => import("./pages/history"));
const Result = lazy(() => import("./pages/result"));
const Intelligence = lazy(() =>
  import("./pages/platform").then((m) => ({ default: m.Intelligence })),
);
const Models = lazy(() =>
  import("./pages/platform").then((m) => ({ default: m.Models })),
);
const APIAccess = lazy(() =>
  import("./pages/platform").then((m) => ({ default: m.APIAccess })),
);
const Settings = lazy(() =>
  import("./pages/platform").then((m) => ({ default: m.Settings })),
);
const Admin = lazy(() =>
  import("./pages/platform").then((m) => ({ default: m.Admin })),
);
function Protected() {
  const { user, loading } = useAuth();
  return loading ? (
    <Loading />
  ) : user ? (
    <Outlet />
  ) : (
    <Navigate to="/login" replace />
  );
}
const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, staleTime: 30000, refetchOnWindowFocus: false },
  },
});
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={queryClient}>
    <BrowserRouter>
      <AuthProvider>
        <a href="#main-content" className="skip-link">
          Skip to content
        </a>
        <Suspense fallback={<Loading />}>
          <Routes>
            {["/", "/features", "/about", "/privacy", "/terms"].map((path) => (
              <Route key={path} path={path} element={<PublicPage />} />
            ))}
            {["/login", "/register"].map((path) => (
              <Route key={path} path={path} element={<AuthPage />} />
            ))}
            {["/forgot-password", "/reset-password", "/verify-email"].map(
              (path) => (
                <Route key={path} path={path} element={<RecoveryPage />} />
              ),
            )}
            <Route element={<Protected />}>
              <Route path="/app" element={<Layout />}>
                <Route index element={<Dashboard />} />
                <Route path="url" element={<Scanner kind="url" />} />
                <Route path="email" element={<Scanner kind="email" />} />
                <Route path="history" element={<History />} />
                <Route path="scans/:id" element={<Result />} />
                <Route path="intelligence" element={<Intelligence />} />
                <Route path="models" element={<Models />} />
                <Route path="api" element={<APIAccess />} />
                <Route path="profile" element={<Settings />} />
                <Route path="settings" element={<Settings />} />
                <Route path="admin" element={<Admin />} />
              </Route>
            </Route>
            <Route
              path="*"
              element={
                <div className="empty">
                  <h1>Page not found</h1>
                  <a href="/">Return home</a>
                </div>
              }
            />
          </Routes>
        </Suspense>
      </AuthProvider>
    </BrowserRouter>
  </QueryClientProvider>,
);
