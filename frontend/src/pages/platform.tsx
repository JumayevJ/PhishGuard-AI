import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  BrainCircuit,
  Globe,
  KeyRound,
  Plus,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Button, Empty, ErrorBox, Loading, PageTitle } from "../components/ui";
import type { Model, User } from "../types";

export function Intelligence() {
  const query = useQuery({
    queryKey: ["providers"],
    queryFn: () =>
      api<{ name: string; enabled: boolean; reason: string; status: string }[]>(
        "/threat-intelligence/providers",
      ),
  });
  return (
    <>
      <PageTitle
        eyebrow="ENRICHMENT"
        title="Threat Intelligence"
        description="Know exactly where your evidence comes from."
      />
      <ErrorBox error={query.error} />
      <div className="notice">
        <ShieldCheck size={20} />
        Your workspace runs offline analysis. No submitted data is sent to
        external providers.
      </div>
      <div className="provider-grid">
        {query.data?.map((x) => (
          <article className="panel" key={x.name}>
            <Globe size={24} />
            <h2>{x.name}</h2>
            <span className="chip">{x.status}</span>
            <p>{x.reason}</p>
          </article>
        ))}
      </div>
      <article className="panel">
        <h2>Operator configuration required</h2>
        <p>
          Provider integrations are not active in this release. Enabling one
          requires verified licensing, fixed outbound endpoints, privacy review,
          response validation and quota management. Local scans remain
          available.
        </p>
      </article>
    </>
  );
}
export function Models() {
  const query = useQuery({
    queryKey: ["models"],
    queryFn: () => api<Model[]>("/models/active"),
  });
  return (
    <>
      <PageTitle
        eyebrow="MODEL TRANSPARENCY"
        title="AI Models"
        description="Real model metadata. Explicit limitations. No invented confidence."
      />
      <ErrorBox error={query.error} />
      {query.isLoading ? (
        <Loading />
      ) : (
        <div className="provider-grid">
          {query.data?.map((m) => (
            <article className="panel" key={m.kind}>
              <BrainCircuit size={26} />
              <h2>
                {m.kind === "url" ? "URL classifier" : "Email classifier"}
              </h2>
              <span className="chip">
                {m.available ? "Trained model available" : "Heuristic-only"}
              </span>
              {m.metadata ? (
                <>
                  <p>Version: {String(m.metadata.version)}</p>
                  <p>Algorithm: {String(m.metadata.algorithm)}</p>
                  <h3>Held-out evaluation</h3>
                  <pre className="metadata">
                    {JSON.stringify(m.metadata.metrics, null, 2)}
                  </pre>
                  <h3>Global feature importance</h3>
                  <p>
                    Validation F1 decrease after permutation; this is a global
                    association, not an explanation of a particular message.
                  </p>
                  <pre className="metadata">
                    {JSON.stringify(
                      m.metadata.validation_permutation_importance ?? {},
                      null,
                      2,
                    )}
                  </pre>
                  <h3>Dataset provenance</h3>
                  <pre className="metadata">
                    {JSON.stringify(m.metadata.dataset, null, 2)}
                  </pre>
                </>
              ) : (
                <p>
                  No trained artifact is installed. Scans use explicit security
                  rules; no machine learning probability is reported.
                </p>
              )}
            </article>
          ))}
        </div>
      )}
      <div className="notice">
        Heuristic risk scores and model estimates are separate signals. Dataset
        performance does not guarantee real-world accuracy.
      </div>
    </>
  );
}
type Key = {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  expires_at: string;
  revoked: boolean;
};
export function APIAccess() {
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ["keys"],
    queryFn: () => api<Key[]>("/api-keys"),
  });
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  return (
    <>
      <PageTitle
        eyebrow="DEVELOPER TOOLS"
        title="API Access"
        description="Connect your own tools with scoped, revocable API keys."
      />
      <ErrorBox error={error || query.error} />
      <div className="detail-grid">
        <article className="panel">
          <h2>
            <KeyRound size={19} />
            Create an API key
          </h2>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              setBusy(true);
              try {
                const result = await api<{ key: string }>("/api-keys", {
                  method: "POST",
                  body: JSON.stringify({
                    name: data.get("name"),
                    expires_days: Number(data.get("days")),
                    scopes: data.getAll("scope"),
                  }),
                });
                setSecret(result.key);
                await client.invalidateQueries({ queryKey: ["keys"] });
              } catch (err) {
                setError(err);
              } finally {
                setBusy(false);
              }
            }}
          >
            <label>
              Key name
              <input
                name="name"
                placeholder="Local research notebook"
                maxLength={60}
                required
              />
            </label>
            <label>
              Expires in days
              <input
                name="days"
                type="number"
                defaultValue={30}
                min={1}
                max={365}
                required
              />
            </label>
            <div className="checks">
              <label>
                <input
                  type="checkbox"
                  name="scope"
                  value="scan:read"
                  defaultChecked
                />
                Read scans
              </label>
              <label>
                <input
                  type="checkbox"
                  name="scope"
                  value="scan:write"
                  defaultChecked
                />
                Create scans
              </label>
            </div>
            <Button disabled={busy}>
              <Plus size={16} />
              Create key
            </Button>
          </form>
          {secret && (
            <div className="secret-box" role="status">
              <strong>Copy this key now. It is shown only once.</strong>
              <code>{secret}</code>
              <Button className="secondary" onClick={() => setSecret("")}>
                I saved it — hide key
              </Button>
            </div>
          )}
        </article>
        <article className="panel">
          <h2>Use the versioned API</h2>
          <p>
            Pass a key in the Authorization header. Keys cannot change accounts,
            delete scans or access administration.
          </p>
          <pre className="metadata">
            {
              'POST /api/v1/scan/url\nAuthorization: Bearer <YOUR_KEY>\nContent-Type: application/json\n\n{"url":"https://example.com"}'
            }
          </pre>
          <a
            className="text-link"
            href="/docs"
            target="_blank"
            rel="noreferrer"
          >
            Open API documentation ↗
          </a>
          <p className="muted">
            Interactive documentation may be disabled by the production
            operator.
          </p>
        </article>
      </div>
      <article className="panel">
        <h2>Your API keys</h2>
        {query.data?.length ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Scopes</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {query.data.map((k) => (
                  <tr key={k.id}>
                    <td>{k.name}</td>
                    <td>
                      <code>{k.prefix}…</code>
                    </td>
                    <td>{k.scopes.join(", ")}</td>
                    <td>
                      {k.revoked
                        ? "Revoked"
                        : new Date(k.expires_at) < new Date()
                          ? "Expired"
                          : "Active"}
                    </td>
                    <td>
                      {!k.revoked && (
                        <button
                          className="icon-button"
                          aria-label={`Revoke ${k.name}`}
                          onClick={async () => {
                            if (!confirm(`Revoke ${k.name}?`)) return;
                            try {
                              await api(`/api-keys/${k.id}`, {
                                method: "DELETE",
                              });
                              await client.invalidateQueries({
                                queryKey: ["keys"],
                              });
                            } catch (e) {
                              setError(e);
                            }
                          }}
                        >
                          <Trash2 size={16} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="No API keys">
            Create a key when you are ready to integrate.
          </Empty>
        )}
      </article>
    </>
  );
}
export function Settings() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<unknown>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  async function run(fn: () => Promise<void>) {
    setError(null);
    setMessage("");
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageTitle
        eyebrow="YOUR WORKSPACE"
        title="Profile & Settings"
        description="Manage your identity, account security and data."
      />
      <ErrorBox error={error} />
      {message && (
        <div className="notice" role="status">
          {message}
        </div>
      )}
      <div className="detail-grid">
        <section className="panel">
          <h2>Profile</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              void run(async () => {
                await api("/auth/me", {
                  method: "PATCH",
                  body: JSON.stringify({ username: data.get("username") }),
                });
                await auth.reload();
                setMessage("Profile updated");
              });
            }}
          >
            <label>
              Display name
              <input
                name="username"
                defaultValue={auth.user?.username}
                minLength={2}
                maxLength={60}
                required
              />
            </label>
            <label>
              Email address
              <input value={auth.user?.email ?? ""} readOnly />
            </label>
            <Button disabled={busy}>Save profile</Button>
          </form>
          <p>
            Email status: {auth.user?.is_verified ? "Verified" : "Unverified"}
          </p>
          {!auth.user?.is_verified && (
            <Button
              className="secondary"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const r = await api<{ message: string }>(
                    "/auth/verification-email",
                    { method: "POST" },
                  );
                  setMessage(r.message);
                })
              }
            >
              Send verification email
            </Button>
          )}
          <small>
            Email delivery requires an operator-configured SMTP provider.
          </small>
        </section>
        <section className="panel">
          <h2>Change password</h2>
          <p>
            Changing your password signs out every session and revokes API keys.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              void run(async () => {
                await api("/auth/change-password", {
                  method: "POST",
                  body: JSON.stringify(Object.fromEntries(data)),
                });
                auth.clear();
                navigate("/login");
              });
            }}
          >
            <label>
              Current password
              <input
                name="current_password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={128}
              />
            </label>
            <label>
              New password
              <input
                name="new_password"
                type="password"
                minLength={12}
                maxLength={128}
                autoComplete="new-password"
                required
              />
            </label>
            <Button disabled={busy}>Change password</Button>
          </form>
        </section>
      </div>
      <section className="panel danger-zone-panel">
        <h2>Delete account</h2>
        <p>
          Permanently delete your account, sessions, API keys and saved scans.
          This cannot be undone.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            if (!confirm("Permanently delete your account and all scans?"))
              return;
            void run(async () => {
              await api("/auth/me", {
                method: "DELETE",
                body: JSON.stringify({ password: data.get("password") }),
              });
              auth.clear();
              window.location.replace("/");
            });
          }}
        >
          <label>
            Confirm password
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              required
              maxLength={128}
            />
          </label>
          <Button className="danger-button" disabled={busy}>
            Delete my account
          </Button>
        </form>
      </section>
    </>
  );
}
type Audit = {
  id: string;
  action: string;
  resource_id: string;
  created_at: string;
  metadata: Record<string, unknown>;
};
export function Admin() {
  const { user } = useAuth();
  const client = useQueryClient();
  const [page, setPage] = useState(1);
  const [tab, setTab] = useState("users");
  const [error, setError] = useState<unknown>();
  const [editing, setEditing] = useState<User | null>(null);
  const allowed = user?.role === "ADMIN";
  const users = useQuery({
    queryKey: ["admin-users", page],
    queryFn: () =>
      api<{ items: User[]; total: number }>(`/admin/users?page=${page}`),
    enabled: allowed,
  });
  const stats = useQuery({
    queryKey: ["admin-stats"],
    queryFn: () => api<Record<string, number>>("/admin/statistics"),
    enabled: allowed,
  });
  const health = useQuery({
    queryKey: ["admin-health"],
    queryFn: () => api<Record<string, unknown>>("/admin/system-health"),
    enabled: allowed,
  });
  const audit = useQuery({
    queryKey: ["audit", page],
    queryFn: () => api<Audit[]>(`/admin/audit-logs?page=${page}`),
    enabled: allowed,
  });
  if (!allowed) return <ErrorBox error="Administrator role required" />;
  return (
    <>
      <PageTitle
        eyebrow="PLATFORM OPERATIONS"
        title="Administration"
        description="Manage access and monitor operational health. Private email content is never exposed."
      />
      <ErrorBox
        error={
          error || users.error || stats.error || health.error || audit.error
        }
      />
      <div className="stats-grid">
        {Object.entries(stats.data ?? {}).map(([k, v]) => (
          <article className="stat-card" key={k}>
            <span>{k.replaceAll("_", " ")}</span>
            <strong>{v}</strong>
          </article>
        ))}
      </div>
      <div className="tabs">
        {["users", "system", "models", "audit"].map((x) => (
          <button
            key={x}
            className={tab === x ? "active" : ""}
            onClick={() => {
              setTab(x);
              setPage(1);
            }}
          >
            {x}
          </button>
        ))}
      </div>
      <section className="panel">
        {tab === "users" ? (
          <>
            <h2>User management</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {users.data?.items.map((u) => (
                    <tr key={u.id}>
                      <td>
                        {u.username}
                        <small>{u.email}</small>
                      </td>
                      <td>{u.role}</td>
                      <td>{u.is_active ? "Active" : "Disabled"}</td>
                      <td>
                        <Button
                          className="secondary"
                          disabled={u.id === user?.id}
                          onClick={() => setEditing(u)}
                        >
                          Manage
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : tab === "system" ? (
          <>
            <h2>System monitoring</h2>
            <pre className="metadata">
              {JSON.stringify(health.data, null, 2)}
            </pre>
            <Button className="secondary" onClick={() => void health.refetch()}>
              Refresh health
            </Button>
          </>
        ) : tab === "models" ? (
          <>
            <h2>Model management</h2>
            <p>
              Models are promoted through the operator CLI after trusted
              artifact validation. Public retraining and artifact uploads are
              intentionally unavailable.
            </p>
            <code>python -m app.cli register-model url</code>
          </>
        ) : (
          <>
            <h2>Audit logs</h2>
            {audit.data?.length ? (
              audit.data.map((a) => (
                <div className="indicator" key={a.id}>
                  <strong>{a.action}</strong>
                  <p>
                    {a.resource_id} · {new Date(a.created_at).toLocaleString()}
                  </p>
                  <code>{JSON.stringify(a.metadata)}</code>
                </div>
              ))
            ) : (
              <Empty title="No privileged changes">
                Audited actions appear here.
              </Empty>
            )}
          </>
        )}
        {["users", "audit"].includes(tab) && (
          <div className="pagination">
            <Button
              className="secondary"
              disabled={page === 1}
              onClick={() => setPage((v) => v - 1)}
            >
              Previous
            </Button>
            <span>Page {page}</span>
            <Button
              className="secondary"
              disabled={
                tab === "users"
                  ? page * 30 >= (users.data?.total ?? 0)
                  : (audit.data?.length ?? 0) < 50
              }
              onClick={() => setPage((v) => v + 1)}
            >
              Next
            </Button>
          </div>
        )}
      </section>
      {editing && (
        <div className="modal-backdrop">
          <section
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="manage-title"
          >
            <h2 id="manage-title">Manage {editing.username}</h2>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const data = new FormData(e.currentTarget);
                try {
                  await api(`/admin/users/${editing.id}`, {
                    method: "PATCH",
                    body: JSON.stringify({
                      role: data.get("role"),
                      is_active: data.get("active") === "on",
                      current_password: data.get("password"),
                    }),
                  });
                  setEditing(null);
                  await client.invalidateQueries();
                } catch (err) {
                  setError(err);
                  setEditing(null);
                }
              }}
            >
              <label>
                Role
                <select name="role" defaultValue={editing.role}>
                  {["USER", "ANALYST", "ADMIN"].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </label>
              <label className="check">
                <input
                  name="active"
                  type="checkbox"
                  defaultChecked={editing.is_active}
                />
                Account active
              </label>
              <label>
                Your administrator password
                <input
                  name="password"
                  type="password"
                  required
                  autoComplete="current-password"
                />
              </label>
              <p>
                This revokes the user's sessions and creates an audit record.
              </p>
              <div className="form-row">
                <Button
                  type="button"
                  className="secondary"
                  onClick={() => setEditing(null)}
                >
                  Cancel
                </Button>
                <Button>Confirm changes</Button>
              </div>
            </form>
          </section>
        </div>
      )}
    </>
  );
}
