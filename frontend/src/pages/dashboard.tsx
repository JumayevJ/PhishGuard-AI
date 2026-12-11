import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  Cell,
  Pie,
  PieChart,
} from "recharts";
import {
  ArrowRight,
  ArrowUpRight,
  Link2,
  Mail,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api";
import { useAuth } from "../auth";
import {
  Badge,
  Button,
  Empty,
  ErrorBox,
  Loading,
  PageTitle,
} from "../components/ui";
import type { Overview, ScanList } from "../types";

export default function Dashboard() {
  const { user } = useAuth();
  const overview = useQuery({
    queryKey: ["overview"],
    queryFn: () => api<Overview>("/analytics/overview"),
  });
  const trends = useQuery({
    queryKey: ["trends"],
    queryFn: () => api<{ date: string; scans: number }[]>("/analytics/trends"),
  });
  const risks = useQuery({
    queryKey: ["risks"],
    queryFn: () =>
      api<{ name: string; value: number }[]>("/analytics/risk-distribution"),
  });
  const scans = useQuery({
    queryKey: ["recent"],
    queryFn: () => api<ScanList>("/scans?size=5"),
  });
  const indicators = useQuery({
    queryKey: ["indicators"],
    queryFn: () =>
      api<{ name: string; count: number }[]>("/analytics/indicators"),
  });
  return (
    <>
      <PageTitle
        eyebrow="SECURITY OVERVIEW"
        title={`Welcome back, ${user?.username}.`}
        description="A clear view of your investigations and the signals that matter."
        action={
          <Button asChild>
            <Link to="/app/url">
              <ScanLine size={17} />
              New scan
            </Link>
          </Button>
        }
      />
      <ErrorBox
        error={
          overview.error ||
          trends.error ||
          risks.error ||
          scans.error ||
          indicators.error
        }
      />
      <section className="stats-grid">
        {[
          [
            ScanLine,
            "Total scans",
            overview.data?.total_scans,
            "All your investigations",
          ],
          [
            Link2,
            "URL analyses",
            overview.data?.url_scans,
            "Destinations inspected",
          ],
          [
            Mail,
            "Email analyses",
            overview.data?.email_scans,
            "Messages reviewed",
          ],
          [
            ShieldAlert,
            "High-risk findings",
            overview.data?.high_risk,
            "High risk + likely phishing",
          ],
        ].map(([Icon, label, value, sub]) => {
          const I = Icon as typeof ScanLine;
          return (
            <article className="stat-card" key={String(label)}>
              <div>
                <span>{String(label)}</span>
                <I size={19} />
              </div>
              <strong>{value === undefined ? "—" : String(value)}</strong>
              <small>{String(sub)}</small>
            </article>
          );
        })}
      </section>
      <section className="quick-scans">
        <Link to="/app/url">
          <span className="quick-icon">
            <Link2 />
          </span>
          <div>
            <h3>Investigate a URL</h3>
            <p>Inspect a destination before you click.</p>
          </div>
          <ArrowUpRight size={20} />
        </Link>
        <Link to="/app/email">
          <span className="quick-icon blue">
            <Mail />
          </span>
          <div>
            <h3>Analyze an email</h3>
            <p>Uncover the signs behind a message.</p>
          </div>
          <ArrowUpRight size={20} />
        </Link>
      </section>
      <section className="chart-grid">
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Scan activity</h2>
              <p>Your investigations over time</p>
            </div>
            <span className="chip">Last 14 days</span>
          </div>
          {trends.isLoading ? (
            <Loading />
          ) : (
            <div className="chart" aria-label="Daily scan count">
              <ResponsiveContainer width="100%" height={230}>
                <AreaChart
                  data={trends.data ?? []}
                  margin={{ top: 12, right: 12, left: -25, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="area" x1="0" y1="0" x2="0" y2="1">
                      <stop
                        offset="0%"
                        stopColor="#45d6b1"
                        stopOpacity={0.25}
                      />
                      <stop offset="100%" stopColor="#45d6b1" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#223040" vertical={false} />
                  <XAxis
                    dataKey="date"
                    tickFormatter={(v) => v.slice(5)}
                    tick={{ fill: "#8493a7", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    minTickGap={28}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "#8493a7", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      background: "#101b2a",
                      border: "1px solid #2a3a4d",
                      borderRadius: 8,
                      color: "#e6edf5",
                    }}
                  />
                  <Area
                    isAnimationActive={false}
                    type="monotone"
                    dataKey="scans"
                    stroke="#45d6b1"
                    strokeWidth={2}
                    fill="url(#area)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </article>
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Risk distribution</h2>
              <p>Based on your saved scans</p>
            </div>
            <ShieldCheck size={19} />
          </div>
          {risks.data?.length ? (
            <>
              <div className="donut">
                <ResponsiveContainer width="100%" height={175}>
                  <PieChart>
                    <Pie
                      isAnimationActive={false}
                      data={risks.data}
                      dataKey="value"
                      innerRadius={55}
                      outerRadius={75}
                      stroke="none"
                    >
                      {risks.data.map((row) => (
                        <Cell
                          key={row.name}
                          fill={
                            row.name === "LOW RISK"
                              ? "#45d6b1"
                              : ["SUSPICIOUS", "INCONCLUSIVE"].includes(
                                    row.name,
                                  )
                                ? "#e6b75b"
                                : "#ed7480"
                          }
                        />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
                <strong>
                  {overview.data?.total_scans}
                  <small>SCANS</small>
                </strong>
              </div>
              <div className="risk-legend">
                {risks.data.map((row) => (
                  <div key={row.name}>
                    <span>{row.name}</span>
                    <b>{row.value}</b>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <Empty title="No findings yet">
              Your risk breakdown appears after your first scan.
            </Empty>
          )}
        </article>
      </section>
      <section className="bottom-grid">
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Recent investigations</h2>
              <p>Your latest analysis reports</p>
            </div>
            <Link className="text-link" to="/app/history">
              View all <ArrowRight size={14} />
            </Link>
          </div>
          {scans.isLoading ? (
            <Loading />
          ) : scans.data?.items.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Investigation</th>
                    <th>Risk level</th>
                    <th>Score</th>
                    <th>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.data.items.map((scan) => (
                    <tr key={scan.id}>
                      <td>
                        <Link
                          to={`/app/scans/${scan.id}`}
                          className="scan-link"
                        >
                          {scan.scan_type === "url" ? (
                            <Link2 size={15} />
                          ) : (
                            <Mail size={15} />
                          )}
                          <span>{scan.sanitized_input}</span>
                        </Link>
                      </td>
                      <td>
                        <Badge risk={scan.classification} />
                      </td>
                      <td>
                        {scan.risk_score}
                        <span className="muted"> / 100</span>
                      </td>
                      <td className="muted">
                        {new Date(scan.created_at).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="Your first investigation awaits">
              Scan a URL or email to build your private security history.
            </Empty>
          )}
        </article>
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Common signals</h2>
              <p>Most frequently detected indicators</p>
            </div>
          </div>
          {indicators.data?.length ? (
            <div className="signal-list">
              {indicators.data.map((x) => (
                <div key={x.name}>
                  <span>{x.name.replaceAll("_", " ")}</span>
                  <b>{x.count}</b>
                </div>
              ))}
            </div>
          ) : (
            <Empty title="Signals appear here">
              Patterns will emerge as you investigate.
            </Empty>
          )}
        </article>
      </section>
      <div className="notice">
        <ShieldCheck size={18} />
        <span>
          <strong>Evidence, with context.</strong> A low-risk result does not
          guarantee safety. Every report includes its analysis limitations.
        </span>
      </div>
    </>
  );
}
