import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Link2, Mail, Search } from "lucide-react";
import { api } from "../api";
import {
  Badge,
  Button,
  Empty,
  ErrorBox,
  Loading,
  PageTitle,
} from "../components/ui";
import type { ScanList } from "../types";
export default function History() {
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({
    search: "",
    scan_type: "",
    risk: "",
    sort: "newest",
    start: "",
    end: "",
  });
  const params = new URLSearchParams({
    page: String(page),
    size: "15",
    ...Object.fromEntries(Object.entries(filters).filter(([, v]) => v)),
  });
  if (filters.start) params.set("start", filters.start + "T00:00:00Z");
  if (filters.end) params.set("end", filters.end + "T23:59:59Z");
  const query = useQuery({
    queryKey: ["history", params.toString()],
    queryFn: () => api<ScanList>("/scans?" + params),
  });
  function change(key: string, value: string) {
    setPage(1);
    setFilters((v) => ({ ...v, [key]: value }));
  }
  return (
    <>
      <PageTitle
        eyebrow="YOUR INVESTIGATIONS"
        title="Scan History"
        description="A private record of the evidence behind your decisions."
      />
      <section className="panel">
        <form className="filters" onSubmit={(e) => e.preventDefault()}>
          <label className="search-label">
            <Search size={17} />
            <input
              aria-label="Search hostname"
              placeholder="Search hostname…"
              value={filters.search}
              onChange={(e) => change("search", e.target.value)}
            />
          </label>
          <label className="sr-only" htmlFor="kind">
            Scan type
          </label>
          <select
            id="kind"
            value={filters.scan_type}
            onChange={(e) => change("scan_type", e.target.value)}
          >
            <option value="">All types</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
          </select>
          <label className="sr-only" htmlFor="risk">
            Risk level
          </label>
          <select
            id="risk"
            value={filters.risk}
            onChange={(e) => change("risk", e.target.value)}
          >
            <option value="">All risk levels</option>
            {[
              "INCONCLUSIVE",
              "LOW RISK",
              "SUSPICIOUS",
              "HIGH RISK",
              "LIKELY PHISHING",
            ].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <select
            aria-label="Sort order"
            value={filters.sort}
            onChange={(e) => change("sort", e.target.value)}
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="risk">Highest risk</option>
          </select>
          <label>
            From
            <input
              type="date"
              value={filters.start}
              onChange={(e) => change("start", e.target.value)}
            />
          </label>
          <label>
            To
            <input
              type="date"
              value={filters.end}
              onChange={(e) => change("end", e.target.value)}
            />
          </label>
        </form>
        <ErrorBox error={query.error} />
        {query.isLoading ? (
          <Loading />
        ) : query.data?.items.length ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Investigation</th>
                  <th>Risk level</th>
                  <th>Score</th>
                  <th>Analysis</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <Link className="scan-link" to={`/app/scans/${scan.id}`}>
                        {scan.scan_type === "url" ? (
                          <Link2 size={16} />
                        ) : (
                          <Mail size={16} />
                        )}
                        <span>{scan.sanitized_input}</span>
                      </Link>
                    </td>
                    <td>
                      <Badge risk={scan.classification} />
                    </td>
                    <td>{scan.risk_score}/100</td>
                    <td className="muted">{scan.analysis_mode}</td>
                    <td className="muted">
                      {new Date(scan.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="No matching investigations">
            Run a scan or adjust your filters.
          </Empty>
        )}
        <div className="pagination">
          <span>{query.data?.total ?? 0} investigations</span>
          <div>
            <Button
              className="secondary"
              disabled={page === 1}
              onClick={() => setPage((v) => v - 1)}
            >
              <ArrowLeft size={14} />
              Previous
            </Button>
            <span>Page {page}</span>
            <Button
              className="secondary"
              disabled={!query.data || page * 15 >= query.data.total}
              onClick={() => setPage((v) => v + 1)}
            >
              Next
              <ArrowRight size={14} />
            </Button>
          </div>
        </div>
      </section>
    </>
  );
}
