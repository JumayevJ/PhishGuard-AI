import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, ShieldCheck, Trash2 } from "lucide-react";
import { api, downloadReport } from "../api";
import { Badge, Button, ErrorBox, Loading, PageTitle } from "../components/ui";
import type { Scan } from "../types";
export default function Result() {
  const { id } = useParams();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [error, setError] = useState<unknown>();
  const [format, setFormat] = useState("pdf");
  const [busy, setBusy] = useState(false);
  const query = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api<Scan>(`/scans/${id}`),
  });
  const scan = query.data;
  if (query.isLoading) return <Loading />;
  if (!scan) return <ErrorBox error={query.error} />;
  return (
    <>
      <Link className="text-link" to="/app/history">
        <ArrowLeft size={15} /> Back to investigations
      </Link>
      <PageTitle
        eyebrow="ANALYSIS REPORT"
        title={
          scan.scan_type === "url" ? "URL investigation" : "Email investigation"
        }
        description={new Date(scan.created_at).toLocaleString()}
        action={
          <div className="export-actions">
            <select
              aria-label="Report format"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
            >
              {["pdf", "json", "csv"].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
            <Button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await downloadReport(scan.id, format);
                } catch (e) {
                  setError(e);
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Download size={16} />
              Export report
            </Button>
          </div>
        }
      />
      <ErrorBox error={error} />
      <div className="result-grid">
        <article className="panel risk-panel">
          <div
            className={`risk-orb ${["HIGH RISK", "LIKELY PHISHING"].includes(scan.classification) ? "danger" : scan.classification === "LOW RISK" ? "safe" : "warn"}`}
          >
            <strong>{scan.risk_score}</strong>
            <span>/ 100</span>
          </div>
          <Badge risk={scan.classification} />
          <p>Heuristic risk score</p>
          <span className="chip">{scan.analysis_mode}</span>
          <small>Rule weights, not a probability.</small>
        </article>
        <article className="panel">
          <div className="panel-heading">
            <h2>Assessment summary</h2>
            <ShieldCheck size={20} />
          </div>
          <code className="safe-url">{scan.sanitized_input}</code>
          <p>{scan.explanation}</p>
          {scan.reputation && (
            <p>
              Phishing feed: {scan.reputation.status}.{" "}
              {scan.reputation.matched
                ? "Exact URL match found."
                : "No current exact match confirmed."}
            </p>
          )}
          <div className="model-facts">
            <div>
              <span>Model score</span>
              <small>Dataset score; not a real-world risk probability.</small>
              <strong>
                {scan.prediction_probability === null
                  ? "Not available"
                  : `${(scan.prediction_probability * 100).toFixed(1)}%`}
              </strong>
              {scan.model_threshold != null && (
                <small>
                  Warning threshold: {(scan.model_threshold * 100).toFixed(1)}%
                </small>
              )}
            </div>
            <div>
              <span>Model version</span>
              <strong>{scan.model_version ?? "No trained model"}</strong>
            </div>
            <div>
              <span>Scan ID</span>
              <code>{scan.id}</code>
            </div>
          </div>
        </article>
      </div>
      <div className="detail-grid">
        <article className="panel">
          <div className="panel-heading">
            <h2>Detected indicators</h2>
            <span className="chip">{scan.indicators.length} signals</span>
          </div>
          {scan.indicators.length ? (
            scan.indicators.map((item) => (
              <div className="indicator" key={item.type}>
                <div>
                  <span className={"signal-dot " + item.severity} />
                  <strong>{item.type.replaceAll("_", " ")}</strong>
                  <span className="chip">+{item.weight}</span>
                </div>
                <p>{item.description}</p>
                <small>Source: {item.source}</small>
              </div>
            ))
          ) : (
            <p>No configured rule triggered. This does not establish safety.</p>
          )}
          {scan.extracted_urls?.length ? (
            <>
              <h3>Extracted destinations</h3>
              {scan.extracted_urls.map((u, i) => (
                <p className="safe-url" key={i}>
                  {u.url} · {u.risk_score}/100
                </p>
              ))}
            </>
          ) : null}
          {scan.sender_analysis && (
            <>
              <h3>Sender analysis</h3>
              <p className="safe-url">
                Domain: {scan.sender_analysis.domain || "Not supplied"}
              </p>
              <p>
                Reply-To mismatch:{" "}
                {scan.sender_analysis.reply_to_mismatch
                  ? "Detected"
                  : "Not detected"}
              </p>
            </>
          )}
          {!!scan.attachments?.length && (
            <>
              <h3>Attachment metadata</h3>
              {scan.attachments.map((a, i) => (
                <p key={i}>
                  {a.extension || "No extension"} · {a.content_type} · {a.size}{" "}
                  bytes
                </p>
              ))}
            </>
          )}
        </article>
        <div className="detail-side">
          <article className="panel">
            <h2>Recommended next steps</h2>
            <ol className="recommendations">
              {scan.recommendations.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ol>
          </article>
          <article className="panel limitations">
            <h2>Analysis limitations</h2>
            {scan.limitations.map((x) => (
              <p key={x}>{x}</p>
            ))}
          </article>
        </div>
      </div>
      <div className="danger-zone">
        <span>Delete this report and its saved indicators permanently.</span>
        <Button
          className="danger-button"
          onClick={async () => {
            if (!confirm("Permanently delete this scan?")) return;
            try {
              await api(`/scans/${id}`, { method: "DELETE" });
              await client.invalidateQueries();
              navigate("/app/history");
            } catch (e) {
              setError(e);
            }
          }}
        >
          <Trash2 size={15} />
          Delete scan
        </Button>
      </div>
    </>
  );
}
