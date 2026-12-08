import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { FileUp, Link2, LockKeyhole, Mail, ScanLine } from "lucide-react";
import { api } from "../api";
import { Button, ErrorBox, PageTitle } from "../components/ui";
import type { Scan } from "../types";

export default function Scanner({ kind }: { kind: "url" | "email" }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<"paste" | "upload">("paste");
  async function submit(form: HTMLFormElement) {
    setBusy(true);
    setError(null);
    try {
      const data = new FormData(form);
      let result: Scan;
      if (kind === "url") {
        const url = String(data.get("url") ?? "").trim();
        if (!/^https?:\/\//i.test(url))
          throw new Error(
            "Enter a complete URL beginning with http:// or https://",
          );
        result = await api<Scan>("/scan/url", {
          method: "POST",
          body: JSON.stringify({ url }),
        });
      } else if (mode === "upload") {
        const file = data.get("file") as File;
        if (!file?.name.toLowerCase().endsWith(".eml"))
          throw new Error("Select a .eml email file");
        if (file.size > 1_000_000)
          throw new Error("File exceeds the 1 MB limit");
        result = await api<Scan>("/scan/email/upload", {
          method: "POST",
          body: data,
        });
      } else {
        result = await api<Scan>("/scan/email", {
          method: "POST",
          body: JSON.stringify(Object.fromEntries(data)),
        });
      }
      await client.invalidateQueries();
      navigate(`/app/scans/${result.id}`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageTitle
        eyebrow="INVESTIGATE"
        title={kind === "url" ? "URL Scanner" : "Email Scanner"}
        description={
          kind === "url"
            ? "Look beyond the link. Understand the destination before you trust it."
            : "Find the warning signs behind a message, without opening its links."
        }
      />
      <div className="scanner-grid">
        <section className="panel scanner-panel">
          <div className="panel-heading">
            <h2>
              {kind === "url" ? (
                <>
                  <Link2 size={19} /> Inspect a URL
                </>
              ) : (
                <>
                  <Mail size={19} /> Inspect an email
                </>
              )}
            </h2>
            <span className="chip">STATIC ANALYSIS</span>
          </div>
          <ErrorBox error={error} />
          {kind === "email" && (
            <div className="tabs">
              <button
                className={mode === "paste" ? "active" : ""}
                onClick={() => setMode("paste")}
              >
                Paste email
              </button>
              <button
                className={mode === "upload" ? "active" : ""}
                onClick={() => setMode("upload")}
              >
                Upload .eml
              </button>
            </div>
          )}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void submit(e.currentTarget);
            }}
          >
            {kind === "url" ? (
              <label>
                URL to investigate
                <input
                  name="url"
                  type="text"
                  inputMode="url"
                  placeholder="https://example.com/account"
                  required
                  maxLength={8192}
                  autoComplete="off"
                />
                <small>
                  Include the full address. The destination will never be
                  opened.
                </small>
              </label>
            ) : mode === "upload" ? (
              <label className="upload">
                <FileUp size={30} />
                <strong>Select an email file</strong>
                <span>.eml only · Maximum 1 MB</span>
                <input
                  aria-label="Email file"
                  name="file"
                  type="file"
                  accept=".eml,message/rfc822"
                  required
                />
              </label>
            ) : (
              <>
                <div className="form-row">
                  <label>
                    Sender
                    <input
                      name="sender"
                      placeholder="Name <sender@example.com>"
                      maxLength={254}
                    />
                  </label>
                  <label>
                    Reply-To <span className="muted">(optional)</span>
                    <input
                      name="reply_to"
                      placeholder="reply@example.com"
                      maxLength={254}
                    />
                  </label>
                </div>
                <label>
                  Subject
                  <input
                    name="subject"
                    placeholder="Email subject"
                    maxLength={998}
                  />
                </label>
                <label>
                  Email content
                  <textarea
                    aria-label="Email content"
                    name="content"
                    rows={10}
                    placeholder="Paste the email text or source HTML here…"
                    maxLength={200000}
                    required
                  />
                  <small>
                    HTML is analyzed as text. Remote images and attachments are
                    never executed.
                  </small>
                </label>
              </>
            )}
            <div className="form-actions">
              <span>
                <LockKeyhole size={14} /> Private analysis
              </span>
              <Button disabled={busy}>
                <ScanLine size={17} />
                {busy ? "Analyzing…" : "Analyze " + kind}
              </Button>
            </div>
          </form>
        </section>
        <aside className="scanner-aside">
          <h3>What we look for</h3>
          {(kind === "url"
            ? [
                "Deceptive domain structures",
                "Brand impersonation signals",
                "Hidden or encoded URL elements",
                "Credential-related language",
              ]
            : [
                "Sender and Reply-To mismatches",
                "Urgency and social engineering",
                "Credential and payment requests",
                "Misleading links and attachments",
              ]
          ).map((x, i) => (
            <div key={x}>
              <b>0{i + 1}</b>
              <span>{x}</span>
            </div>
          ))}
          <section>
            <LockKeyhole size={20} />
            <h3>Minimal data, useful evidence.</h3>
            <p>
              Reports preserve indicators and defanged domains. Raw email
              content, URL credentials, paths and query values are not stored.
            </p>
          </section>
        </aside>
      </div>
      <div className="notice">
        Static analysis supports your judgment. It cannot guarantee that a link
        or message is safe.
      </div>
    </>
  );
}
