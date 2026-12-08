import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import {
  ArrowRight,
  Check,
  FileSearch,
  LockKeyhole,
  ScanLine,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Button, ErrorBox, Logo } from "../components/ui";
import type { User } from "../types";

export function PublicPage() {
  const path = useLocation().pathname;
  const landing = path === "/";
  return (
    <div className="public-page">
      <nav className="public-nav">
        <Link to="/">
          <Logo />
        </Link>
        <div>
          <Link to="/features">Features</Link>
          <Link to="/about">About</Link>
          <Link to="/login">Sign in</Link>
          <Button asChild>
            <Link to="/register">
              Create workspace <ArrowRight size={15} />
            </Link>
          </Button>
        </div>
      </nav>
      {landing ? (
        <>
          <section className="hero">
            <span className="eyebrow">
              <span className="status-dot" /> A CLEARER VIEW OF DIGITAL RISK
            </span>
            <h1>
              A suspicious link.
              <br />A confident <em>next step.</em>
            </h1>
            <p>
              Understand the warning signs in URLs and emails with private,
              explainable analysis. Investigate the message before you trust it.
            </p>
            <div className="hero-actions">
              <Button asChild>
                <Link to="/register">
                  Start your workspace <ArrowRight size={18} />
                </Link>
              </Button>
              <Link to="/features" className="text-link">
                Explore the platform
              </Link>
            </div>
            <div className="hero-proof">
              <span>
                <Check size={15} /> No links opened
              </span>
              <span>
                <Check size={15} /> No raw email storage
              </span>
              <span>
                <Check size={15} /> Transparent evidence
              </span>
            </div>
            <div className="hero-console">
              <div className="console-top">
                <span>
                  <ShieldCheck size={18} /> YOUR SECURITY WORKSPACE
                </span>
                <span className="muted">01 / INVESTIGATE</span>
              </div>
              <div className="console-grid">
                <div>
                  <ScanLine size={40} />
                  <h3>Inspect. Understand. Decide.</h3>
                  <p>
                    URL patterns, sender inconsistencies, social engineering
                    signals — explained in one place.
                  </p>
                  <div className="console-code">
                    hxxps://account-verify[.]example
                    <br />
                    <span>Destination stays unopened</span>
                  </div>
                </div>
                <div className="console-steps">
                  {[
                    "Submit a URL or email",
                    "Review the evidence",
                    "Take the right defensive action",
                  ].map((v, i) => (
                    <div key={v}>
                      <b>0{i + 1}</b>
                      <span>{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </section>
          <FeatureGrid />
        </>
      ) : (
        <section className="public-content">
          <span className="eyebrow">PHISHGUARD AI</span>
          <h1>
            {path === "/features"
              ? "Evidence before action"
              : path === "/about"
                ? "Security you can understand"
                : path === "/privacy"
                  ? "Your data. Less of it."
                  : "Terms & analysis limitations"}
          </h1>
          {path === "/features" ? (
            <FeatureGrid />
          ) : path === "/about" ? (
            <>
              <p>
                PhishGuard AI is a defensive security workspace for inspecting
                potentially malicious URLs and emails using static features,
                transparent rules and optional locally trained machine learning
                models.
              </p>
              <p>
                Every assessment separates observable indicators from model
                estimates. Analytics reflect your own saved scans. Missing
                models and unconfigured services are disclosed.
              </p>
            </>
          ) : path === "/privacy" ? (
            <>
              <p>
                Raw email bodies, subjects, attachment contents, URL
                credentials, paths and query values are not saved in scan
                history. Reports retain defanged hostnames, derived indicators,
                attachment types and sizes, timestamps and risk assessments.
              </p>
              <p>
                Your account email, password hash and session metadata are
                stored to operate your account. External reputation providers
                are disabled. Delete individual scans or your entire account in
                Settings. Default scan retention is 90 days when the scheduled
                worker is running; backup retention is controlled by the
                operator.
              </p>
              <p>
                No tracking analytics or advertising scripts are included.
                Contact the deployment operator for access, backup deletion and
                privacy requests.
              </p>
            </>
          ) : (
            <>
              <p>
                This tool supports defensive investigation. It does not
                guarantee that a URL or message is safe or malicious. A low
                score is not a security certification; HTTPS is not proof of
                legitimacy.
              </p>
              <p>
                Heuristic scores are rule weights, not probabilities. A model
                estimate is only available when a validated local model is
                installed. Offline analysis cannot inspect destination behavior,
                newly emerging campaigns or attachment execution.
              </p>
              <p>
                Only submit content you are authorized to analyze. Do not submit
                unnecessary secrets or use this service for offensive activity.
                Production operators must publish their own contact information
                and applicable service terms before public deployment.
              </p>
            </>
          )}
        </section>
      )}
      <footer className="public-footer">
        <Logo />
        <span>Clarity is your first line of defense.</span>
        <Link to="/privacy">Privacy</Link>
        <Link to="/terms">Terms & limitations</Link>
      </footer>
    </div>
  );
}
function FeatureGrid() {
  return (
    <section className="feature-grid">
      {[
        [
          ScanLine,
          "Inspect suspicious URLs",
          "Analyze domain structure, encoding, brand impersonation and lexical risk without opening the destination.",
        ],
        [
          FileSearch,
          "Read between the lines",
          "Find urgency, credential requests, misleading links and sender inconsistencies in text or .eml files.",
        ],
        [
          LockKeyhole,
          "Keep evidence private",
          "Track your investigations, export reports and manage your data from a protected personal workspace.",
        ],
      ].map(([Icon, title, body]) => {
        const I = Icon as typeof ScanLine;
        return (
          <article key={String(title)}>
            <I size={25} />
            <h3>{String(title)}</h3>
            <p>{String(body)}</p>
          </article>
        );
      })}
    </section>
  );
}
const schema = z.object({
  email: z.email("Enter a valid email address"),
  password: z.string().min(12, "Use at least 12 characters").max(128),
  username: z.string().optional(),
});
type AuthFields = z.infer<typeof schema>;
export function AuthPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const registerPage = useLocation().pathname === "/register";
  const [error, setError] = useState<unknown>();
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<AuthFields>({
    resolver: zodResolver(
      registerPage ? schema : schema.extend({ password: z.string().min(1) }),
    ),
  });
  if (auth.user) return <Navigate to="/app" replace />;
  return (
    <div className="auth-page">
      <Link to="/">
        <Logo />
      </Link>
      <div className="auth-card">
        <span className="eyebrow">YOUR PRIVATE SECURITY WORKSPACE</span>
        <h1>{registerPage ? "Stay one step ahead." : "Welcome back."}</h1>
        <p>
          {registerPage
            ? "Create an account to start investigating."
            : "Sign in to continue your investigations."}
        </p>
        <ErrorBox error={error} />
        <form
          onSubmit={handleSubmit(async (values) => {
            setError(null);
            try {
              const result = await api<{ access_token: string; user: User }>(
                registerPage ? "/auth/register" : "/auth/login",
                {
                  method: "POST",
                  body: JSON.stringify(
                    registerPage
                      ? values
                      : { email: values.email, password: values.password },
                  ),
                },
              );
              auth.accept(result);
              navigate("/app");
            } catch (e) {
              setError(e);
            }
          })}
        >
          {registerPage && (
            <label>
              Display name
              <input
                {...register("username")}
                minLength={2}
                maxLength={60}
                required
                autoComplete="nickname"
              />
            </label>
          )}
          <label>
            Email address
            <input {...register("email")} type="email" autoComplete="email" />
            {errors.email && (
              <small className="field-error">{errors.email.message}</small>
            )}
          </label>
          <label>
            Password
            <input
              {...register("password")}
              type="password"
              autoComplete={registerPage ? "new-password" : "current-password"}
            />
            {errors.password && (
              <small className="field-error">{errors.password.message}</small>
            )}
          </label>
          <Button disabled={isSubmitting}>
            {isSubmitting
              ? "Please wait…"
              : registerPage
                ? "Create workspace"
                : "Sign in"}
            <ArrowRight size={16} />
          </Button>
        </form>
        <p className="auth-switch">
          {registerPage ? "Already have an account?" : "New to PhishGuard?"}{" "}
          <Link to={registerPage ? "/login" : "/register"}>
            {registerPage ? "Sign in" : "Create an account"}
          </Link>
        </p>
        {!registerPage && (
          <Link to="/forgot-password" className="text-link">
            Forgot password?
          </Link>
        )}
        <small>
          By continuing, you acknowledge our{" "}
          <Link to="/terms">terms and limitations</Link>.
        </small>
      </div>
    </div>
  );
}
export function RecoveryPage() {
  const path = useLocation().pathname;
  const [message, setMessage] = useState("");
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const [token] = useState(
    () => new URLSearchParams(location.hash.slice(1)).get("token") ?? "",
  );
  return (
    <div className="auth-page">
      <Link to="/">
        <Logo />
      </Link>
      <div className="auth-card">
        <h1>
          {path === "/verify-email"
            ? "Verify email"
            : path === "/reset-password"
              ? "Reset password"
              : "Account recovery"}
        </h1>
        <ErrorBox error={error} />
        {message ? (
          <p role="status">
            {message} <Link to="/login">Sign in</Link>
          </p>
        ) : (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              setBusy(true);
              setError(null);
              try {
                const result = await api<{ message: string }>(`/auth${path}`, {
                  method: "POST",
                  body: JSON.stringify(
                    path === "/forgot-password"
                      ? { email: data.get("email") }
                      : path === "/reset-password"
                        ? { token, new_password: data.get("password") }
                        : { token },
                  ),
                });
                setMessage(result.message);
                history.replaceState(null, "", location.pathname);
              } catch (err) {
                setError(err);
              } finally {
                setBusy(false);
              }
            }}
          >
            {path === "/forgot-password" ? (
              <label>
                Email address
                <input name="email" type="email" required />
              </label>
            ) : path === "/reset-password" ? (
              <label>
                New password
                <input
                  name="password"
                  type="password"
                  minLength={12}
                  maxLength={128}
                  required
                />
              </label>
            ) : (
              <p>Confirm to verify the address linked to this token.</p>
            )}
            <Button disabled={busy}>
              {busy ? "Please wait…" : "Continue"}
            </Button>
          </form>
        )}
      </div>
    </div>
  );
}
