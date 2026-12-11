import { Slot } from "@radix-ui/react-slot";
import { clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { AlertCircle, Search, ShieldCheck } from "lucide-react";

// Composable button primitive following the shadcn/ui ownership pattern.
export function Button({
  className,
  asChild = false,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : "button";
  return <Comp className={twMerge(clsx("button", className))} {...props} />;
}
export function Badge({ risk }: { risk: string }) {
  return (
    <span
      className={`badge ${risk === "LOW RISK" ? "safe" : ["SUSPICIOUS", "INCONCLUSIVE"].includes(risk) ? "warn" : "danger"}`}
    >
      {risk}
    </span>
  );
}
export function Empty({
  title = "Your workspace starts here",
  children,
}: {
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className="empty">
      <Search size={30} />
      <h3>{title}</h3>
      <p>{children}</p>
    </div>
  );
}
export function Loading() {
  return (
    <div className="skeleton" role="status" aria-label="Loading">
      <span />
      <span />
      <span />
    </div>
  );
}
export function ErrorBox({ error }: { error: unknown }) {
  return error ? (
    <div className="error" role="alert">
      <AlertCircle size={18} />
      {error instanceof Error ? error.message : String(error)}
    </div>
  ) : null;
}
export function PageTitle({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow: string;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="page-heading">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {action}
    </header>
  );
}
export function Logo() {
  return (
    <span className="logo">
      <span className="logo-icon">
        <ShieldCheck size={24} />
      </span>
      PhishGuard<span className="ai-label">AI</span>
    </span>
  );
}
