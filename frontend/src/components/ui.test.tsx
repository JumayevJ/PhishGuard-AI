import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { Badge, Button, Empty, ErrorBox } from "./ui";
describe("security interface", () => {
  it("preserves explicit risk classification", () => {
    render(<Badge risk="LIKELY PHISHING" />);
    expect(screen.getByText("LIKELY PHISHING")).toHaveClass("danger");
  });
  it("renders untrusted text inertly", () => {
    const payload = "<script>alert(1)</script>";
    const { container } = render(<ErrorBox error={new Error(payload)} />);
    expect(screen.getByRole("alert")).toHaveTextContent(payload);
    expect(container.querySelector("script")).toBeNull();
  });
  it("keeps pending actions disabled", () => {
    render(<Button disabled>Analyze URL</Button>);
    expect(screen.getByRole("button")).toBeDisabled();
  });
  it("offers an honest empty state", () => {
    render(<Empty title="No findings yet">Run your first scan.</Empty>);
    expect(screen.getByText("No findings yet")).toBeVisible();
  });
});
