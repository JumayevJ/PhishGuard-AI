import { expect, test } from "@playwright/test";
test("private investigation lifecycle", async ({ page, request }) => {
  const email = `e2e-${Date.now()}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Display name").fill("Security Analyst");
  await page.getByLabel("Email address").fill(email);
  await page
    .getByLabel("Password", { exact: true })
    .fill("e2e-long-password-123");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back, Security Analyst." }),
  ).toBeVisible();
  await expect(page.getByText("Your first investigation awaits")).toBeVisible();
  await page.getByRole("link", { name: "URL Scanner", exact: true }).click();
  await page
    .getByLabel("URL to investigate")
    .fill(
      "http://paypal.com.login-verify.example:8080/account?password=private-value",
    );
  const urlResponse = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/v1/scan/url") && r.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Analyze url" }).click();
  await expect(
    page.getByRole("heading", { name: "URL investigation", exact: true }),
  ).toBeVisible();
  await expect(
    page
      .getByText("HIGH RISK", { exact: true })
      .or(page.getByText("LIKELY PHISHING", { exact: true })),
  ).toBeVisible();
  await expect(page.locator('a[href*="paypal.com"]')).toHaveCount(0);
  await expect(page.getByText("private-value")).toHaveCount(0);
  const urlReport = await (await urlResponse).json();
  await expect(
      page.getByText(urlReport.analysis_mode, { exact: true }),
  ).toBeVisible();
  const scanId = new URL(page.url()).pathname.split("/").pop();
  const password = "e2e-long-password-456";
  const other = await request.post("/api/v1/auth/register", {
    data: { email: "other-" + email, username: "Other investigator", password },
  });
  expect(other.status()).toBe(201);
  const headers = {
    Authorization: "Bearer " + (await other.json()).access_token,
  };
  try {
    for (const suffix of ["", "/report?format=pdf"]) {
      expect(
        (
          await request.get(`/api/v1/scans/${scanId}${suffix}`, { headers })
        ).status(),
      ).toBe(404);
    }
  } finally {
    expect(
      (
        await request.delete("/api/v1/auth/me", { headers, data: { password } })
      ).status(),
    ).toBe(200);
  }
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export report" }).click();
  expect((await download).suggestedFilename()).toMatch(/\.pdf$/);
  await page.getByRole("link", { name: "Email Scanner", exact: true }).click();
  await page
    .getByLabel("Sender", { exact: true })
    .fill("Support <help@example.com>");
  await page
    .getByLabel("Subject", { exact: true })
    .fill("Urgent account verification");
  await page
    .getByLabel("Email content", { exact: true })
    .fill("Urgent: enter your password immediately.");
  await page.getByRole("button", { name: "Analyze email" }).click();
  await expect(
    page.getByRole("heading", { name: "Email investigation", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Email Scanner", exact: true }).click();
  await page.getByRole("button", { name: "Upload .eml" }).click();
  await page.getByLabel("Email file").setInputFiles({
    name: "review.eml",
    mimeType: "message/rfc822",
    buffer: Buffer.from(
      "From: Example <hello@example.com>\r\nSubject: Review\r\n\r\nMeeting notes.",
    ),
  });
  await page.getByRole("button", { name: "Analyze email" }).click();
  await expect(
    page.getByRole("heading", { name: "Email investigation", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Scan History", exact: true }).click();
  await expect(
    page.getByText("3 investigations", { exact: true }),
  ).toBeVisible();
  await page.getByLabel("Scan type").selectOption("email");
  await expect(
    page.getByText("2 investigations", { exact: true }),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "Scan History", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page).toHaveURL("/login");
  await page.goto("/app");
  await expect(page).toHaveURL("/login");
  await page.getByLabel("Email address").fill(email);
  await page
    .getByLabel("Password", { exact: true })
    .fill("e2e-long-password-123");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back, Security Analyst." }),
  ).toBeVisible();
  await page.setViewportSize({ width: 1440, height: 1080 });
  for (const [label, value] of [
    ["Total scans", "3"],
    ["URL analyses", "1"],
    ["Email analyses", "2"],
  ]) {
    await expect(
      page.locator(".stat-card").filter({ hasText: label }).locator("strong"),
    ).toHaveText(value);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Open menu" }).click();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Profile & Settings" }),
  ).toBeVisible();
  await expect(page.locator("body")).toHaveJSProperty("scrollWidth", 390);
  await page.getByLabel("Confirm password").fill("e2e-long-password-123");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete my account" }).click();
  await expect(page).toHaveURL("/");
});
test("forms reject malformed inputs and public pages work", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toContainText(
    "A suspicious link",
  );
  await page.goto("/register");
  await page.getByLabel("Display name").fill("A");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page).toHaveURL("/register");
  for (const route of ["/features", "/about", "/privacy", "/terms"]) {
    await page.goto(route);
    await expect(page.locator("h1")).toBeVisible();
  }
});

test("bundled hostname model and tracking warning", async ({ page, request }) => {
  const email = `model-${Date.now()}@example.com`;
  const password = "browser-model-test-password-123";
  const account = await request.post("/api/v1/auth/register", {
    data: { email, username: "Model review", password },
  });
  expect(account.status()).toBe(201);
  const headers = { Authorization: "Bearer " + (await account.json()).access_token };
  try {
    await page.goto("/login");
    await page.getByLabel("Email address").fill(email);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Welcome back, Model review." })).toBeVisible();
    for (const [url, verdict] of [
      ["https://github.com/", "INCONCLUSIVE"],
      ["https://amazon.com/", "INCONCLUSIVE"],
      ["https://google.com/", "INCONCLUSIVE"],
      ["https://paypal-login-security-check.example/", "HIGH RISK"],
      ["https://2no.co/2i5zr6", "HIGH RISK"],
    ]) {
      await page.getByRole("link", { name: "URL Scanner", exact: true }).click();
      await page.getByLabel("URL to investigate").fill(url);
      await page.getByRole("button", { name: "Analyze url" }).click();
      await expect(page.getByRole("heading", { name: "URL investigation", exact: true })).toBeVisible();
      await expect(page.getByText(verdict, { exact: true })).toBeVisible();
      await expect(page.getByText("Warning threshold: 98.0%")).toBeVisible();
      await expect(page.getByText(/^url-v2-/)).toBeVisible();
      await expect(page.locator(`a[href="${url}"]`)).toHaveCount(0);
    }
    await page.reload();
    await expect(page.getByText("HIGH RISK", { exact: true })).toBeVisible();
  } finally {
    expect((await request.delete("/api/v1/auth/me", { headers, data: { password } })).status()).toBe(200);
  }
});
