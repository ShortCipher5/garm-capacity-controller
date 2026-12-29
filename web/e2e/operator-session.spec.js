import { test, expect } from "@playwright/test";

test("certificate session review and cross-tab sign-out", async ({ context, page }) => {
  let signedOut = 0;
  await context.route("**/admin/session", async route => {
    const headers = route.request().headers();
    if (route.request().method() === "GET") {
      return route.fulfill({ headers: { "X-Operator-Session": "required" },
        json: { operator: "reviewer", role: "read", until: new Date(Date.now() + 60000).toISOString() } });
    }
    if (headers["x-operator-action"] === "start") return route.fulfill({ json: { session: "fixture" } });
    expect(headers["x-operator-session"]).toBe("fixture");
    if (headers["x-operator-action"] === "logout") signedOut++;
    return route.fulfill({ status: 204 });
  });
  const other = await context.newPage();
  for (const tab of [page, other]) {
    await tab.goto("/");
    await tab.getByRole("button", { name: "Sign in with this certificate" }).click();
    await expect(tab.getByText("Connect to your ledger")).toBeVisible();
  }
  await other.getByRole("button", { name: /Sign out all tabs/ }).click();
  for (const tab of [page, other]) {
    await expect(tab.getByText("Review certificate sign-in")).toBeVisible();
  }
  await expect.poll(() => signedOut).toBe(1);
});
