import { resolve } from "node:path";
import { defineConfig, devices } from "@playwright/test";

const E2E_PORT = process.env.ELLA_E2E_PORT ?? "5040";
const DEFAULT_URL = `http://localhost:${E2E_PORT}`;
const baseURL = process.env.ELLA_E2E_BASE_URL ?? DEFAULT_URL;
const ES9_PORT = process.env.ELLA_E2E_ES9_PORT ?? String(Number(E2E_PORT) + 3);
const BUILD_DIR = resolve(import.meta.dirname, `e2e/.build/e2e-${E2E_PORT}`);
process.env.ELLA_E2E_ES9_PORT = ES9_PORT;
process.env.ELLA_E2E_BUILD_DIR = BUILD_DIR;
process.env.ELLA_E2E_AUTH_DIR = `e2e/.auth/smdp-${E2E_PORT}`;
const SESSION_FILE = `${process.env.ELLA_E2E_AUTH_DIR}/admin.json`;

export default defineConfig({
  testDir: "./e2e",
  testIgnore: "**/.build/**",
  outputDir: `test-results/smdp-${E2E_PORT}`,
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  timeout: 30_000,
  expect: { timeout: 10_000 },
  use: {
    ...devices["Desktop Chrome"],
    baseURL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  projects: [
    {
      name: "initialize",
      testDir: "./e2e/initialize",
    },
    {
      name: "unauthenticated",
      testDir: "./e2e/unauthenticated",
      dependencies: ["initialize"],
    },
    {
      name: "setup",
      testMatch: /auth\.setup\.ts/,
      dependencies: ["unauthenticated"],
    },
    {
      name: "authenticated",
      testDir: "./e2e/authenticated",
      dependencies: ["setup"],
      use: { storageState: SESSION_FILE },
    },
  ],
  ...(!process.env.ELLA_E2E_BASE_URL && {
    webServer: {
      command: "e2e/serve.sh",
      env: {
        ELLA_E2E_PORT: E2E_PORT,
        ELLA_E2E_ES9_PORT: ES9_PORT,
        ELLA_E2E_BUILD_DIR: BUILD_DIR,
      },
      wait: { stdout: /"msg":"smdpp started"/ },
      reuseExistingServer: false,
      timeout: 180_000,
      stdout: "pipe",
      stderr: "pipe",
    },
  }),
});
