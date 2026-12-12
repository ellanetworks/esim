import { afterEach, describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Dashboard, {
  certificatesHealth,
  formatBytes,
  formatUptime,
} from "@/pages/Dashboard";
import { parseMetrics } from "@/queries/metrics";
import { renderWithClient, stubApi } from "@/test/render";

const METRICS = `# HELP process_resident_memory_bytes Resident memory size in bytes.
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 6.7108864e+07
process_start_time_seconds 1.7e+09
ellaesim_database_storage_bytes{file="main"} 1048576
ellaesim_database_storage_bytes{file="wal"} 524288
ellaesim_profiles{state="available"} 7
ellaesim_profiles{state="allocated"} 0
ellaesim_profiles{state="released"} 2
ellaesim_profiles{state="installed"} 3
ellaesim_profiles{state="error"} 1
ellaesim_profiles{state="unavailable"} 0
`;

const DAY = 24 * 60 * 60;

const expiries = (days: Record<string, number>, now = Date.now() / 1000) =>
  Object.entries(days)
    .map(
      ([role, d]) =>
        `ellaesim_certificate_expiry_timestamp_seconds{role="${role}"} ${now + d * DAY + 3600}`,
    )
    .join("\n");

const STATUS = {
  result: {
    version: "v0.0.1",
    revision: "",
    initialized: true,
    encryption_key: "file",
    smdp_address: "smdp.example.com",
  },
};

afterEach(() => {
  vi.unstubAllGlobals();
});

const serve = (metrics: () => Response) =>
  vi.stubGlobal(
    "fetch",
    vi.fn(
      stubApi({
        "/api/v1/metrics": metrics,
        "/api/v1/status": () => Response.json(STATUS),
      }),
    ),
  );

const renderDashboard = () =>
  renderWithClient(
    <MemoryRouter>
      <Dashboard />
    </MemoryRouter>,
  );

const item = async (label: string) =>
  (await screen.findByText(label, { selector: "dt" }))
    .parentElement as HTMLElement;

describe("Dashboard", () => {
  it("shows the system figures", async () => {
    serve(() => new Response(METRICS, { status: 200 }));
    renderDashboard();

    const system = screen.getByRole("region", { name: "System" });
    expect(system).toBeVisible();
    expect(
      await within(await item("Process Memory")).findByText("64 MiB"),
    ).toBeVisible();
    expect(
      within(await item("Database Size")).getByText("1.5 MiB"),
    ).toBeVisible();
    expect(
      await within(await item("SM-DP+ Address")).findByText("smdp.example.com"),
    ).toBeVisible();
    expect(
      within(await item("Encryption Key")).getByText("File"),
    ).toBeVisible();
  });

  it("shows the profiles and the soonest certificate expiry", async () => {
    serve(
      () =>
        new Response(
          METRICS + expiries({ dpauth: 400, dppb: 90, dptls: 45 }) + "\n",
          { status: 200 },
        ),
    );
    renderDashboard();

    const overview = screen.getByRole("region", { name: "Overview" });
    expect(await within(overview).findByText("13")).toBeVisible();
    expect(within(overview).getByText("7 available")).toBeVisible();
    expect(within(overview).getByText("45 days")).toBeVisible();
    expect(within(overview).getByText("CERT.DP.TLS")).toBeVisible();

    const legend = await screen.findByRole("list", {
      name: "Profiles by state",
    });
    const installed = within(legend).getByRole("link", {
      name: "Installed: 3 (23%)",
    });
    expect(installed).toHaveAttribute("href", "/profiles?state=installed");
    expect(
      within(legend).queryByRole("link", { name: /^Allocated/ }),
    ).not.toBeInTheDocument();
    expect(
      within(legend).getByRole("link", { name: "Downloaded: 0 (0%)" }),
    ).toHaveAttribute("href", "/profiles?state=downloaded");
  });

  it("shows N/A for a metric the SM-DP+ does not expose", async () => {
    serve(() => new Response("", { status: 200 }));
    renderDashboard();

    const database = await item("Database Size");
    expect(await within(database).findByText("N/A")).toBeInTheDocument();
  });
});

describe("certificatesHealth", () => {
  const now = 1_800_000_000;
  const color = (days: number) => {
    const { value } = certificatesHealth(
      parseMetrics(expiries({ dppb: days }, now)),
      now,
    );
    return (value as { props: { color?: string } }).props.color;
  };

  it("colors the soonest expiry", () => {
    expect(color(60)).toBeUndefined();
    expect(color(20)).toBe("warning.main");
    expect(color(3)).toBe("error.main");
    expect(color(-2)).toBe("error.main");
  });

  it("names the certificate that expires first", () => {
    const health = certificatesHealth(
      parseMetrics(expiries({ dpauth: 10, dppb: 5 }, now)),
      now,
    );
    expect(health.caption).toBe("CERT.DPpb");
  });

  it("is N/A without ES9+", () => {
    expect(certificatesHealth([], now).value).toBe("N/A");
  });
});

describe("formatBytes", () => {
  it.each([
    [0, "0 B"],
    [1023, "1,023 B"],
    [1536, "1.5 KiB"],
    [64 * 1024 * 1024, "64 MiB"],
    [3 * 1024 ** 5, "3,072 TiB"],
  ])("formats %d as %s", (bytes, want) => {
    expect(formatBytes(bytes)).toBe(want);
  });
});

describe("formatUptime", () => {
  it.each([
    [59, "0 min"],
    [3660, "1 h 1 min"],
    [90_000, "1 d 1 h"],
  ])("formats %d s as %s", (seconds, want) => {
    expect(formatUptime(seconds)).toBe(want);
  });
});
