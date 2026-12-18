import { rmSync } from "node:fs";
import { AUTH_DIR } from "./api";

export default function globalSetup() {
  rmSync(AUTH_DIR, { recursive: true, force: true });
}
