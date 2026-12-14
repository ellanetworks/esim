import { apiFetch } from "@/queries/utils";

export interface SessionSettings {
  password_session_lifetime_seconds: number;
  idle_timeout_seconds: number;
}

export const getSessionSettings = () =>
  apiFetch<SessionSettings>("/api/v1/session-settings");

export const updateSessionSettings = (settings: SessionSettings) =>
  apiFetch<SessionSettings>("/api/v1/session-settings", {
    method: "PUT",
    body: settings,
  });
