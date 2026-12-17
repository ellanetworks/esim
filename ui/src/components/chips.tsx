import { Chip, type ChipProps } from "@mui/material";
import { eimPackageStateLabels, type EimPackageState } from "@/queries/eim";
import { profileStateLabels, type ProfileState } from "@/queries/profiles";

export const profileStateColors: Record<ProfileState, ChipProps["color"]> = {
  available: "default",
  allocated: "info",
  linked: "info",
  confirmed: "info",
  released: "primary",
  downloaded: "warning",
  installed: "success",
  error: "error",
  unavailable: "default",
};

export function ProfileStateChip({ state }: { state: ProfileState }) {
  return (
    <Chip
      label={profileStateLabels[state]}
      color={profileStateColors[state]}
      size="small"
    />
  );
}

export const eimPackageStateColors: Record<
  EimPackageState,
  ChipProps["color"]
> = {
  queued: "default",
  delivered: "info",
  running: "info",
  unverified: "warning",
  done: "success",
  failed: "error",
  cancelled: "default",
};

export function EimPackageStateChip({ state }: { state: EimPackageState }) {
  return (
    <Chip
      label={eimPackageStateLabels[state] ?? state}
      color={eimPackageStateColors[state]}
      size="small"
    />
  );
}
