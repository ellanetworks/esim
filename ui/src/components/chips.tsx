import { Chip, type ChipProps } from "@mui/material";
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
