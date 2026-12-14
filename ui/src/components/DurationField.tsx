import { useState } from "react";
import { MenuItem, Stack, TextField } from "@mui/material";

const durationUnits = [
  { label: "days", seconds: 86400 },
  { label: "hours", seconds: 3600 },
  { label: "minutes", seconds: 60 },
  { label: "seconds", seconds: 1 },
];

const unitsFor = (seconds: number) =>
  durationUnits.filter((u) => u.seconds >= 60 || seconds % 60 !== 0);

const largestUnit = (seconds: number) =>
  durationUnits.find((u) => seconds % u.seconds === 0)!.seconds;

export function useDuration(initial: number) {
  const [unit, setUnit] = useState(() => largestUnit(initial));
  const [value, setValue] = useState(() => String(initial / unit));
  const seconds = /^\d+$/.test(value.trim())
    ? Number(value.trim()) * unit
    : NaN;

  return { initial, unit, setUnit, value, setValue, seconds };
}

export const durationError = (seconds: number, min: number, max: number) =>
  !Number.isSafeInteger(seconds) || seconds < min || seconds > max
    ? "From 5 minutes to 30 days."
    : undefined;

export default function DurationField({
  label,
  help,
  error,
  duration,
}: {
  label: string;
  help: string;
  error: string | undefined;
  duration: ReturnType<typeof useDuration>;
}) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: "start" }}>
      <TextField
        label={label}
        type="number"
        value={duration.value}
        onChange={(e) => duration.setValue(e.target.value)}
        error={error !== undefined}
        helperText={error ?? help}
        slotProps={{ htmlInput: { min: 1, step: 1 } }}
        sx={{ flex: 1 }}
      />
      <TextField
        select
        label="Unit"
        value={duration.unit}
        onChange={(e) => duration.setUnit(Number(e.target.value))}
        sx={{ width: 130 }}
      >
        {unitsFor(duration.initial).map((u) => (
          <MenuItem key={u.seconds} value={u.seconds}>
            {u.label}
          </MenuItem>
        ))}
      </TextField>
    </Stack>
  );
}
