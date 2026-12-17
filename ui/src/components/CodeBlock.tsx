import { Box } from "@mui/material";
import CopyButton from "@/components/CopyButton";

export default function CodeBlock({
  value,
  label,
  maxHeight,
}: {
  value: string;
  label: string;
  maxHeight?: number;
}) {
  return (
    <Box sx={{ display: "flex", alignItems: "flex-start", gap: 0.5, py: 0.5 }}>
      <Box
        component="pre"
        aria-label={label}
        tabIndex={maxHeight ? 0 : undefined}
        sx={{
          m: 0,
          flex: 1,
          minWidth: 0,
          maxHeight,
          overflow: maxHeight ? "auto" : undefined,
          fontFamily: "monospace",
          fontSize: 12,
          whiteSpace: "pre-wrap",
          wordBreak: "break-all",
        }}
      >
        {value.trim()}
      </Box>
      <CopyButton value={value} label={label} />
    </Box>
  );
}
