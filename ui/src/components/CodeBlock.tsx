import { Box } from "@mui/material";
import CopyButton from "@/components/CopyButton";

const PREVIEW_LENGTH = 40;

const previewOf = (value: string) => {
  const body = value.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return body.length > PREVIEW_LENGTH
    ? `${body.slice(0, PREVIEW_LENGTH)}…`
    : body;
};

export default function CodeBlock({
  value,
  label,
  preview = false,
}: {
  value: string;
  label: string;
  preview?: boolean;
}) {
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: preview ? "center" : "flex-start",
        gap: 0.5,
        py: preview ? 0 : 0.5,
      }}
    >
      <Box
        component={preview ? "code" : "pre"}
        aria-label={label}
        sx={{
          m: 0,
          flex: 1,
          minWidth: 0,
          fontFamily: "monospace",
          fontSize: 12,
          ...(preview
            ? {
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }
            : { whiteSpace: "pre-wrap", wordBreak: "break-all" }),
        }}
      >
        {preview ? previewOf(value) : value.trim()}
      </Box>
      <CopyButton value={value} label={label} />
    </Box>
  );
}
