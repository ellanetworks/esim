import { useId, type ReactNode } from "react";
import { Box, Card, CardContent, Typography } from "@mui/material";
import ActionButton from "@/components/ActionButton";

export function InfoRow({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: "subgrid",
        columnGap: 2,
        alignItems: "center",
        py: 0.75,
        "&:not(:last-child)": {
          borderBottom: "1px solid",
          borderColor: "divider",
        },
      }}
    >
      <Typography variant="body2" sx={{ color: "text.secondary" }}>
        {label}
      </Typography>
      <Typography
        variant="body2"
        component="div"
        sx={{ minWidth: 0, overflowWrap: "anywhere" }}
      >
        {children}
      </Typography>
    </Box>
  );
}

export function EditButton({
  label,
  onClick,
  disabledReason,
}: {
  label: string;
  onClick: () => void;
  disabledReason?: string;
}) {
  return (
    <ActionButton
      size="small"
      variant="contained"
      color="success"
      aria-label={label}
      onClick={onClick}
      reason={disabledReason}
    >
      Edit
    </ActionButton>
  );
}

export function InfoCard({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <Card
      variant="outlined"
      component="section"
      aria-labelledby={id}
      sx={{ height: "100%" }}
    >
      <CardContent>
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 1,
            mb: 1.5,
          }}
        >
          <Typography id={id} variant="h6" component="h2" sx={{ mr: "auto" }}>
            {title}
          </Typography>
          {action && <Box sx={{ ml: "auto" }}>{action}</Box>}
        </Box>
        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: "max-content minmax(0, 1fr)",
            "& > *": { gridColumn: "1 / -1" },
          }}
        >
          {children}
        </Box>
      </CardContent>
    </Card>
  );
}
