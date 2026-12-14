import { useState } from "react";
import { TextField, Typography } from "@mui/material";
import { useMutation } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { MAX_REASON_LENGTH } from "@/queries/profiles";

export default function ReasonDialog<T>({
  title,
  description,
  read,
  onRead,
  onClose,
}: {
  title: string;
  description: string;
  read: (reason: string) => Promise<T>;
  onRead: (value: T) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const trimmed = reason.trim();
  const tooLong = new TextEncoder().encode(trimmed).length > MAX_REASON_LENGTH;

  const reveal = useMutation({
    mutationFn: () => read(trimmed),
    onSuccess: (value) => {
      onRead(value);
      onClose();
    },
  });

  return (
    <EditDialog
      title={title}
      valid={trimmed !== "" && !tooLong}
      pending={reveal.isPending}
      error={reveal.error}
      onSubmit={() => reveal.mutate()}
      onClose={onClose}
      submitLabel="Reveal"
      pendingLabel="Revealing…"
      failure="Could not reveal"
    >
      <Typography variant="body2">{description}</Typography>
      <TextField
        label="Reason"
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        error={tooLong}
        helperText={tooLong ? `At most ${MAX_REASON_LENGTH} bytes.` : " "}
        required
        autoFocus
        autoComplete="off"
      />
    </EditDialog>
  );
}
