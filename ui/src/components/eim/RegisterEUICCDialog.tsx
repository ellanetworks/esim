import { useState } from "react";
import { TextField } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  certificateError,
  counterError,
  eidError,
  MAX_REGISTER_COUNTER,
  registerEUICC,
} from "@/queries/eim";

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

const PEM_INPUT = {
  htmlInput: {
    spellCheck: false,
    style: { fontFamily: "monospace", fontSize: 12 },
  },
};

const counterProblem = counterError(MAX_REGISTER_COUNTER);

export default function RegisterEUICCDialog({
  initialEid = "",
  onClose,
}: {
  initialEid?: string;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [eid, setEid] = useState(initialEid);
  const [counter, setCounter] = useState("");
  const [euiccCert, setEuiccCert] = useState("");
  const [eumCert, setEumCert] = useState("");

  const mutation = useMutation({
    mutationFn: () =>
      registerEUICC({
        eid,
        ...(counter !== "" && { counter_value: Number(counter) }),
        ...(euiccCert !== "" && { euicc_certificate: euiccCert }),
        ...(eumCert !== "" && { eum_certificate: eumCert }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      showSnackbar("eUICC registered successfully.", "success");
      onClose();
    },
  });

  const eidProblem = shown(eid, eidError);
  const counterIssue = shown(counter, counterProblem);
  const euiccProblem = shown(euiccCert, certificateError);
  const eumProblem = shown(eumCert, certificateError);
  const pairProblem =
    (euiccCert === "") !== (eumCert === "")
      ? "Give both certificates, or neither."
      : undefined;

  return (
    <EditDialog
      title="Register eUICC"
      valid={
        eidError(eid) === undefined &&
        counterIssue === undefined &&
        euiccProblem === undefined &&
        eumProblem === undefined &&
        pairProblem === undefined
      }
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Register"
      pendingLabel="Registering…"
      failure="Could not register the eUICC"
    >
      <TextField
        label="EID"
        value={eid}
        onChange={(e) => setEid(e.target.value.trim())}
        error={eidProblem !== undefined}
        helperText={eidProblem ?? " "}
        required
        autoFocus
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="Counter value"
        value={counter}
        onChange={(e) => setCounter(e.target.value.trim())}
        error={counterIssue !== undefined}
        helperText={
          counterIssue ??
          "The counterValue in the eIM Configuration Data on the eUICC. Default 0."
        }
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="eUICC certificate"
        value={euiccCert}
        onChange={(e) => setEuiccCert(e.target.value)}
        error={euiccProblem !== undefined || pairProblem !== undefined}
        helperText={
          euiccProblem ??
          pairProblem ??
          "PEM. Without it, the eIM asks the IPA on first contact."
        }
        multiline
        minRows={3}
        maxRows={8}
        slotProps={PEM_INPUT}
      />
      <TextField
        label="EUM certificate"
        value={eumCert}
        onChange={(e) => setEumCert(e.target.value)}
        error={eumProblem !== undefined}
        helperText={eumProblem ?? "PEM."}
        multiline
        minRows={3}
        maxRows={8}
        slotProps={PEM_INPUT}
      />
    </EditDialog>
  );
}
