import { useState } from "react";
import { FormControlLabel, Radio, RadioGroup, TextField } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import { activationCodeError, queueDownload } from "@/queries/eim";

type Source = "activation_code" | "smdp_address";

export default function DownloadDialog({
  eid,
  onClose,
}: {
  eid: string;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [source, setSource] = useState<Source>("activation_code");
  const [code, setCode] = useState("");
  const [address, setAddress] = useState("");
  const [matchingId, setMatchingId] = useState("");

  const mutation = useMutation({
    mutationFn: () =>
      queueDownload(
        eid,
        source === "activation_code"
          ? { activation_code: code }
          : {
              smdp_address: address,
              ...(matchingId !== "" && { matching_id: matchingId }),
            },
      ),
    onSuccess: (pkg) => {
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      void queryClient.invalidateQueries({ queryKey: ["eimPackages"] });
      showSnackbar(`Profile download queued in package ${pkg.id}.`, "success");
      onClose();
    },
  });

  const codeProblem = code === "" ? undefined : activationCodeError(code);
  const dollar = (v: string) => (v.includes("$") ? "No $." : undefined);
  const addressProblem = dollar(address);
  const matchingProblem = dollar(matchingId);
  const valid =
    source === "activation_code"
      ? code !== "" && codeProblem === undefined
      : address !== "" &&
        addressProblem === undefined &&
        matchingProblem === undefined;

  return (
    <EditDialog
      title="Download a Profile"
      valid={valid}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Queue"
      pendingLabel="Queuing…"
      failure="Could not queue the download"
    >
      <RadioGroup
        aria-label="Profile source"
        value={source}
        onChange={(e) => setSource(e.target.value as Source)}
      >
        <FormControlLabel
          value="activation_code"
          control={<Radio />}
          label="Activation code"
        />
        <FormControlLabel
          value="smdp_address"
          control={<Radio />}
          label="SM-DP+ address and matching ID"
        />
      </RadioGroup>
      {source === "activation_code" ? (
        <TextField
          label="Activation code"
          value={code}
          onChange={(e) => setCode(e.target.value.trim())}
          error={codeProblem !== undefined}
          helperText={codeProblem ?? "Such as 1$smdp.example.com$MATCHING-ID."}
          required
          autoFocus
        />
      ) : (
        <>
          <TextField
            label="SM-DP+ address"
            value={address}
            onChange={(e) => setAddress(e.target.value.trim())}
            error={addressProblem !== undefined}
            helperText={addressProblem ?? "The FQDN of the SM-DP+."}
            required
            autoFocus
          />
          <TextField
            label="Matching ID"
            value={matchingId}
            onChange={(e) => setMatchingId(e.target.value.trim())}
            error={matchingProblem !== undefined}
            helperText={
              matchingProblem ??
              "Empty for a Profile the SM-DP+ has by default."
            }
          />
        </>
      )}
    </EditDialog>
  );
}
