import { useState } from "react";
import {
  Checkbox,
  FormControl,
  FormControlLabel,
  FormLabel,
  Radio,
  RadioGroup,
  TextField,
} from "@mui/material";
import { useMutation } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  certificateError,
  counterError,
  exportConfigurationData,
  hexError,
  MAX_EXPORT_COUNTER,
} from "@/queries/eim";
import { base64Bytes, downloadFile } from "@/utils/download";

type Format = "hex" | "der";

const counterProblem = counterError(MAX_EXPORT_COUNTER);

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

export default function ExportConfigDataDialog({
  onClose,
}: {
  onClose: () => void;
}) {
  const { showSnackbar } = useSnackbar();
  const [counter, setCounter] = useState("");
  const [token, setToken] = useState(false);
  const [tlsCert, setTlsCert] = useState("");
  const [ciPkid, setCiPkid] = useState("");
  const [request, setRequest] = useState(false);
  const [format, setFormat] = useState<Format>("hex");

  const mutation = useMutation({
    mutationFn: () =>
      exportConfigurationData({
        ...(counter !== "" && { counter_value: Number(counter) }),
        association_token: token,
        ...(tlsCert !== "" && { trusted_tls_certificate: tlsCert }),
        ...(ciPkid !== "" && { euicc_ci_pkid: ciPkid }),
        add_initial_eim_request: request,
      }),
    onSuccess: (data) => {
      const name = request
        ? "add-initial-eim-request"
        : "eim-configuration-data";
      if (format === "hex") {
        downloadFile(`${name}.hex`, `${data.hex}\n`, "text/plain");
      } else {
        downloadFile(
          `${name}.der`,
          base64Bytes(data.der),
          "application/octet-stream",
        );
      }
      showSnackbar("Configuration data exported.", "success");
      onClose();
    },
  });

  const counterIssue = shown(counter, counterProblem);
  const certProblem = shown(tlsCert, certificateError);
  const pkidProblem = shown(ciPkid, hexError);

  return (
    <EditDialog
      title="Export Configuration Data"
      valid={
        counterIssue === undefined &&
        certProblem === undefined &&
        pkidProblem === undefined
      }
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Export"
      pendingLabel="Exporting…"
      failure="Could not export the configuration data"
    >
      <TextField
        label="Counter value"
        value={counter}
        onChange={(e) => setCounter(e.target.value.trim())}
        error={counterIssue !== undefined}
        helperText={
          counterIssue ??
          "The initial counterValue of the eIM on the eUICC. Default 0."
        }
        autoFocus
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <FormControlLabel
        control={
          <Checkbox
            checked={token}
            onChange={(e) => setToken(e.target.checked)}
          />
        }
        label="Ask the eUICC to generate an association token"
      />
      <TextField
        label="Trusted TLS certificate"
        value={tlsCert}
        onChange={(e) => setTlsCert(e.target.value)}
        error={certProblem !== undefined}
        helperText={
          certProblem ??
          "PEM certificate the IPA trusts for the ESipa TLS server. Empty, the IPA uses its own trust anchors."
        }
        multiline
        minRows={3}
        maxRows={8}
        slotProps={{
          htmlInput: {
            spellCheck: false,
            style: { fontFamily: "monospace", fontSize: 12 },
          },
        }}
      />
      <TextField
        label="eUICC CI PKID"
        value={ciPkid}
        onChange={(e) => setCiPkid(e.target.value.trim())}
        error={pkidProblem !== undefined}
        helperText={
          pkidProblem ??
          "SubjectKeyIdentifier of the CI the eUICC uses for this eIM, in hex."
        }
      />
      <FormControlLabel
        control={
          <Checkbox
            checked={request}
            onChange={(e) => setRequest(e.target.checked)}
          />
        }
        label="Wrap the configuration in an AddInitialEimRequest"
      />
      <FormControl component="fieldset">
        <FormLabel component="legend">File format</FormLabel>
        <RadioGroup
          row
          value={format}
          onChange={(e) => setFormat(e.target.value as Format)}
        >
          <FormControlLabel value="hex" control={<Radio />} label="Hex" />
          <FormControlLabel value="der" control={<Radio />} label="DER" />
        </RadioGroup>
      </FormControl>
    </EditDialog>
  );
}
