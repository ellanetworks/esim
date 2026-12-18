import { useState } from "react";
import { Checkbox, FormControlLabel, MenuItem, TextField } from "@mui/material";
import EditDialog from "@/components/EditDialog";
import useQueuePsmo from "@/hooks/useQueuePsmo";
import { oidError, type Psmo } from "@/queries/eim";

const OPERATIONS = {
  configure_immediate_enable: "Configure immediate enable",
  set_default_dp_address: "Set default SM-DP+ address",
} as const;

type Operation = keyof typeof OPERATIONS;

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

interface Form {
  operation: Operation;
  immediateEnable: boolean;
  smdpOid: string;
  smdpAddress: string;
  address: string;
}

const build = (f: Form): Psmo | undefined => {
  switch (f.operation) {
    case "configure_immediate_enable":
      if (f.smdpOid !== "" && oidError(f.smdpOid)) return undefined;
      return {
        configure_immediate_enable: {
          immediate_enable: f.immediateEnable,
          ...(f.smdpOid !== "" && { default_smdp_oid: f.smdpOid }),
          ...(f.smdpAddress !== "" && {
            default_smdp_address: f.smdpAddress,
          }),
        },
      };
    case "set_default_dp_address":
      return f.address === ""
        ? undefined
        : { set_default_dp_address: { address: f.address } };
  }
};

export default function DeviceSettingsDialog({
  eid,
  onClose,
}: {
  eid: string;
  onClose: () => void;
}) {
  const [form, setForm] = useState<Form>({
    operation: "configure_immediate_enable",
    immediateEnable: false,
    smdpOid: "",
    smdpAddress: "",
    address: "",
  });
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));
  const psmo = build(form);

  const mutation = useQueuePsmo(eid, onClose);

  const op = form.operation;
  const oidProblem = shown(form.smdpOid, oidError);

  return (
    <EditDialog
      title="Device Settings"
      valid={psmo !== undefined}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => psmo && mutation.mutate(psmo)}
      onClose={onClose}
      submitLabel="Queue"
      pendingLabel="Queuing…"
      failure="Could not queue the device setting"
    >
      <TextField
        select
        label="Setting"
        value={op}
        onChange={(e) => set({ operation: e.target.value as Operation })}
        helperText="The eIM signs it into an eUICC Package that the IPA retrieves."
        autoFocus
      >
        {Object.entries(OPERATIONS).map(([value, label]) => (
          <MenuItem key={value} value={value}>
            {label}
          </MenuItem>
        ))}
      </TextField>
      {op === "configure_immediate_enable" && (
        <>
          <FormControlLabel
            control={
              <Checkbox
                checked={form.immediateEnable}
                onChange={(e) => set({ immediateEnable: e.target.checked })}
              />
            }
            label="Enable a downloaded profile immediately"
          />
          <TextField
            label="Default SM-DP+ OID"
            value={form.smdpOid}
            onChange={(e) => set({ smdpOid: e.target.value.trim() })}
            error={oidProblem !== undefined}
            helperText={oidProblem ?? " "}
          />
          <TextField
            label="Default SM-DP+ address"
            value={form.smdpAddress}
            onChange={(e) => set({ smdpAddress: e.target.value.trim() })}
            helperText=" "
          />
        </>
      )}
      {op === "set_default_dp_address" && (
        <TextField
          label="SM-DP+ address"
          value={form.address}
          onChange={(e) => set({ address: e.target.value.trim() })}
          helperText="The FQDN of the default SM-DP+."
          required
        />
      )}
    </EditDialog>
  );
}
