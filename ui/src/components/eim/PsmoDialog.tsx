import { useState } from "react";
import { Checkbox, FormControlLabel, MenuItem, TextField } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  aidError,
  hexError,
  iccidError,
  oidError,
  PROFILE_CLASSES,
  queuePSMOs,
  type Psmo,
} from "@/queries/eim";

export const PSMO_OPERATIONS = {
  enable: "Enable profile",
  disable: "Disable profile",
  delete: "Delete profile",
  list_profile_info: "List profiles",
  get_rat: "Get rules authorisation table",
  configure_immediate_enable: "Configure immediate enable",
  set_fallback_attribute: "Set fallback attribute",
  unset_fallback_attribute: "Unset fallback attribute",
  set_default_dp_address: "Set default SM-DP+ address",
} as const;

export type PsmoOperation = keyof typeof PSMO_OPERATIONS;

const ICCID_OPERATIONS: PsmoOperation[] = [
  "enable",
  "disable",
  "delete",
  "set_fallback_attribute",
];

const LIST_FILTERS = {
  all: "Every profile",
  iccid: "One ICCID",
  isdp_aid: "One ISD-P AID",
  profile_class: "One profile class",
} as const;

type ListFilter = keyof typeof LIST_FILTERS;

type ProfileClass = (typeof PROFILE_CLASSES)[number];

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

interface Form {
  operation: PsmoOperation;
  iccid: string;
  rollback: boolean;
  filter: ListFilter;
  isdpAid: string;
  profileClass: ProfileClass;
  tags: string;
  immediateEnable: boolean;
  smdpOid: string;
  smdpAddress: string;
  address: string;
}

const build = (f: Form): Psmo | undefined => {
  switch (f.operation) {
    case "enable":
      return iccidError(f.iccid)
        ? undefined
        : { enable: { iccid: f.iccid, rollback: f.rollback } };
    case "disable":
      return iccidError(f.iccid) ? undefined : { disable: { iccid: f.iccid } };
    case "delete":
      return iccidError(f.iccid) ? undefined : { delete: { iccid: f.iccid } };
    case "set_fallback_attribute":
      return iccidError(f.iccid)
        ? undefined
        : { set_fallback_attribute: { iccid: f.iccid } };
    case "list_profile_info": {
      if (f.tags !== "" && hexError(f.tags)) return undefined;
      const tags = f.tags === "" ? {} : { tags: f.tags };
      switch (f.filter) {
        case "all":
          return { list_profile_info: tags };
        case "iccid":
          return iccidError(f.iccid)
            ? undefined
            : { list_profile_info: { iccid: f.iccid, ...tags } };
        case "isdp_aid":
          return aidError(f.isdpAid)
            ? undefined
            : { list_profile_info: { isdp_aid: f.isdpAid, ...tags } };
        case "profile_class":
          return {
            list_profile_info: { profile_class: f.profileClass, ...tags },
          };
      }
      return undefined;
    }
    case "get_rat":
      return { get_rat: {} };
    case "unset_fallback_attribute":
      return { unset_fallback_attribute: {} };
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

export default function PsmoDialog({
  eid,
  onClose,
}: {
  eid: string;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [form, setForm] = useState<Form>({
    operation: "list_profile_info",
    iccid: "",
    rollback: false,
    filter: "all",
    isdpAid: "",
    profileClass: "operational",
    tags: "",
    immediateEnable: false,
    smdpOid: "",
    smdpAddress: "",
    address: "",
  });
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));
  const psmo = build(form);

  const mutation = useMutation({
    mutationFn: () => queuePSMOs(eid, psmo ? [psmo] : []),
    onSuccess: (pkg) => {
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      void queryClient.invalidateQueries({ queryKey: ["eimPackages"] });
      showSnackbar(`PSMO queued in package ${pkg.id}.`, "success");
      onClose();
    },
  });

  const op = form.operation;
  const needsIccid =
    ICCID_OPERATIONS.includes(op) ||
    (op === "list_profile_info" && form.filter === "iccid");
  const iccidProblem = shown(form.iccid, iccidError);
  const aidProblem = shown(form.isdpAid, aidError);
  const tagsProblem = shown(form.tags, hexError);
  const oidProblem = shown(form.smdpOid, oidError);

  return (
    <EditDialog
      title="Queue PSMO"
      valid={psmo !== undefined}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Queue"
      pendingLabel="Queuing…"
      failure="Could not queue the PSMO"
    >
      <TextField
        select
        label="Operation"
        value={op}
        onChange={(e) => set({ operation: e.target.value as PsmoOperation })}
        helperText="The eIM signs it into an eUICC Package that the IPA retrieves."
        autoFocus
      >
        {Object.entries(PSMO_OPERATIONS).map(([value, label]) => (
          <MenuItem key={value} value={value}>
            {label}
          </MenuItem>
        ))}
      </TextField>
      {op === "list_profile_info" && (
        <TextField
          select
          label="Profiles"
          value={form.filter}
          onChange={(e) => set({ filter: e.target.value as ListFilter })}
        >
          {Object.entries(LIST_FILTERS).map(([value, label]) => (
            <MenuItem key={value} value={value}>
              {label}
            </MenuItem>
          ))}
        </TextField>
      )}
      {needsIccid && (
        <TextField
          label="ICCID"
          value={form.iccid}
          onChange={(e) => set({ iccid: e.target.value.trim() })}
          error={iccidProblem !== undefined}
          helperText={iccidProblem ?? " "}
          required
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />
      )}
      {op === "enable" && (
        <FormControlLabel
          control={
            <Checkbox
              checked={form.rollback}
              onChange={(e) => set({ rollback: e.target.checked })}
            />
          }
          label="Roll back to the previous profile if the eIM cannot be reached with the new one"
        />
      )}
      {op === "list_profile_info" && form.filter === "isdp_aid" && (
        <TextField
          label="ISD-P AID"
          value={form.isdpAid}
          onChange={(e) => set({ isdpAid: e.target.value.trim() })}
          error={aidProblem !== undefined}
          helperText={aidProblem ?? "Hex."}
          required
        />
      )}
      {op === "list_profile_info" && form.filter === "profile_class" && (
        <TextField
          select
          label="Profile class"
          value={form.profileClass}
          onChange={(e) =>
            set({ profileClass: e.target.value as ProfileClass })
          }
        >
          {PROFILE_CLASSES.map((c) => (
            <MenuItem key={c} value={c}>
              {c[0].toUpperCase() + c.slice(1)}
            </MenuItem>
          ))}
        </TextField>
      )}
      {op === "list_profile_info" && (
        <TextField
          label="Tags"
          value={form.tags}
          onChange={(e) => set({ tags: e.target.value.trim() })}
          error={tagsProblem !== undefined}
          helperText={
            tagsProblem ??
            "The tags of the ProfileInfo fields to return, in hex. Empty returns the default fields."
          }
        />
      )}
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
