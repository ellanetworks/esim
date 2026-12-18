import { useState } from "react";
import {
  Checkbox,
  FormControl,
  FormControlLabel,
  FormGroup,
  FormLabel,
  MenuItem,
  TextField,
} from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  certificateError,
  EIM_ID_TYPES,
  EIM_PROTOCOLS,
  hexError,
  publicKeyError,
  queueECOs,
  type Eco,
  type EimConfigParams,
  type EimIdType,
  type EimProtocol,
} from "@/queries/eim";

export const ECO_OPERATIONS = {
  add_eim: "Add eIM",
  update_eim: "Update eIM",
  delete_eim: "Delete eIM",
  list_eim: "List eIMs",
} as const;

export type EcoOperation = keyof typeof ECO_OPERATIONS;

const ID_TYPE_LABELS: Record<EimIdType, string> = {
  oid: "OID",
  fqdn: "FQDN",
  proprietary: "Proprietary",
};

const PROTOCOL_LABELS: Record<EimProtocol, string> = {
  retrieve_https: "Retrieval over HTTPS",
  retrieve_coaps: "Retrieval over CoAPS",
  inject_https: "Injection over HTTPS",
  inject_coaps: "Injection over CoAPS",
  proprietary: "Proprietary",
};

const PEM_INPUT = {
  htmlInput: {
    spellCheck: false,
    style: { fontFamily: "monospace", fontSize: 12 },
  },
};

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

interface Form {
  operation: EcoOperation;
  eimId: string;
  eimIdType: EimIdType | "";
  fqdn: string;
  counter: string;
  associationToken: boolean;
  publicKey: string;
  certificate: string;
  tlsPublicKey: string;
  tlsCertificate: string;
  protocols: EimProtocol[];
  ciPkid: string;
  indirect: boolean;
}

const config = (f: Form, add: boolean): EimConfigParams | undefined => {
  if (f.eimId === "" || f.eimId.length > 128) return undefined;
  if (add && !/^[0-9]+$/.test(f.counter)) return undefined;
  if (!add && f.counter !== "" && !/^[0-9]+$/.test(f.counter)) return undefined;
  if (f.ciPkid !== "" && hexError(f.ciPkid)) return undefined;
  for (const [v, check] of [
    [f.publicKey, publicKeyError],
    [f.certificate, certificateError],
    [f.tlsPublicKey, publicKeyError],
    [f.tlsCertificate, certificateError],
  ] as const) {
    if (v !== "" && check(v)) return undefined;
  }
  return {
    eim_id: f.eimId,
    ...(f.eimIdType !== "" && { eim_id_type: f.eimIdType }),
    ...(f.fqdn !== "" && { eim_fqdn: f.fqdn }),
    ...(f.counter !== "" && { counter_value: Number(f.counter) }),
    ...(add && f.associationToken && { association_token: true }),
    ...(f.publicKey !== "" && { eim_public_key: f.publicKey }),
    ...(f.certificate !== "" && { eim_certificate: f.certificate }),
    ...(f.tlsPublicKey !== "" && {
      trusted_eim_public_key_tls: f.tlsPublicKey,
    }),
    ...(f.tlsCertificate !== "" && {
      trusted_certificate_tls: f.tlsCertificate,
    }),
    ...(f.protocols.length > 0 && { eim_supported_protocols: f.protocols }),
    ...(f.ciPkid !== "" && { euicc_ci_pkid: f.ciPkid }),
    ...(f.indirect && { indirect_profile_download: true }),
  };
};

const build = (f: Form): Eco | undefined => {
  switch (f.operation) {
    case "list_eim":
      return { list_eim: {} };
    case "delete_eim":
      return f.eimId === "" || f.eimId.length > 128
        ? undefined
        : { delete_eim: { eim_id: f.eimId } };
    case "add_eim": {
      const c = config(f, true);
      return c && { add_eim: c };
    }
    case "update_eim": {
      const c = config(f, false);
      return c && { update_eim: c };
    }
  }
};

export default function EcoDialog({
  eid,
  onClose,
}: {
  eid: string;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [form, setForm] = useState<Form>({
    operation: "list_eim",
    eimId: "",
    eimIdType: "",
    fqdn: "",
    counter: "",
    associationToken: false,
    publicKey: "",
    certificate: "",
    tlsPublicKey: "",
    tlsCertificate: "",
    protocols: [],
    ciPkid: "",
    indirect: false,
  });
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));
  const eco = build(form);

  const mutation = useMutation({
    mutationFn: () => queueECOs(eid, eco ? [eco] : []),
    onSuccess: (pkg) => {
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      void queryClient.invalidateQueries({ queryKey: ["eimPackages"] });
      showSnackbar(`eCO queued in package ${pkg.id}.`, "success");
      onClose();
    },
  });

  const op = form.operation;
  const configures = op === "add_eim" || op === "update_eim";
  const counterProblem =
    form.counter !== "" && !/^[0-9]+$/.test(form.counter)
      ? "A whole number."
      : undefined;
  const pkidProblem = shown(form.ciPkid, hexError);

  const pem = (
    label: string,
    key: "publicKey" | "certificate" | "tlsPublicKey" | "tlsCertificate",
    check: (v: string) => string | undefined,
    help: string,
  ) => {
    const problem = shown(form[key], check);
    return (
      <TextField
        label={label}
        value={form[key]}
        onChange={(e) => set({ [key]: e.target.value })}
        error={problem !== undefined}
        helperText={problem ?? help}
        multiline
        minRows={3}
        maxRows={8}
        slotProps={PEM_INPUT}
      />
    );
  };

  return (
    <EditDialog
      title="Manage eIMs"
      valid={eco !== undefined}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Queue"
      pendingLabel="Queuing…"
      failure="Could not queue the eCO"
      maxWidth="md"
    >
      <TextField
        select
        label="Operation"
        value={op}
        onChange={(e) => set({ operation: e.target.value as EcoOperation })}
        helperText="eIM Configuration Operations change which eIMs manage the eUICC."
        autoFocus
      >
        {Object.entries(ECO_OPERATIONS).map(([value, label]) => (
          <MenuItem key={value} value={value}>
            {label}
          </MenuItem>
        ))}
      </TextField>
      {op !== "list_eim" && (
        <TextField
          label="eIM ID"
          value={form.eimId}
          onChange={(e) => set({ eimId: e.target.value.trim() })}
          helperText="1 to 128 characters."
          required
        />
      )}
      {configures && (
        <>
          <TextField
            select
            label="eIM ID type"
            value={form.eimIdType}
            onChange={(e) => set({ eimIdType: e.target.value as EimIdType })}
          >
            <MenuItem value="">Not set</MenuItem>
            {EIM_ID_TYPES.map((t) => (
              <MenuItem key={t} value={t}>
                {ID_TYPE_LABELS[t]}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            label="eIM FQDN"
            value={form.fqdn}
            onChange={(e) => set({ fqdn: e.target.value.trim() })}
            helperText={
              op === "add_eim"
                ? "Required unless the eIM ID type is FQDN, and empty when it is."
                : " "
            }
          />
          <TextField
            label="Counter value"
            value={form.counter}
            onChange={(e) => set({ counter: e.target.value.trim() })}
            error={counterProblem !== undefined}
            helperText={counterProblem ?? " "}
            required={op === "add_eim"}
            slotProps={{ htmlInput: { inputMode: "numeric" } }}
          />
          {op === "add_eim" && (
            <FormControlLabel
              control={
                <Checkbox
                  checked={form.associationToken}
                  onChange={(e) => set({ associationToken: e.target.checked })}
                />
              }
              label="Ask the eUICC to generate an association token"
            />
          )}
          {pem(
            "eIM public key",
            "publicKey",
            publicKeyError,
            op === "add_eim"
              ? "PEM. Add eIM needs the public key or the certificate."
              : "PEM.",
          )}
          {pem("eIM certificate", "certificate", certificateError, "PEM.")}
          {pem(
            "Trusted TLS public key",
            "tlsPublicKey",
            publicKeyError,
            "PEM.",
          )}
          {pem(
            "Trusted TLS certificate",
            "tlsCertificate",
            certificateError,
            "PEM.",
          )}
          <FormControl component="fieldset">
            <FormLabel component="legend">Supported protocols</FormLabel>
            <FormGroup>
              {EIM_PROTOCOLS.map((p) => (
                <FormControlLabel
                  key={p}
                  control={
                    <Checkbox
                      checked={form.protocols.includes(p)}
                      onChange={(e) =>
                        set({
                          protocols: e.target.checked
                            ? [...form.protocols, p]
                            : form.protocols.filter((x) => x !== p),
                        })
                      }
                    />
                  }
                  label={PROTOCOL_LABELS[p]}
                />
              ))}
            </FormGroup>
          </FormControl>
          <TextField
            label="eUICC CI PKID"
            value={form.ciPkid}
            onChange={(e) => set({ ciPkid: e.target.value.trim() })}
            error={pkidProblem !== undefined}
            helperText={
              pkidProblem ??
              "SubjectKeyIdentifier of the CI the eUICC uses for this eIM, in hex."
            }
          />
          <FormControlLabel
            control={
              <Checkbox
                checked={form.indirect}
                onChange={(e) => set({ indirect: e.target.checked })}
              />
            }
            label="Indirect profile download"
          />
        </>
      )}
    </EditDialog>
  );
}
