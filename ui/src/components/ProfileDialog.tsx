import { useState } from "react";
import { MenuItem, TextField } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import { listProfileTypes } from "@/queries/profile_types";
import {
  createProfile,
  iccidError,
  imsiError,
  keyError,
  keyIdError,
  msisdnError,
  publicKeyError,
  routingIndicatorError,
  type CreateProfileParams,
} from "@/queries/profiles";

interface Form {
  iccid: string;
  imsi: string;
  mncLength: number;
  profileType: string;
  ki: string;
  opc: string;
  msisdn: string;
  suciKeyId: string;
  suciPublicKey: string;
  suciRoutingIndicator: string;
}

const emptyForm = (): Form => ({
  iccid: "",
  imsi: "",
  mncLength: 2,
  profileType: "",
  ki: "",
  opc: "",
  msisdn: "",
  suciKeyId: "",
  suciPublicKey: "",
  suciRoutingIndicator: "",
});

const toParams = (f: Form): CreateProfileParams => ({
  iccid: f.iccid,
  imsi: f.imsi,
  mnc_length: f.mncLength,
  profile_type: f.profileType,
  ki: f.ki,
  opc: f.opc,
  ...(f.msisdn ? { msisdn: f.msisdn } : {}),
  ...(f.suciPublicKey
    ? {
        suci: {
          key_id: Number(f.suciKeyId),
          public_key: f.suciPublicKey,
          ...(f.suciRoutingIndicator
            ? { routing_indicator: f.suciRoutingIndicator }
            : {}),
        },
      }
    : {}),
});

export default function ProfileDialog({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [form, setForm] = useState<Form>(emptyForm);
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));

  const types = useQuery({
    queryKey: ["profileTypes", "all"],
    queryFn: () => listProfileTypes({ perPage: 100 }),
  });

  const suci = form.suciPublicKey !== "";
  const isim =
    types.data?.items.find((t) => t.name === form.profileType)?.isim ?? false;
  const errors = {
    iccid: form.iccid ? iccidError(form.iccid) : undefined,
    imsi: form.imsi ? imsiError(form.imsi) : undefined,
    ki: form.ki ? keyError(form.ki) : undefined,
    opc: form.opc ? keyError(form.opc) : undefined,
    msisdn: msisdnError(form.msisdn),
    keyId: suci ? keyIdError(form.suciKeyId) : undefined,
    publicKey: suci ? publicKeyError(form.suciPublicKey) : undefined,
    routingIndicator: routingIndicatorError(form.suciRoutingIndicator),
  };

  const valid =
    iccidError(form.iccid) === undefined &&
    imsiError(form.imsi) === undefined &&
    keyError(form.ki) === undefined &&
    keyError(form.opc) === undefined &&
    form.profileType !== "" &&
    (!isim || form.msisdn !== "") &&
    Object.values(errors).every((e) => e === undefined);

  const create = useMutation({
    mutationFn: () => createProfile(toParams(form)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["profiles"] });
      showSnackbar("Profile created successfully.", "success");
      onClose();
    },
  });

  return (
    <EditDialog
      title="Create Profile"
      valid={valid}
      pending={create.isPending}
      error={create.error}
      onSubmit={() => create.mutate()}
      onClose={onClose}
      submitLabel="Create"
      pendingLabel="Creating…"
      failure="Could not create"
    >
      <TextField
        label="ICCID"
        value={form.iccid}
        onChange={(e) => set({ iccid: e.target.value.trim() })}
        error={errors.iccid !== undefined}
        helperText={errors.iccid ?? " "}
        required
        autoFocus
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="IMSI"
        value={form.imsi}
        onChange={(e) => set({ imsi: e.target.value.trim() })}
        error={errors.imsi !== undefined}
        helperText={errors.imsi ?? " "}
        required
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        select
        label="MNC length"
        value={form.mncLength}
        onChange={(e) => set({ mncLength: Number(e.target.value) })}
      >
        <MenuItem value={2}>2</MenuItem>
        <MenuItem value={3}>3</MenuItem>
      </TextField>
      <TextField
        select
        label="Profile type"
        value={form.profileType}
        onChange={(e) => set({ profileType: e.target.value })}
        required
        error={types.data !== undefined && types.data.items.length === 0}
        helperText={
          types.data && types.data.items.length === 0
            ? "No profile types yet."
            : " "
        }
      >
        {(types.data?.items ?? []).map((t) => (
          <MenuItem key={t.name} value={t.name}>
            {t.name}
          </MenuItem>
        ))}
      </TextField>
      <TextField
        label="Ki"
        value={form.ki}
        onChange={(e) => set({ ki: e.target.value.trim() })}
        error={errors.ki !== undefined}
        helperText={errors.ki ?? " "}
        required
        autoComplete="off"
      />
      <TextField
        label="OPc"
        value={form.opc}
        onChange={(e) => set({ opc: e.target.value.trim() })}
        error={errors.opc !== undefined}
        helperText={errors.opc ?? " "}
        required
        autoComplete="off"
      />
      <TextField
        label="MSISDN"
        value={form.msisdn}
        onChange={(e) => set({ msisdn: e.target.value.trim() })}
        error={errors.msisdn !== undefined}
        helperText={errors.msisdn ?? " "}
        required={isim}
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="SUCI home network public key"
        value={form.suciPublicKey}
        onChange={(e) => set({ suciPublicKey: e.target.value.trim() })}
        error={errors.publicKey !== undefined}
        helperText={errors.publicKey ?? " "}
      />
      <TextField
        label="SUCI key identifier"
        value={form.suciKeyId}
        onChange={(e) => set({ suciKeyId: e.target.value.trim() })}
        error={errors.keyId !== undefined}
        helperText={errors.keyId ?? " "}
        disabled={!suci}
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="Routing indicator"
        value={form.suciRoutingIndicator}
        onChange={(e) => set({ suciRoutingIndicator: e.target.value.trim() })}
        error={errors.routingIndicator !== undefined}
        helperText={errors.routingIndicator ?? " "}
        disabled={!suci}
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
    </EditDialog>
  );
}
