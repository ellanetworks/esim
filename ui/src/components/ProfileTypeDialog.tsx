import { useState, type ReactNode } from "react";
import {
  Box,
  Button,
  FormControlLabel,
  FormHelperText,
  MenuItem,
  Stack,
  Switch,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
} from "@mui/material";
import { Add as AddIcon } from "@mui/icons-material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import EditDialog from "@/components/EditDialog";
import {
  PLMN_LISTS,
  PLMNTable,
  ServicesTable,
  type PLMNListKey,
} from "@/components/ProfileTypeTables";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  ACCESS_TECHNOLOGIES,
  accessTechnologyLabels,
  attemptsError,
  createProfileType,
  defaultProfileTypeSettings,
  ISIM_EXCLUSIVE_USIM_SERVICES,
  ISIM_SERVICES,
  isimServicesError,
  MAX_FPLMNS,
  MAX_PLMNS,
  nameError,
  plmnError,
  profileTypeSettings,
  samePLMN,
  smscAddressError,
  spnError,
  suciSchemeLabels,
  updateProfileType,
  USIM_SERVICES,
  usimServicesError,
  type AccessTechnology,
  type PLMN,
  type PLMNAccess,
  type ProfileType,
  type ProfileTypeSettings,
  type SUCIScheme,
} from "@/queries/profile_types";

const SCHEMES: SUCIScheme[] = ["none", "null", "profile_a", "profile_b"];

function ApplicationFields({
  isim,
  scheme,
  onChange,
}: {
  isim: boolean;
  scheme: SUCIScheme;
  onChange: (
    patch: Partial<
      Pick<ProfileTypeSettings, "isim" | "suci_protection_scheme">
    >,
  ) => void;
}) {
  return (
    <>
      <FormControlLabel
        label="ISIM application"
        control={
          <Switch
            checked={isim}
            onChange={(e) => onChange({ isim: e.target.checked })}
          />
        }
      />
      <TextField
        select
        label="SUCI protection scheme"
        value={scheme}
        onChange={(e) =>
          onChange({ suci_protection_scheme: e.target.value as SUCIScheme })
        }
      >
        {SCHEMES.map((s) => (
          <MenuItem key={s} value={s}>
            {suciSchemeLabels[s]}
          </MenuItem>
        ))}
      </TextField>
    </>
  );
}

function SPNField({
  value,
  onChange,
}: {
  value: string;
  onChange: (spn: string) => void;
}) {
  const error = spnError(value);
  return (
    <TextField
      label="Service provider name"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      error={error !== undefined}
      helperText={error ?? " "}
    />
  );
}

function SMSCField({
  value,
  onChange,
}: {
  value: string;
  onChange: (smsc: string) => void;
}) {
  const error = value === "" ? undefined : smscAddressError(value);
  return (
    <TextField
      label="SMSC address"
      value={value}
      onChange={(e) => onChange(e.target.value.trim())}
      error={error !== undefined}
      helperText={error ?? " "}
      required
      slotProps={{ htmlInput: { inputMode: "numeric" } }}
    />
  );
}

export function CreateProfileTypeDialog({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { showSnackbar } = useSnackbar();
  const [name, setName] = useState("");
  const [settings, setSettings] = useState(() => {
    const d = defaultProfileTypeSettings();
    return {
      isim: d.isim,
      suci_protection_scheme: d.suci_protection_scheme,
      spn: d.spn,
      smsc_address: d.smsc_address,
    };
  });

  const mutation = useMutation({
    mutationFn: () =>
      createProfileType(name, {
        ...settings,
        pin: defaultProfileTypeSettings().pin,
        refuse_field_test_euiccs:
          defaultProfileTypeSettings().refuse_field_test_euiccs,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["profileTypes"] });
      showSnackbar("Profile type created successfully.", "success");
      onClose();
      navigate(`/profile-types/${encodeURIComponent(name)}`);
    },
  });

  const error = name === "" ? undefined : nameError(name);

  return (
    <EditDialog
      title="Create Profile Type"
      valid={
        nameError(name) === undefined &&
        spnError(settings.spn) === undefined &&
        smscAddressError(settings.smsc_address) === undefined
      }
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel="Create"
      pendingLabel="Creating…"
      failure="Could not create the profile type"
    >
      <TextField
        label="Name"
        value={name}
        onChange={(e) => setName(e.target.value.trim())}
        error={error !== undefined}
        helperText={error ?? " "}
        required
        autoFocus
      />
      <ApplicationFields
        isim={settings.isim}
        scheme={settings.suci_protection_scheme}
        onChange={(patch) => setSettings((s) => ({ ...s, ...patch }))}
      />
      <SPNField
        value={settings.spn}
        onChange={(spn) => setSettings((s) => ({ ...s, spn }))}
      />
      <SMSCField
        value={settings.smsc_address}
        onChange={(smsc_address) =>
          setSettings((s) => ({ ...s, smsc_address }))
        }
      />
    </EditDialog>
  );
}

function EditSettingsDialog({
  profileType,
  title,
  valid,
  patch,
  onClose,
  maxWidth,
  children,
}: {
  profileType: ProfileType;
  title: string;
  valid: boolean;
  patch: () => Partial<ProfileTypeSettings>;
  onClose: () => void;
  maxWidth?: "sm" | "md";
  children: ReactNode;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();

  const mutation = useMutation({
    mutationFn: () =>
      updateProfileType(profileType.name, {
        ...profileTypeSettings(profileType),
        ...patch(),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["profileTypes"] });
      showSnackbar("Profile type updated successfully.", "success");
      onClose();
    },
  });

  return (
    <EditDialog
      title={title}
      valid={valid}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      failure="Could not update the profile type"
      maxWidth={maxWidth}
    >
      {children}
    </EditDialog>
  );
}

export interface EditProfileTypeDialogProps {
  profileType: ProfileType;
  onClose: () => void;
}

export function EditApplicationsDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [value, setValue] = useState({
    isim: profileType.isim,
    suci_protection_scheme: profileType.suci_protection_scheme,
  });
  const conflict =
    isimServicesError(profileType.isim_services, value.isim) ??
    usimServicesError(profileType.usim_services, value.isim);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Applications"
      valid={conflict === undefined}
      patch={() => value}
      onClose={onClose}
    >
      <ApplicationFields
        isim={value.isim}
        scheme={value.suci_protection_scheme}
        onChange={(patch) => setValue((v) => ({ ...v, ...patch }))}
      />
      {conflict && <FormHelperText error>{conflict}</FormHelperText>}
    </EditSettingsDialog>
  );
}

export function EditBrandingDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [spn, setSpn] = useState(profileType.spn);
  const [smsc, setSmsc] = useState(profileType.smsc_address);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Branding & SMS"
      valid={
        spnError(spn) === undefined && smscAddressError(smsc) === undefined
      }
      patch={() => ({ spn, smsc_address: smsc })}
      onClose={onClose}
    >
      <SPNField value={spn} onChange={setSpn} />
      <SMSCField value={smsc} onChange={setSmsc} />
    </EditSettingsDialog>
  );
}

function AddButton({
  reason,
  onClick,
}: {
  reason: string | undefined;
  onClick: () => void;
}) {
  return (
    <Tooltip title={reason ?? ""}>
      <span>
        <Button
          variant="outlined"
          startIcon={<AddIcon />}
          disabled={reason !== undefined}
          onClick={onClick}
        >
          Add
        </Button>
      </span>
    </Tooltip>
  );
}

const conflictingList: Record<PLMNListKey, PLMNListKey | undefined> = {
  hplmnwact: "fplmn",
  oplmnwact: undefined,
  fplmn: "hplmnwact",
};

export const addPLMNReason = (
  list: PLMNListKey,
  entries: PLMN[],
  candidate: PLMN,
  access: AccessTechnology[] | undefined,
  other: PLMN[],
): string | undefined => {
  if (entries.length >= (list === "fplmn" ? MAX_FPLMNS : MAX_PLMNS))
    return "The list is full.";
  const error = plmnError(candidate);
  if (error) return error;
  if (access !== undefined && access.length === 0)
    return "Select an access technology.";
  if (entries.some((p) => samePLMN(p, candidate)))
    return "The list has this network already.";
  const conflict = conflictingList[list];
  if (conflict && other.some((p) => samePLMN(p, candidate)))
    return `${PLMN_LISTS[conflict].label} include this network.`;
  return undefined;
};

export function EditPLMNListDialog({
  profileType,
  list,
  onClose,
}: EditProfileTypeDialogProps & { list: PLMNListKey }) {
  const withAccess = list !== "fplmn";
  const [entries, setEntries] = useState<PLMN[]>(profileType[list]);
  const [mcc, setMcc] = useState("");
  const [mnc, setMnc] = useState("");
  const [access, setAccess] = useState<AccessTechnology[]>(["ngran", "eutran"]);
  const conflict = conflictingList[list];
  const reason = addPLMNReason(
    list,
    entries,
    { mcc, mnc },
    withAccess ? access : undefined,
    conflict ? profileType[conflict] : [],
  );

  const add = () => {
    const entry: PLMN | PLMNAccess = withAccess
      ? {
          mcc,
          mnc,
          access_technologies: ACCESS_TECHNOLOGIES.filter((t) =>
            access.includes(t),
          ),
        }
      : { mcc, mnc };
    setEntries([...entries, entry]);
    setMcc("");
    setMnc("");
  };

  return (
    <EditSettingsDialog
      profileType={profileType}
      title={`Edit ${PLMN_LISTS[list].title}`}
      valid
      patch={() => ({ [list]: entries }) as Partial<ProfileTypeSettings>}
      onClose={onClose}
      maxWidth="md"
    >
      <Stack
        direction="row"
        spacing={1}
        useFlexGap
        sx={{ alignItems: "center", flexWrap: "wrap" }}
      >
        <TextField
          label="MCC"
          size="small"
          value={mcc}
          onChange={(e) => setMcc(e.target.value.trim())}
          sx={{ width: 96 }}
          slotProps={{ htmlInput: { inputMode: "numeric", maxLength: 3 } }}
        />
        <TextField
          label="MNC"
          size="small"
          value={mnc}
          onChange={(e) => setMnc(e.target.value.trim())}
          sx={{ width: 96 }}
          slotProps={{ htmlInput: { inputMode: "numeric", maxLength: 3 } }}
        />
        {withAccess && (
          <ToggleButtonGroup
            size="small"
            value={access}
            onChange={(_e, v: AccessTechnology[]) => setAccess(v)}
            aria-label="Access technologies"
          >
            {ACCESS_TECHNOLOGIES.map((t) => (
              <ToggleButton key={t} value={t} sx={{ px: 1.5 }}>
                {accessTechnologyLabels[t]}
              </ToggleButton>
            ))}
          </ToggleButtonGroup>
        )}
        <AddButton reason={reason} onClick={add} />
      </Stack>
      <PLMNTable list={list} entries={entries} onChange={setEntries} />
    </EditSettingsDialog>
  );
}

export function EditServicesDialog({
  profileType,
  application,
  onClose,
}: EditProfileTypeDialogProps & { application: "usim" | "isim" }) {
  const key = application === "usim" ? "usim_services" : "isim_services";
  const names = application === "usim" ? USIM_SERVICES : ISIM_SERVICES;
  const [services, setServices] = useState<number[]>(profileType[key]);
  const [candidate, setCandidate] = useState<number | "">("");
  const options = Object.keys(names)
    .map(Number)
    .filter(
      (s) =>
        !services.includes(s) &&
        !(
          application === "usim" &&
          profileType.isim &&
          ISIM_EXCLUSIVE_USIM_SERVICES.includes(s)
        ),
    );
  const reason =
    options.length === 0
      ? "Every service is in the list."
      : candidate === ""
        ? "Select a service."
        : undefined;
  const label = application === "usim" ? "USIM services" : "ISIM services";

  return (
    <EditSettingsDialog
      profileType={profileType}
      title={`Edit ${application === "usim" ? "USIM" : "ISIM"} Services`}
      valid
      patch={() => ({ [key]: services }) as Partial<ProfileTypeSettings>}
      onClose={onClose}
      maxWidth="md"
    >
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <TextField
          select
          size="small"
          label="Service"
          value={candidate}
          onChange={(e) => setCandidate(Number(e.target.value))}
          sx={{ flex: 1 }}
        >
          {options.map((s) => (
            <MenuItem key={s} value={s}>
              {s} — {names[s]}
            </MenuItem>
          ))}
        </TextField>
        <AddButton
          reason={reason}
          onClick={() => {
            if (candidate === "") return;
            setServices([...services, candidate]);
            setCandidate("");
          }}
        />
      </Stack>
      <ServicesTable
        label={label}
        names={names}
        services={services}
        onRemove={(s) => setServices(services.filter((x) => x !== s))}
      />
    </EditSettingsDialog>
  );
}

export function EditPINPolicyDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [pin, setPin] = useState(profileType.pin);
  const pinError = attemptsError(pin.pin_attempts);
  const pukError = attemptsError(pin.puk_attempts);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit PIN Policy"
      valid={pinError === undefined && pukError === undefined}
      patch={() => ({ pin })}
      onClose={onClose}
    >
      <FormControlLabel
        label="PIN1 enabled"
        control={
          <Switch
            checked={pin.pin1_enabled}
            onChange={(e) => setPin({ ...pin, pin1_enabled: e.target.checked })}
          />
        }
      />
      <Box sx={{ display: "flex", gap: 2 }}>
        <TextField
          label="PIN attempts"
          type="number"
          value={pin.pin_attempts}
          onChange={(e) =>
            setPin({ ...pin, pin_attempts: Number(e.target.value) })
          }
          error={pinError !== undefined}
          helperText={pinError ?? " "}
          required
          fullWidth
        />
        <TextField
          label="PUK attempts"
          type="number"
          value={pin.puk_attempts}
          onChange={(e) =>
            setPin({ ...pin, puk_attempts: Number(e.target.value) })
          }
          error={pukError !== undefined}
          helperText={pukError ?? " "}
          required
          fullWidth
        />
      </Box>
    </EditSettingsDialog>
  );
}

export function EditDownloadPolicyDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [refuse, setRefuse] = useState(profileType.refuse_field_test_euiccs);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Download Policy"
      valid
      patch={() => ({ refuse_field_test_euiccs: refuse })}
      onClose={onClose}
    >
      <FormControlLabel
        label="Refuse Field-Test eUICCs"
        control={
          <Switch
            checked={refuse}
            onChange={(e) => setRefuse(e.target.checked)}
          />
        }
      />
    </EditSettingsDialog>
  );
}
