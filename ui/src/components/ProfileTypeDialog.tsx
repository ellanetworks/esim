import { useRef, useState, type ChangeEvent, type ReactNode } from "react";
import {
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  FormHelperText,
  MenuItem,
  Stack,
  Switch,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Skeleton,
  Tooltip,
} from "@mui/material";
import { Add as AddIcon } from "@mui/icons-material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import EditDialog from "@/components/EditDialog";
import {
  NotificationsTable,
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
  deviceSPNError,
  iconError,
  iconMediaType,
  ISIM_EXCLUSIVE_USIM_SERVICES,
  ISIM_SERVICES,
  isimServicesError,
  MAX_FPLMNS,
  MAX_NOTIFICATIONS,
  MAX_PLMNS,
  NOTIFICATION_EVENTS,
  notificationAddressError,
  notificationEventLabels,
  plmnError,
  profileNameError,
  profileTypeSettings,
  samePLMN,
  smscAddressError,
  spnError,
  suciSchemeLabels,
  updateProfileType,
  USIM_SERVICES,
  usimServicesError,
  type AccessTechnology,
  type NotificationConfig,
  type NotificationEvent,
  type PLMN,
  type PPR,
  type PLMNAccess,
  type ProfileType,
  type ProfileTypeSettings,
  type SUCIScheme,
} from "@/queries/profile_types";
import { nameError } from "@/queries/utils";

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
  label = "Service provider name",
  value,
  onChange,
}: {
  label?: string;
  value: string;
  onChange: (spn: string) => void;
}) {
  const error = spnError(value);
  return (
    <TextField
      label={label}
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
        allow_field_test_euiccs:
          defaultProfileTypeSettings().allow_field_test_euiccs,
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

export function EditSPNDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [spn, setSpn] = useState(profileType.spn);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Service Provider Name"
      valid={spnError(spn) === undefined}
      patch={() => ({ spn })}
      onClose={onClose}
    >
      <SPNField
        label="SIM service provider name (EF.SPN)"
        value={spn}
        onChange={setSpn}
      />
    </EditSettingsDialog>
  );
}

export function EditSMSDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [smsc, setSmsc] = useState(profileType.smsc_address);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit SMS"
      valid={smscAddressError(smsc) === undefined}
      patch={() => ({ smsc_address: smsc })}
      onClose={onClose}
    >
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
  const [allow, setAllow] = useState(profileType.allow_field_test_euiccs);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Download Policy"
      valid
      patch={() => ({ allow_field_test_euiccs: allow })}
      onClose={onClose}
    >
      <FormControlLabel
        label="Allow Field-Test eUICCs"
        control={
          <Switch
            checked={allow}
            onChange={(e) => setAllow(e.target.checked)}
          />
        }
      />
    </EditSettingsDialog>
  );
}

const toBase64 = (bytes: Uint8Array) =>
  btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));

export function IconPreview({ icon }: { icon: string }) {
  return (
    <Box
      component="img"
      src={`data:${iconMediaType(icon)};base64,${icon}`}
      alt="Icon"
      sx={{ width: 64, height: 64, flexShrink: 0, objectFit: "contain" }}
    />
  );
}

export function EditDeviceDisplayDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [metadata, setMetadata] = useState(profileType.metadata);
  const [iconProblem, setIconProblem] = useState<string>();
  const input = useRef<HTMLInputElement>(null);
  const spnProblem = deviceSPNError(metadata.service_provider_name);
  const nameProblem = profileNameError(metadata.profile_name);

  const upload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const problem = iconError(bytes);
    setIconProblem(problem);
    if (problem === undefined)
      setMetadata((m) => ({ ...m, icon: toBase64(bytes) }));
  };

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Device Display"
      valid={spnProblem === undefined && nameProblem === undefined}
      patch={() => ({ metadata })}
      onClose={onClose}
    >
      <TextField
        label="Service provider name"
        value={metadata.service_provider_name}
        onChange={(e) =>
          setMetadata((m) => ({ ...m, service_provider_name: e.target.value }))
        }
        error={spnProblem !== undefined}
        helperText={spnProblem ?? " "}
      />
      <TextField
        label="Profile name"
        value={metadata.profile_name}
        onChange={(e) =>
          setMetadata((m) => ({ ...m, profile_name: e.target.value }))
        }
        error={nameProblem !== undefined}
        helperText={nameProblem ?? " "}
        required
      />
      <Stack direction="row" spacing={2} sx={{ alignItems: "center" }}>
        {metadata.icon ? (
          <IconPreview icon={metadata.icon} />
        ) : (
          <Skeleton
            variant="rounded"
            animation={false}
            width={64}
            height={64}
            component="figure"
            aria-label="No icon"
            sx={{ flexShrink: 0, m: 0 }}
          />
        )}
        <Button variant="outlined" onClick={() => input.current?.click()}>
          Upload icon
        </Button>
        <Tooltip title={metadata.icon ? "" : "There is no icon."}>
          <span>
            <Button
              variant="outlined"
              color="error"
              disabled={!metadata.icon}
              onClick={() => setMetadata((m) => ({ ...m, icon: "" }))}
            >
              Remove
            </Button>
          </span>
        </Tooltip>
        <input
          ref={input}
          type="file"
          accept="image/png,image/jpeg"
          hidden
          aria-label="Icon file"
          onChange={(e) => void upload(e)}
        />
      </Stack>
      <FormHelperText error={iconProblem !== undefined}>
        {iconProblem ?? "PNG or JPEG, 64 × 64 pixels, up to 1 KB."}
      </FormHelperText>
    </EditSettingsDialog>
  );
}

const NO_PROFILE_OWNER = "Needs the profile owner.";

function PPRSwitch({
  label,
  checked,
  owner,
  onChange,
}: {
  label: string;
  checked: boolean;
  owner: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <Tooltip title={owner ? "" : NO_PROFILE_OWNER}>
      <FormControlLabel
        label={label}
        disabled={!owner}
        control={
          <Switch
            checked={checked}
            onChange={(e) => onChange(e.target.checked)}
          />
        }
      />
    </Tooltip>
  );
}

export function EditProfilePolicyDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [owner, setOwner] = useState(profileType.metadata.profile_owner);
  const [rules, setRules] = useState<PPR[]>(
    profileType.metadata.profile_policy_rules,
  );
  const toggle = (rule: PPR, on: boolean) =>
    setRules((r) =>
      on ? [...r.filter((x) => x !== rule), rule] : r.filter((x) => x !== rule),
    );

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Profile Policy"
      valid
      patch={() => ({
        metadata: {
          ...profileType.metadata,
          profile_owner: owner,
          profile_policy_rules: owner ? rules : [],
        },
      })}
      onClose={onClose}
    >
      <FormControlLabel
        label="Include the profile owner"
        control={
          <Switch
            checked={owner}
            onChange={(e) => {
              setOwner(e.target.checked);
              if (!e.target.checked) setRules([]);
            }}
          />
        }
      />
      <PPRSwitch
        label="Forbid disabling (PPR1)"
        checked={rules.includes("ppr1")}
        owner={owner}
        onChange={(on) => toggle("ppr1", on)}
      />
      <PPRSwitch
        label="Forbid deletion (PPR2)"
        checked={rules.includes("ppr2")}
        owner={owner}
        onChange={(on) => toggle("ppr2", on)}
      />
    </EditSettingsDialog>
  );
}

export const addNotificationReason = (
  entries: NotificationConfig[],
  address: string,
  events: NotificationEvent[],
): string | undefined => {
  if (entries.length >= MAX_NOTIFICATIONS) return "The list is full.";
  const error = notificationAddressError(address);
  if (error) return error;
  if (events.length === 0) return "Select an event.";
  return undefined;
};

export function EditNotificationsDialog({
  profileType,
  onClose,
}: EditProfileTypeDialogProps) {
  const [entries, setEntries] = useState<NotificationConfig[]>(
    profileType.metadata.notifications,
  );
  const [address, setAddress] = useState("");
  const [events, setEvents] = useState<NotificationEvent[]>([]);
  const reason = addNotificationReason(entries, address, events);

  return (
    <EditSettingsDialog
      profileType={profileType}
      title="Edit Notifications"
      valid
      patch={() => ({
        metadata: { ...profileType.metadata, notifications: entries },
      })}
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
          label="Address"
          size="small"
          value={address}
          onChange={(e) => setAddress(e.target.value.trim())}
          sx={{ flex: 1, minWidth: 200 }}
        />
        {NOTIFICATION_EVENTS.map((e) => (
          <FormControlLabel
            key={e}
            label={notificationEventLabels[e]}
            control={
              <Checkbox
                size="small"
                checked={events.includes(e)}
                onChange={(ev) =>
                  setEvents((list) =>
                    ev.target.checked
                      ? [...list, e]
                      : list.filter((x) => x !== e),
                  )
                }
              />
            }
          />
        ))}
        <AddButton
          reason={reason}
          onClick={() => {
            setEntries([
              ...entries,
              {
                address,
                events: NOTIFICATION_EVENTS.filter((e) => events.includes(e)),
              },
            ]);
            setAddress("");
            setEvents([]);
          }}
        />
      </Stack>
      <NotificationsTable entries={entries} onChange={setEntries} />
    </EditSettingsDialog>
  );
}
