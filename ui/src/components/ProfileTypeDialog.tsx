import { useState } from "react";
import {
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  FormGroup,
  FormLabel,
  IconButton,
  MenuItem,
  Stack,
  Switch,
  TextField,
  Typography,
} from "@mui/material";
import { Add as AddIcon, Delete as DeleteIcon } from "@mui/icons-material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  ACCESS_TECHNOLOGIES,
  accessTechnologyLabels,
  attemptsError,
  createProfileType,
  defaultProfileTypeSettings,
  isimServicesError,
  MAX_PLMNS,
  nameError,
  parseServices,
  plmnError,
  spnError,
  smscAddressError,
  suciSchemeLabels,
  updateProfileType,
  usimServicesError,
  type AccessTechnology,
  type PLMN,
  type PLMNAccess,
  type ProfileType,
  type ProfileTypeSettings,
  type SUCIScheme,
} from "@/queries/profile_types";

const SCHEMES: SUCIScheme[] = ["none", "null", "profile_a", "profile_b"];

const emptyPLMNAccess = (): PLMNAccess => ({
  mcc: "",
  mnc: "",
  access_technologies: ["eutran"],
});

function PLMNListField<T extends PLMN>({
  label,
  helperText,
  value,
  onChange,
  empty,
  withAccess,
}: {
  label: string;
  helperText: string;
  value: T[];
  onChange: (value: T[]) => void;
  empty: () => T;
  withAccess?: boolean;
}) {
  const update = (i: number, patch: Partial<T>) =>
    onChange(value.map((p, j) => (j === i ? { ...p, ...patch } : p)));

  return (
    <Box component="fieldset" sx={{ border: 0, p: 0, m: 0 }}>
      <FormLabel component="legend">{label}</FormLabel>
      <Typography variant="body2" color="textSecondary" sx={{ mb: 1 }}>
        {helperText}
      </Typography>
      <Stack spacing={1}>
        {value.map((p, i) => {
          const error = plmnError(p);
          const access = (p as unknown as PLMNAccess).access_technologies;
          return (
            <Box
              key={i}
              sx={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 1,
              }}
            >
              <TextField
                label={`${label} ${i + 1} MCC`}
                value={p.mcc}
                onChange={(e) =>
                  update(i, { mcc: e.target.value.trim() } as Partial<T>)
                }
                error={!/^[0-9]{3}$/.test(p.mcc)}
                size="small"
                sx={{ width: 120 }}
                slotProps={{ htmlInput: { inputMode: "numeric" } }}
              />
              <TextField
                label={`${label} ${i + 1} MNC`}
                value={p.mnc}
                onChange={(e) =>
                  update(i, { mnc: e.target.value.trim() } as Partial<T>)
                }
                error={!/^[0-9]{2,3}$/.test(p.mnc)}
                size="small"
                sx={{ width: 120 }}
                slotProps={{ htmlInput: { inputMode: "numeric" } }}
              />
              {withAccess && (
                <FormGroup row>
                  {ACCESS_TECHNOLOGIES.map((t: AccessTechnology) => (
                    <FormControlLabel
                      key={t}
                      label={accessTechnologyLabels[t]}
                      control={
                        <Checkbox
                          size="small"
                          checked={access.includes(t)}
                          onChange={(e) =>
                            update(i, {
                              access_technologies: e.target.checked
                                ? [...access, t]
                                : access.filter((a) => a !== t),
                            } as unknown as Partial<T>)
                          }
                        />
                      }
                    />
                  ))}
                </FormGroup>
              )}
              <IconButton
                aria-label={`Remove ${label} ${i + 1}`}
                onClick={() => onChange(value.filter((_, j) => j !== i))}
                size="small"
              >
                <DeleteIcon fontSize="small" />
              </IconButton>
              {error && (
                <Typography variant="caption" color="error">
                  {error}
                </Typography>
              )}
            </Box>
          );
        })}
      </Stack>
      <Button
        startIcon={<AddIcon />}
        onClick={() => onChange([...value, empty()])}
        disabled={value.length >= MAX_PLMNS}
        size="small"
        sx={{ mt: 1 }}
      >
        Add {label}
      </Button>
    </Box>
  );
}

export default function ProfileTypeDialog({
  profileType,
  onClose,
}: {
  profileType?: ProfileType;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const editing = profileType !== undefined;
  const [name, setName] = useState(profileType?.name ?? "");
  const [settings, setSettings] = useState<ProfileTypeSettings>(() => {
    if (!profileType) return defaultProfileTypeSettings();
    const {
      name: _name,
      created_at: _c,
      updated_at: _u,
      ...rest
    } = profileType;
    return rest;
  });
  const [usimText, setUsimText] = useState(settings.usim_services.join(", "));
  const [isimText, setIsimText] = useState(settings.isim_services.join(", "));

  const set = (patch: Partial<ProfileTypeSettings>) =>
    setSettings((s) => ({ ...s, ...patch }));

  const usimServices = parseServices(usimText);
  const isimServices = parseServices(isimText);

  const body = (): ProfileTypeSettings => ({
    ...settings,
    usim_services: usimServices ?? [],
    isim_services: isimServices ?? [],
  });

  const mutation = useMutation({
    mutationFn: () =>
      editing
        ? updateProfileType(name, body())
        : createProfileType(name, body()),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["profileTypes"] });
      showSnackbar(
        editing
          ? "Profile type updated successfully."
          : "Profile type created successfully.",
        "success",
      );
      onClose();
    },
  });

  const errors = {
    name: name === "" || editing ? undefined : nameError(name),
    spn: spnError(settings.spn),
    smsc: smscAddressError(settings.smsc_address),
    usim: usimServicesError(usimServices, settings.isim),
    isim: isimServicesError(isimServices, settings.isim),
    pin: attemptsError(settings.pin.pin_attempts),
    puk: attemptsError(settings.pin.puk_attempts),
  };
  const plmnsValid = [
    ...settings.hplmnwact,
    ...settings.oplmnwact,
    ...settings.fplmn,
  ].every((p) => plmnError(p) === undefined);
  const valid =
    (editing || nameError(name) === undefined) &&
    Object.values(errors).every((e) => e === undefined) &&
    plmnsValid;

  return (
    <EditDialog
      title={editing ? "Edit Profile Type" : "Create Profile Type"}
      valid={valid}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      submitLabel={editing ? "Update" : "Create"}
      pendingLabel={editing ? "Updating…" : "Creating…"}
      failure={
        editing
          ? "Could not update the profile type"
          : "Could not create the profile type"
      }
    >
      <TextField
        label="Name"
        value={name}
        onChange={(e) => setName(e.target.value.trim())}
        error={errors.name !== undefined}
        helperText={
          errors.name ??
          (editing
            ? "The name cannot change."
            : "1 to 64 letters, digits, dots, underscores or hyphens.")
        }
        disabled={editing}
        required
        autoFocus={!editing}
      />
      <FormControlLabel
        label="ISIM application"
        control={
          <Switch
            checked={settings.isim}
            onChange={(e) => set({ isim: e.target.checked })}
          />
        }
      />
      <FormControlLabel
        label="5G (DF 5GS)"
        control={
          <Switch
            checked={settings.five_g}
            onChange={(e) =>
              set({
                five_g: e.target.checked,
                ...(!e.target.checked && { suci_protection_scheme: "none" }),
              })
            }
          />
        }
      />
      <TextField
        select
        label="SUCI protection scheme"
        value={settings.suci_protection_scheme}
        onChange={(e) =>
          set({ suci_protection_scheme: e.target.value as SUCIScheme })
        }
        disabled={!settings.five_g}
        helperText={
          settings.five_g
            ? "The handset computes the SUCI with the home network public key of the subscriber."
            : "Needs 5G."
        }
      >
        {SCHEMES.map((s) => (
          <MenuItem key={s} value={s}>
            {suciSchemeLabels[s]}
          </MenuItem>
        ))}
      </TextField>
      <TextField
        label="Service provider name"
        value={settings.spn}
        onChange={(e) => set({ spn: e.target.value })}
        error={errors.spn !== undefined}
        helperText={errors.spn ?? "At most 16 characters. Empty for none."}
      />
      <TextField
        label="SMSC address"
        value={settings.smsc_address}
        onChange={(e) => set({ smsc_address: e.target.value.trim() })}
        error={errors.smsc !== undefined}
        helperText={
          errors.smsc ??
          "E.164 number of the SMS service centre, without +. Empty for none."
        }
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <PLMNListField
        label="HPLMNwAcT"
        helperText="Home PLMNs with their access technologies, in order of priority."
        value={settings.hplmnwact}
        onChange={(hplmnwact) => set({ hplmnwact })}
        empty={emptyPLMNAccess}
        withAccess
      />
      <PLMNListField
        label="OPLMNwAcT"
        helperText="Operator-preferred PLMNs for roaming, in order of priority."
        value={settings.oplmnwact}
        onChange={(oplmnwact) => set({ oplmnwact })}
        empty={emptyPLMNAccess}
        withAccess
      />
      <PLMNListField
        label="FPLMN"
        helperText="Forbidden PLMNs."
        value={settings.fplmn}
        onChange={(fplmn) => set({ fplmn })}
        empty={() => ({ mcc: "", mnc: "" })}
      />
      <TextField
        label="Additional USIM services"
        value={usimText}
        onChange={(e) => setUsimText(e.target.value)}
        error={errors.usim !== undefined}
        helperText={
          errors.usim ?? "EF UST service numbers, separated by commas."
        }
      />
      <TextField
        label="ISIM services"
        value={isimText}
        onChange={(e) => setIsimText(e.target.value)}
        error={errors.isim !== undefined}
        helperText={
          errors.isim ?? "EF IST service numbers, separated by commas."
        }
        disabled={!settings.isim}
      />
      <FormControlLabel
        label="PIN1 enabled"
        control={
          <Switch
            checked={settings.pin.pin1_enabled}
            onChange={(e) =>
              set({ pin: { ...settings.pin, pin1_enabled: e.target.checked } })
            }
          />
        }
      />
      <Box sx={{ display: "flex", gap: 2 }}>
        <TextField
          label="PIN attempts"
          type="number"
          value={settings.pin.pin_attempts}
          onChange={(e) =>
            set({
              pin: { ...settings.pin, pin_attempts: Number(e.target.value) },
            })
          }
          error={errors.pin !== undefined}
          helperText={errors.pin ?? "1 to 15."}
          required
          fullWidth
        />
        <TextField
          label="PUK attempts"
          type="number"
          value={settings.pin.puk_attempts}
          onChange={(e) =>
            set({
              pin: { ...settings.pin, puk_attempts: Number(e.target.value) },
            })
          }
          error={errors.puk !== undefined}
          helperText={errors.puk ?? "1 to 15."}
          required
          fullWidth
        />
      </Box>
    </EditDialog>
  );
}
