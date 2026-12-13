import { useState } from "react";
import { Box, Button, Link, Skeleton, Tooltip } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import ConfirmDialog from "@/components/ConfirmDialog";
import { EditButton, InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import {
  EditApplicationsDialog,
  EditBrandingDialog,
  EditDownloadPolicyDialog,
  EditPINPolicyDialog,
  EditPLMNListDialog,
  EditServicesDialog,
} from "@/components/ProfileTypeDialog";
import {
  PLMN_LISTS,
  PLMNTable,
  ServicesTable,
  type PLMNListKey,
} from "@/components/ProfileTypeTables";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import {
  applications,
  deleteProfileType,
  getProfileType,
  ISIM_SERVICES,
  suciSchemeLabels,
  USIM_SERVICES,
  type ProfileType,
} from "@/queries/profile_types";
import {
  NO_ISIM,
  NO_PROFILE_TYPE_WRITE,
  profileCountLabel,
} from "@/utils/reasons";

type Editing =
  | "applications"
  | "branding"
  | PLMNListKey
  | "usim"
  | "isim"
  | "pin"
  | "download"
  | "delete";

const PLMN_KEYS: PLMNListKey[] = ["hplmnwact", "oplmnwact", "fplmn"];

function Cards({
  t,
  editReason,
  onEdit,
}: {
  t: ProfileType;
  editReason?: string;
  onEdit: (card: Editing) => void;
}) {
  const edit = (card: Editing, label: string, reason = editReason) => (
    <EditButton
      label={label}
      onClick={() => onEdit(card)}
      disabledReason={reason}
    />
  );
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
        gap: 3,
      }}
    >
      <InfoCard
        title="Applications"
        action={edit("applications", "Edit applications")}
      >
        <InfoRow label="Profiles">
          <Link
            component={RouterLink}
            to={`/profiles?profile_type=${encodeURIComponent(t.name)}`}
            sx={{ color: "link", textDecoration: "underline" }}
          >
            {t.profile_count}
          </Link>
        </InfoRow>
        <InfoRow label="Applications">{applications(t)}</InfoRow>
        <InfoRow label="SUCI protection">
          {suciSchemeLabels[t.suci_protection_scheme]}
        </InfoRow>
      </InfoCard>
      <InfoCard
        title="Branding & SMS"
        action={edit("branding", "Edit branding and SMS")}
      >
        <InfoRow label="Service provider name">{t.spn || "—"}</InfoRow>
        <InfoRow label="SMSC address">
          {t.smsc_address ? `+${t.smsc_address}` : "—"}
        </InfoRow>
      </InfoCard>
      {PLMN_KEYS.map((key) => (
        <InfoCard
          key={key}
          title={PLMN_LISTS[key].title}
          action={edit(key, `Edit ${PLMN_LISTS[key].label.toLowerCase()}`)}
        >
          <PLMNTable list={key} entries={t[key]} />
        </InfoCard>
      ))}
      <InfoCard title="PIN Policy" action={edit("pin", "Edit PIN policy")}>
        <InfoRow label="PIN1">
          {t.pin.pin1_enabled ? "Enabled" : "Disabled"}
        </InfoRow>
        <InfoRow label="PIN attempts">{t.pin.pin_attempts}</InfoRow>
        <InfoRow label="PUK attempts">{t.pin.puk_attempts}</InfoRow>
      </InfoCard>
      <InfoCard
        title="Download Policy"
        action={edit("download", "Edit download policy")}
      >
        <InfoRow label="Field-Test eUICCs">
          {t.refuse_field_test_euiccs ? "Refused" : "Allowed"}
        </InfoRow>
      </InfoCard>
      <InfoCard
        title="USIM Services"
        action={edit("usim", "Edit USIM services")}
      >
        <ServicesTable
          label="USIM services"
          names={USIM_SERVICES}
          services={t.usim_services}
        />
      </InfoCard>
      <InfoCard
        title="ISIM Services"
        action={edit(
          "isim",
          "Edit ISIM services",
          editReason ?? (t.isim ? undefined : NO_ISIM),
        )}
      >
        <ServicesTable
          label="ISIM services"
          names={ISIM_SERVICES}
          services={t.isim_services}
        />
      </InfoCard>
    </Box>
  );
}

export default function ProfileTypeDetail() {
  const name = useParams<{ name: string }>().name ?? "";
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [editing, setEditing] = useState<Editing | null>(null);
  const editReason = auth.can("profile_type:write")
    ? undefined
    : NO_PROFILE_TYPE_WRITE;

  const profileType = useQuery({
    queryKey: ["profileTypes", "profileType", name],
    queryFn: () => getProfileType(name),
  });

  const remove = useMutation({
    mutationFn: () => deleteProfileType(name),
    onSuccess: () => {
      queryClient.removeQueries({
        queryKey: ["profileTypes", "profileType", name],
      });
      void queryClient.invalidateQueries({ queryKey: ["profileTypes"] });
      showSnackbar("Profile type deleted successfully.", "success");
      navigate("/profile-types", { replace: true });
    },
    onError: (error) => {
      setEditing(null);
      showSnackbar(
        `Failed to delete profile type: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  const count = profileType.data?.profile_count ?? 0;
  const deleteReason =
    editReason ??
    (count > 0 ? `Used by ${profileCountLabel(count)}.` : undefined);
  const t = profileType.data;
  const close = () => setEditing(null);

  return (
    <Box component="section" aria-labelledby="profile-type-title">
      <PageHeader
        id="profile-type-title"
        title={name}
        parent={{ label: "Profile Types", to: "/profile-types" }}
        action={
          <Tooltip title={deleteReason ?? ""}>
            <span>
              <Button
                variant="outlined"
                color="error"
                onClick={() => setEditing("delete")}
                disabled={deleteReason !== undefined || !t}
              >
                Delete
              </Button>
            </span>
          </Tooltip>
        }
      />
      <QueryAlert query={profileType} subject="this profile type" />
      {t ? (
        <Cards t={t} editReason={editReason} onEdit={setEditing} />
      ) : (
        !profileType.isError && <Skeleton variant="rounded" height={240} />
      )}
      {t && editing === "applications" && (
        <EditApplicationsDialog profileType={t} onClose={close} />
      )}
      {t && editing === "branding" && (
        <EditBrandingDialog profileType={t} onClose={close} />
      )}
      {t &&
        PLMN_KEYS.map(
          (key) =>
            editing === key && (
              <EditPLMNListDialog
                key={key}
                profileType={t}
                list={key}
                onClose={close}
              />
            ),
        )}
      {t && (editing === "usim" || editing === "isim") && (
        <EditServicesDialog
          profileType={t}
          application={editing}
          onClose={close}
        />
      )}
      {t && editing === "pin" && (
        <EditPINPolicyDialog profileType={t} onClose={close} />
      )}
      {t && editing === "download" && (
        <EditDownloadPolicyDialog profileType={t} onClose={close} />
      )}
      {editing === "delete" && (
        <ConfirmDialog
          title="Delete Profile Type"
          description={`Delete ${name}?`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate()}
          onClose={close}
        />
      )}
    </Box>
  );
}
