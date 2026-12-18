import { useState } from "react";
import { Box, Button, Link, Skeleton, Tooltip } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import ConfirmDialog from "@/components/ConfirmDialog";
import { EditButton, InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import {
  EditApplicationsDialog,
  EditDeviceDisplayDialog,
  EditDownloadPolicyDialog,
  EditNotificationsDialog,
  EditPINPolicyDialog,
  EditPLMNListDialog,
  EditProfilePolicyDialog,
  EditServicesDialog,
  EditSMSDialog,
  EditSPNDialog,
  IconPreview,
} from "@/components/ProfileTypeDialog";
import {
  NotificationsTable,
  PLMN_LISTS,
  PLMNTable,
  ServicesTable,
  type PLMNListKey,
} from "@/components/ProfileTypeTables";
import QueryAlert from "@/components/QueryAlert";
import SectionHeader from "@/components/SectionHeader";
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
  | "spn"
  | "sms"
  | PLMNListKey
  | "usim"
  | "isim"
  | "pin"
  | "download"
  | "device"
  | "policy"
  | "notifications"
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
  const grid = {
    display: "grid",
    gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
    gap: 3,
  };
  return (
    <>
      <Box
        component="section"
        aria-labelledby="profile-content-title"
        sx={{ mb: 4 }}
      >
        <SectionHeader
          id="profile-content-title"
          title="Profile Content"
          description="What the SIM holds."
        />
        <Box sx={grid}>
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
            title="Service Provider Name"
            action={edit("spn", "Edit service provider name")}
          >
            <InfoRow label="EF.SPN">{t.spn || "—"}</InfoRow>
          </InfoCard>
          <InfoCard title="SMS" action={edit("sms", "Edit SMS")}>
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
      </Box>
      <Box
        component="section"
        aria-labelledby="profile-metadata-title"
        sx={{ mb: 4 }}
      >
        <SectionHeader
          id="profile-metadata-title"
          title="Profile Metadata"
          description="What the device shows and enforces."
        />
        <Box sx={grid}>
          <InfoCard
            title="Device Display"
            action={edit("device", "Edit device display")}
          >
            <InfoRow label="Service provider name">
              {t.metadata.service_provider_name || "—"}
            </InfoRow>
            <InfoRow label="Profile name">{t.metadata.profile_name}</InfoRow>
            <InfoRow label="Icon">
              {t.metadata.icon ? <IconPreview icon={t.metadata.icon} /> : "—"}
            </InfoRow>
          </InfoCard>
          <InfoCard
            title="Profile Policy"
            action={edit("policy", "Edit profile policy")}
          >
            <InfoRow label="Profile owner">
              {t.metadata.profile_owner
                ? "Included, from the IMSI"
                : "Not included"}
            </InfoRow>
            <InfoRow label="Disabling (PPR1)">
              {t.metadata.profile_policy_rules.includes("ppr1")
                ? "Not allowed"
                : "Allowed"}
            </InfoRow>
            <InfoRow label="Deletion (PPR2)">
              {t.metadata.profile_policy_rules.includes("ppr2")
                ? "Not allowed"
                : "Allowed"}
            </InfoRow>
          </InfoCard>
          <InfoCard
            title="Notifications"
            action={edit("notifications", "Edit notifications")}
          >
            <NotificationsTable entries={t.metadata.notifications} />
          </InfoCard>
        </Box>
      </Box>
      <Box
        component="section"
        aria-labelledby="download-policy-title"
        sx={{ mb: 4 }}
      >
        <SectionHeader
          id="download-policy-title"
          title="Download Policy"
          description="What Ella SM-DP+ checks at download."
        />
        <Box sx={grid}>
          <InfoCard
            title="Field-Test eUICCs"
            action={edit("download", "Edit download policy")}
          >
            <InfoRow label="Downloads">
              {t.allow_field_test_euiccs ? "Allowed" : "Not allowed"}
            </InfoRow>
          </InfoCard>
        </Box>
      </Box>
    </>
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
                size="small"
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
      {t && editing === "spn" && (
        <EditSPNDialog profileType={t} onClose={close} />
      )}
      {t && editing === "sms" && (
        <EditSMSDialog profileType={t} onClose={close} />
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
      {t && editing === "device" && (
        <EditDeviceDisplayDialog profileType={t} onClose={close} />
      )}
      {t && editing === "policy" && (
        <EditProfilePolicyDialog profileType={t} onClose={close} />
      )}
      {t && editing === "notifications" && (
        <EditNotificationsDialog profileType={t} onClose={close} />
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
