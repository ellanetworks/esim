import { useState, type ReactNode } from "react";
import {
  Box,
  Button,
  Card,
  CardContent,
  Skeleton,
  Stack,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDialog from "@/components/ConfirmDialog";
import PageHeader from "@/components/PageHeader";
import ProfileTypeDialog from "@/components/ProfileTypeDialog";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import {
  accessTechnologyLabels,
  applications,
  deleteProfileType,
  formatPLMN,
  getProfileType,
  suciSchemeLabels,
  type PLMN,
  type PLMNAccess,
  type ProfileType,
} from "@/queries/profile_types";
import { formatTimestamp } from "@/utils/dates";

function InfoRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "baseline",
        py: 0.75,
        "&:not(:last-child)": {
          borderBottom: "1px solid",
          borderColor: "divider",
        },
      }}
    >
      <Typography
        variant="body2"
        sx={{ color: "text.secondary", minWidth: 160, flexShrink: 0, mr: 2 }}
      >
        {label}
      </Typography>
      <Typography
        variant="body2"
        component="div"
        sx={{ overflowWrap: "anywhere" }}
      >
        {children}
      </Typography>
    </Box>
  );
}

function InfoCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card variant="outlined" sx={{ height: "100%" }}>
      <CardContent>
        <Typography variant="h6" component="h2" sx={{ mb: 1.5 }}>
          {title}
        </Typography>
        {children}
      </CardContent>
    </Card>
  );
}

const plmnAccessList = (list: PLMNAccess[]) =>
  list.length === 0 ? (
    "None"
  ) : (
    <Stack component="span">
      {list.map((p, i) => (
        <span key={i}>
          {formatPLMN(p)}
          {p.access_technologies.length > 0 &&
            ` (${p.access_technologies.map((t) => accessTechnologyLabels[t]).join(", ")})`}
        </span>
      ))}
    </Stack>
  );

const plmnList = (list: PLMN[]) =>
  list.length === 0 ? "None" : list.map(formatPLMN).join(", ");

const services = (list: number[]) =>
  list.length === 0 ? "None" : list.join(", ");

function Cards({ t }: { t: ProfileType }) {
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" },
        gap: 3,
      }}
    >
      <InfoCard title="Applications">
        <InfoRow label="Applications">{applications(t)}</InfoRow>
        <InfoRow label="5G">{t.five_g ? "Yes" : "No"}</InfoRow>
        <InfoRow label="SUCI protection">
          {suciSchemeLabels[t.suci_protection_scheme]}
        </InfoRow>
        <InfoRow label="Service provider name">{t.spn || "None"}</InfoRow>
        <InfoRow label="SMSC address">
          {t.smsc_address ? `+${t.smsc_address}` : "None"}
        </InfoRow>
        <InfoRow label="Updated">{formatTimestamp(t.updated_at)}</InfoRow>
      </InfoCard>
      <InfoCard title="PLMN Lists">
        <InfoRow label="HPLMNwAcT">{plmnAccessList(t.hplmnwact)}</InfoRow>
        <InfoRow label="OPLMNwAcT">{plmnAccessList(t.oplmnwact)}</InfoRow>
        <InfoRow label="FPLMN">{plmnList(t.fplmn)}</InfoRow>
      </InfoCard>
      <InfoCard title="Services">
        <InfoRow label="Additional USIM services">
          {services(t.usim_services)}
        </InfoRow>
        <InfoRow label="ISIM services">{services(t.isim_services)}</InfoRow>
      </InfoCard>
      <InfoCard title="PIN Policy">
        <InfoRow label="PIN1">
          {t.pin.pin1_enabled ? "Enabled" : "Disabled"}
        </InfoRow>
        <InfoRow label="PIN attempts">{t.pin.pin_attempts}</InfoRow>
        <InfoRow label="PUK attempts">{t.pin.puk_attempts}</InfoRow>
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
  const [editing, setEditing] = useState<"edit" | "delete" | null>(null);
  const canWrite = auth.can("profile_type:write");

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

  return (
    <Box component="section" aria-labelledby="profile-type-title">
      <PageHeader
        id="profile-type-title"
        title={name}
        parent={{ label: "Profile Types", to: "/profile-types" }}
        action={
          canWrite && (
            <Box sx={{ display: "flex", gap: 1 }}>
              <Button
                variant="contained"
                color="success"
                onClick={() => setEditing("edit")}
                disabled={!profileType.data}
              >
                Edit
              </Button>
              <Button
                variant="outlined"
                color="error"
                onClick={() => setEditing("delete")}
              >
                Delete
              </Button>
            </Box>
          )
        }
      />
      <QueryAlert query={profileType} subject="this profile type" />
      {profileType.data ? (
        <Cards t={profileType.data} />
      ) : (
        !profileType.isError && <Skeleton variant="rounded" height={240} />
      )}
      {editing === "edit" && profileType.data && (
        <ProfileTypeDialog
          profileType={profileType.data}
          onClose={() => setEditing(null)}
        />
      )}
      {editing === "delete" && (
        <ConfirmDialog
          title="Delete Profile Type"
          description={`Delete ${name}? This cannot be undone.`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate()}
          onClose={() => setEditing(null)}
        />
      )}
    </Box>
  );
}
