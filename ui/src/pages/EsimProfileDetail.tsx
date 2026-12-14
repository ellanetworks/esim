import { useState } from "react";
import {
  Box,
  Button,
  IconButton,
  Link,
  MenuItem,
  Skeleton,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { ContentCopy as ContentCopyIcon } from "@mui/icons-material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import { ProfileStateChip } from "@/components/chips";
import ConfirmDialog from "@/components/ConfirmDialog";
import { endOfDay, localDate } from "@/components/UserCards";
import EditDialog from "@/components/EditDialog";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QRCode from "@/components/QRCode";
import QueryAlert from "@/components/QueryAlert";
import ReasonDialog from "@/components/ReasonDialog";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import { useCopyToClipboard } from "@/hooks/useCopyToClipboard";
import {
  cancelOrder,
  createOrder,
  deleteProfile,
  deliveryStateLabels,
  eidError,
  getActivationCode,
  getOrder,
  getProfile,
  getProfileCodes,
  listES2PlusNotifications,
  notificationPointLabels,
  notificationStatusLabel,
  profileStateLabels,
  type ActivationCode,
  type ES2PlusNotification,
  type FinalState,
  type Order,
  type Profile,
  type ProfileCodes,
  type ProfileState,
} from "@/queries/profiles";
import { formatTimestamp } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";
import {
  NO_PROFILE_CODES,
  NO_PROFILE_ORDER,
  NO_PROFILE_WRITE,
} from "@/utils/reasons";

const ORDERABLE: ProfileState = "available";

const CANCELLABLE: ProfileState[] = [
  "allocated",
  "linked",
  "confirmed",
  "released",
  "error",
];

const PENDING_ORDER = "The profile has a pending download order.";

const UNDELETABLE: Partial<Record<ProfileState, string>> = {
  allocated: PENDING_ORDER,
  linked: PENDING_ORDER,
  confirmed: PENDING_ORDER,
  released: PENDING_ORDER,
  downloaded: "The profile is being downloaded.",
};

const NO_MATCHING_ID: ProfileState[] = ["allocated", "linked"];

const QR_SIZE = 200;

export const createOrderReason = (
  canWrite: boolean,
  state: ProfileState,
  order: Order | null,
): string | undefined => {
  if (!canWrite) return NO_PROFILE_WRITE;
  if (order) return "The profile already has a download order.";
  if (state !== ORDERABLE)
    return `Only an available profile can get a download order. This one is ${profileStateLabels[state].toLowerCase()}.`;
  return undefined;
};

export const cancelOrderReason = (
  canWrite: boolean,
  state: ProfileState,
  order: Order | null,
): string | undefined => {
  if (!canWrite) return NO_PROFILE_WRITE;
  if (!order) return "The profile has no download order.";
  if (!CANCELLABLE.includes(state))
    return `The download order can no longer be cancelled: the profile is ${profileStateLabels[state].toLowerCase()}.`;
  return undefined;
};

export const activationCodeReason = (
  canOrder: boolean,
  order: Order | null,
): string | undefined => {
  if (!order) return "The profile has no download order.";
  if (NO_MATCHING_ID.includes(order.state))
    return "The download order has no matching ID.";
  if (!canOrder) return NO_PROFILE_ORDER;
  return undefined;
};

export const deleteProfileReason = (
  canWrite: boolean,
  state: ProfileState | undefined,
): string | undefined => {
  if (!canWrite) return NO_PROFILE_WRITE;
  return state === undefined ? undefined : UNDELETABLE[state];
};

function ProfileCard({ p }: { p: Profile }) {
  return (
    <InfoCard title="Subscription">
      <InfoRow label="ICCID">{p.iccid}</InfoRow>
      <InfoRow label="IMSI">{p.imsi}</InfoRow>
      <InfoRow label="MNC length">{p.mnc_length}</InfoRow>
      <InfoRow label="Profile type">
        <Link
          component={RouterLink}
          to={`/profile-types/${encodeURIComponent(p.profile_type)}`}
          sx={{ color: "link", textDecoration: "underline" }}
        >
          {p.profile_type}
        </Link>
      </InfoRow>
      <InfoRow label="MSISDN">{p.msisdn ? `+${p.msisdn}` : "—"}</InfoRow>
      <InfoRow label="SUCI key identifier">
        {p.suci ? p.suci.key_id : "—"}
      </InfoRow>
      <InfoRow label="State">
        <ProfileStateChip state={p.state} />
      </InfoRow>
      <InfoRow label="Updated">{formatTimestamp(p.updated_at)}</InfoRow>
    </InfoCard>
  );
}

function ActionButton({
  label,
  reason,
  onClick,
  variant,
  color,
  disabled = false,
  minWidth,
  ariaLabel,
}: {
  label: string;
  ariaLabel?: string;
  minWidth?: number;
  reason: string | undefined;
  disabled?: boolean;
  onClick: () => void;
  variant: "contained" | "outlined";
  color: "primary" | "success" | "error";
}) {
  return (
    <Tooltip title={reason ?? ""}>
      <span>
        <Button
          size="small"
          sx={minWidth ? { minWidth } : undefined}
          aria-label={ariaLabel}
          variant={variant}
          color={color}
          onClick={onClick}
          disabled={disabled || reason !== undefined}
        >
          {label}
        </Button>
      </span>
    </Tooltip>
  );
}

function OrderCard({
  order,
  activation,
  activationReason,
  profile,
  canWrite,
  onReveal,
  onHide,
  onCreate,
  onCancel,
}: {
  order: Order | null;
  activation: ActivationCode | undefined;
  activationReason: string | undefined;
  onReveal: () => void;
  onHide: () => void;
  profile: Profile;
  canWrite: boolean;
  onCreate: () => void;
  onCancel: () => void;
}) {
  const copy = useCopyToClipboard();

  return (
    <InfoCard
      title="Download Order"
      action={
        <Box
          sx={{
            display: "flex",
            flexWrap: "wrap",
            justifyContent: "flex-end",
            gap: 1,
          }}
        >
          <ActionButton
            label={activation ? "Hide" : "Reveal"}
            ariaLabel={
              activation ? "Hide activation code" : "Reveal activation code"
            }
            minWidth={TOGGLE_WIDTH}
            reason={activation ? undefined : activationReason}
            onClick={activation ? onHide : onReveal}
            variant="outlined"
            color="primary"
          />
          <ActionButton
            label="Create"
            reason={createOrderReason(canWrite, profile.state, order)}
            onClick={onCreate}
            variant="contained"
            color="success"
          />
          <ActionButton
            label="Cancel"
            reason={cancelOrderReason(canWrite, profile.state, order)}
            onClick={onCancel}
            variant="outlined"
            color="error"
          />
        </Box>
      }
    >
      <InfoRow label="Matching ID">
        <TruncatedValue value={activation?.matching_id} />
      </InfoRow>
      <InfoRow label="Activation code">
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 0.5,
          }}
        >
          <TruncatedValue value={activation?.activation_code} />
          <Tooltip title={activationReason ?? "Copy activation code"}>
            <span>
              <IconButton
                size="small"
                aria-label="Copy activation code"
                disabled={!activation}
                onClick={() =>
                  activation &&
                  void copy(activation.activation_code, "Activation code")
                }
              >
                <ContentCopyIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </InfoRow>
      <InfoRow label="EID">{order ? (order.eid ?? "Any") : "—"}</InfoRow>
      <InfoRow label="ES2+ client">{order?.es2plus_client ?? "—"}</InfoRow>
      <InfoRow label="SM-DS">
        {order?.smds_address
          ? `${order.smds_address}, ${order.smds_event_registered ? "registered" : "not registered"}`
          : "—"}
      </InfoRow>
      <InfoRow label="Confirmation code">
        {order
          ? order.confirmation_code_required
            ? "Required"
            : "Not required"
          : "—"}
      </InfoRow>
      <InfoRow label="Download attempts">
        {order?.download_attempts ?? "—"}
      </InfoRow>
      <InfoRow label="Created">
        {order ? formatTimestamp(order.created_at) : "—"}
      </InfoRow>
      <InfoRow label="Expires">
        {order
          ? order.expires_at
            ? formatTimestamp(order.expires_at)
            : "Never"
          : "—"}
      </InfoRow>
      <Box sx={{ display: "flex", justifyContent: "center", my: 2 }}>
        {activation ? (
          <QRCode
            value={activation.activation_code}
            label={`QR code of the activation code ${activation.activation_code}`}
            size={QR_SIZE}
          />
        ) : (
          <Skeleton
            variant="rounded"
            animation={false}
            width={QR_SIZE}
            height={QR_SIZE}
            component="figure"
            aria-label="QR code not revealed"
            sx={{ m: 0 }}
          />
        )}
      </Box>
    </InfoCard>
  );
}

const TOGGLE_WIDTH = 72;

function TruncatedValue({ value }: { value: string | undefined }) {
  return (
    <Tooltip title={value ?? ""} describeChild>
      <Typography
        variant="body2"
        component="span"
        noWrap
        sx={{ display: "block", minWidth: 0 }}
      >
        {value ?? "—"}
      </Typography>
    </Tooltip>
  );
}

const CODE_ROWS: { key: keyof ProfileCodes; label: string }[] = [
  { key: "pin1", label: "PIN1" },
  { key: "puk1", label: "PUK1" },
  { key: "pin2", label: "PIN2" },
  { key: "puk2", label: "PUK2" },
  { key: "adm1", label: "ADM1" },
];

function CodesCard({ iccid, canRead }: { iccid: string; canRead: boolean }) {
  const [shown, setShown] = useState<ProfileCodes>();
  const [asking, setAsking] = useState(false);

  return (
    <InfoCard
      title="Codes"
      action={
        <ActionButton
          label={shown ? "Hide" : "Reveal"}
          ariaLabel={shown ? "Hide codes" : "Reveal codes"}
          minWidth={TOGGLE_WIDTH}
          reason={shown || canRead ? undefined : NO_PROFILE_CODES}
          onClick={() => (shown ? setShown(undefined) : setAsking(true))}
          variant="outlined"
          color="primary"
        />
      }
    >
      {CODE_ROWS.map(({ key, label }) => (
        <InfoRow key={key} label={label}>
          {shown?.[key] || "—"}
        </InfoRow>
      ))}
      {asking && (
        <ReasonDialog
          title="Reveal Codes"
          description="Why do you need the PIN, PUK and ADM codes of this profile?"
          read={(reason) => getProfileCodes(iccid, reason)}
          onRead={setShown}
          onClose={() => setAsking(false)}
        />
      )}
    </InfoCard>
  );
}

const NOTIFICATIONS_PAGE_SIZE = 10;
const NOTIFICATIONS_ROW_HEIGHT = 36;
const NOTIFICATIONS_HEADER_HEIGHT = 40;
const NOTIFICATIONS_FOOTER_HEIGHT = 53;
const NOTIFICATIONS_HEIGHT =
  NOTIFICATIONS_HEADER_HEIGHT +
  NOTIFICATIONS_PAGE_SIZE * NOTIFICATIONS_ROW_HEIGHT +
  NOTIFICATIONS_FOOTER_HEIGHT +
  2;

type NotificationRow = ES2PlusNotification & { id: string };

const notificationColumns: GridColDef<NotificationRow>[] = [
  {
    field: "notification_point_id",
    headerName: "Point",
    flex: 1,
    minWidth: 140,
    valueGetter: (_value, row) =>
      notificationPointLabels[row.notification_point_id] ??
      String(row.notification_point_id),
  },
  {
    field: "status",
    headerName: "Status",
    width: 100,
    valueGetter: (_value, row) => notificationStatusLabel(row.status),
  },
  {
    field: "state",
    headerName: "Delivery state",
    width: 130,
    valueGetter: (_value, row) => deliveryStateLabels[row.state] ?? row.state,
  },
  { field: "attempts", headerName: "Attempts", width: 100 },
  {
    field: "created_at",
    headerName: "Created",
    width: 190,
    valueGetter: (_value, row) =>
      row.created_at ? formatTimestamp(row.created_at) : "—",
  },
  {
    field: "delivered_at",
    headerName: "Delivered",
    width: 190,
    valueGetter: (_value, row) =>
      row.delivered_at ? formatTimestamp(row.delivered_at) : "—",
  },
];

function NotificationsCard({ iccid }: { iccid: string }) {
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: NOTIFICATIONS_PAGE_SIZE,
  });

  const notifications = useQuery({
    queryKey: ["profiles", "es2plusNotifications", iccid, pagination],
    queryFn: () =>
      listES2PlusNotifications(iccid, {
        page: pagination.page + 1,
        perPage: pagination.pageSize,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = notifications;
  const rows: NotificationRow[] = (data?.items ?? []).map((n, i) => ({
    ...n,
    id: `${pagination.page}-${i}`,
  }));

  return (
    <InfoCard title="ES2+ Notifications">
      <QueryAlert query={notifications} subject="ES2+ notifications" />
      <Box sx={{ height: NOTIFICATIONS_HEIGHT }}>
        <DataGrid
          aria-label="ES2+ notifications"
          rows={rows}
          columns={notificationColumns}
          loading={isFetching && !data}
          paginationMode="server"
          rowCount={data?.total_count ?? 0}
          paginationModel={pagination}
          onPaginationModelChange={setPagination}
          pageSizeOptions={[NOTIFICATIONS_PAGE_SIZE]}
          rowHeight={NOTIFICATIONS_ROW_HEIGHT}
          columnHeaderHeight={NOTIFICATIONS_HEADER_HEIGHT}
          localeText={{ noRowsLabel: "No ES2+ notifications." }}
          disableColumnMenu
          disableColumnSorting
          disableColumnResize
          disableRowSelectionOnClick
          disableVirtualization
          sx={GRID_SX}
        />
      </Box>
    </InfoCard>
  );
}

function OrderDialog({
  iccid,
  onCreated,
  onClose,
}: {
  iccid: string;
  onCreated: (activation: ActivationCode) => void;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [eid, setEid] = useState("");
  const [code, setCode] = useState("");
  const [expiry, setExpiry] = useState("");
  const [min] = useState(() => localDate(new Date()));
  const error = eidError(eid);

  const create = useMutation({
    mutationFn: () =>
      createOrder(iccid, {
        ...(eid ? { eid } : {}),
        ...(code ? { confirmation_code: code } : {}),
        ...(expiry ? { expires_at: endOfDay(expiry).toISOString() } : {}),
      }),
    onSuccess: (created) => {
      onCreated({
        matching_id: created.matching_id,
        activation_code: created.activation_code,
      });
      void queryClient.invalidateQueries({ queryKey: ["profiles"] });
      showSnackbar("Download order created successfully.", "success");
      onClose();
    },
  });

  return (
    <EditDialog
      title="Create Download Order"
      valid={error === undefined && (expiry === "" || expiry >= min)}
      pending={create.isPending}
      error={create.error}
      onSubmit={() => create.mutate()}
      onClose={onClose}
      submitLabel="Create"
      pendingLabel="Creating…"
      failure="Could not create"
    >
      <TextField
        label="EID"
        value={eid}
        onChange={(e) => setEid(e.target.value.trim())}
        error={error !== undefined}
        helperText={error ?? " "}
        slotProps={{ htmlInput: { inputMode: "numeric" } }}
      />
      <TextField
        label="Confirmation code"
        value={code}
        onChange={(e) => setCode(e.target.value)}
        autoComplete="off"
      />
      <TextField
        label="Expiry date"
        type="date"
        value={expiry}
        onChange={(e) => setExpiry(e.target.value)}
        slotProps={{ inputLabel: { shrink: true }, htmlInput: { min } }}
      />
    </EditDialog>
  );
}

export default function EsimProfileDetail() {
  const iccid = useParams<{ iccid: string }>().iccid ?? "";
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [editing, setEditing] = useState<
    "order" | "cancel" | "delete" | "activation" | null
  >(null);
  const [finalState, setFinalState] = useState<FinalState>("available");
  const canWrite = auth.can("profile:write");
  const canOrder = auth.can("profile:order");

  const profile = useQuery({
    queryKey: ["profiles", "profile", iccid],
    queryFn: () => getProfile(iccid),
  });

  const order = useQuery({
    queryKey: ["profiles", "order", iccid],
    queryFn: () => getOrder(iccid),
  });

  const activationReason =
    order.data === undefined
      ? undefined
      : activationCodeReason(canOrder, order.data);

  const [activation, setActivation] = useState<ActivationCode>();

  const remove = useMutation({
    mutationFn: () => deleteProfile(iccid),
    onSuccess: () => {
      queryClient.removeQueries({ queryKey: ["profiles", "profile", iccid] });
      void queryClient.invalidateQueries({ queryKey: ["profiles"] });
      showSnackbar("Profile deleted successfully.", "success");
      navigate("/profiles", { replace: true });
    },
    onError: (error) => {
      setEditing(null);
      showSnackbar(`Failed to delete profile: ${errorMessage(error)}`, "error");
    },
  });

  const cancel = useMutation({
    mutationFn: () => cancelOrder(iccid, finalState),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["profiles"] });
      setActivation(undefined);
      setEditing(null);
      showSnackbar("Download order cancelled successfully.", "success");
    },
    onError: (error) => {
      setEditing(null);
      showSnackbar(
        `Failed to cancel download order: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  return (
    <Box component="section" aria-labelledby="profile-title">
      <PageHeader
        id="profile-title"
        title={iccid}
        parent={{ label: "Profiles", to: "/profiles" }}
        action={
          <ActionButton
            label="Delete"
            reason={deleteProfileReason(canWrite, profile.data?.state)}
            disabled={!profile.data}
            onClick={() => setEditing("delete")}
            variant="outlined"
            color="error"
          />
        }
      />
      <QueryAlert query={profile} subject="this profile" />
      <QueryAlert query={order} subject="download order" />
      {profile.data && order.data !== undefined ? (
        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: {
              xs: "minmax(0, 1fr)",
              md: "repeat(2, minmax(0, 1fr))",
            },
            gap: 3,
          }}
        >
          <ProfileCard p={profile.data} />
          <OrderCard
            order={order.data}
            activation={order.data ? activation : undefined}
            activationReason={activationReason}
            onReveal={() => setEditing("activation")}
            onHide={() => setActivation(undefined)}
            profile={profile.data}
            canWrite={canWrite}
            onCreate={() => setEditing("order")}
            onCancel={() => setEditing("cancel")}
          />
          <CodesCard iccid={iccid} canRead={auth.can("profile:codes")} />
          <Box sx={{ gridColumn: "1 / -1" }}>
            <NotificationsCard iccid={iccid} />
          </Box>
        </Box>
      ) : (
        !profile.isError &&
        !order.isError && <Skeleton variant="rounded" height={240} />
      )}
      {editing === "order" && (
        <OrderDialog
          iccid={iccid}
          onCreated={setActivation}
          onClose={() => setEditing(null)}
        />
      )}
      {editing === "activation" && (
        <ReasonDialog
          title="Reveal Activation Code"
          description="Why do you need the activation code of this profile?"
          read={(reason) => getActivationCode(iccid, reason)}
          onRead={setActivation}
          onClose={() => setEditing(null)}
        />
      )}
      {editing === "cancel" && (
        <ConfirmDialog
          title="Cancel Download Order"
          description="Cancel the download order?"
          confirmLabel="Cancel Order"
          pending={cancel.isPending}
          onConfirm={() => cancel.mutate()}
          onClose={() => setEditing(null)}
        >
          <TextField
            select
            label="Profile state after cancellation"
            value={finalState}
            onChange={(e) => setFinalState(e.target.value as FinalState)}
            fullWidth
            sx={{ mt: 2 }}
          >
            <MenuItem value="available">Available</MenuItem>
            <MenuItem value="unavailable">Unavailable</MenuItem>
          </TextField>
        </ConfirmDialog>
      )}
      {editing === "delete" && (
        <ConfirmDialog
          title="Delete Profile"
          description={`Delete ${iccid}?`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate()}
          onClose={() => setEditing(null)}
        />
      )}
    </Box>
  );
}
