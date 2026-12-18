import { useState, type ReactNode } from "react";
import { Checkbox, FormControlLabel, Stack } from "@mui/material";
import {
  Delete as DeleteIcon,
  PlayCircleOutlined as EnableIcon,
  Star as FallbackIcon,
  StarBorder as NoFallbackIcon,
  StopCircleOutlined as DisableIcon,
} from "@mui/icons-material";
import ConfirmDialog from "@/components/ConfirmDialog";
import IconAction from "@/components/IconAction";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import useQueuePsmo from "@/hooks/useQueuePsmo";
import type { ProfileFields } from "@/components/eim/ProfileTable";
import type { PendingProfileChange, Psmo } from "@/queries/eim";
import {
  DELETE_ENABLED_PROFILE,
  NO_ICCID,
  NO_PSMO,
  PROFILE_PENDING,
  PROFILE_DISABLED,
  PROFILE_ENABLED,
} from "@/utils/reasons";

type Operation = "enable" | "disable" | "delete" | "set" | "unset";

const ACTIONS: Record<
  Operation,
  {
    label: string;
    title: string;
    icon: ReactNode;
    describe: (iccid: string) => string;
  }
> = {
  enable: {
    label: "Enable",
    title: "Enable Profile",
    icon: <EnableIcon fontSize="small" />,
    describe: (iccid) =>
      `Queue a PSMO that enables profile ${iccid}? The eUICC disables the profile that is enabled now.`,
  },
  disable: {
    label: "Disable",
    title: "Disable Profile",
    icon: <DisableIcon fontSize="small" />,
    describe: (iccid) => `Queue a PSMO that disables profile ${iccid}?`,
  },
  set: {
    label: "Set fallback for",
    title: "Set Fallback Attribute",
    icon: <NoFallbackIcon fontSize="small" />,
    describe: (iccid) =>
      `Queue a PSMO that makes profile ${iccid} the fallback profile?`,
  },
  unset: {
    label: "Unset fallback for",
    title: "Unset Fallback Attribute",
    icon: <FallbackIcon fontSize="small" />,
    describe: (iccid) =>
      `Queue a PSMO that removes the fallback attribute from profile ${iccid}?`,
  },
  delete: {
    label: "Delete",
    title: "Delete Profile",
    icon: <DeleteIcon fontSize="small" />,
    describe: (iccid) =>
      `Queue a PSMO that deletes profile ${iccid} from the eUICC? This cannot be undone.`,
  },
};

const psmoFor = (op: Operation, iccid: string, rollback: boolean): Psmo => {
  switch (op) {
    case "enable":
      return { enable: { iccid, rollback } };
    case "disable":
      return { disable: { iccid } };
    case "delete":
      return { delete: { iccid } };
    case "set":
      return { set_fallback_attribute: { iccid } };
    case "unset":
      return { unset_fallback_attribute: {} };
  }
};

export default function ProfileActions({
  eid,
  profile,
  blocked,
}: {
  eid: string;
  blocked?: string;
  profile: ProfileFields & { pending?: PendingProfileChange[] };
}) {
  const auth = useAuth();
  const { showSnackbar } = useSnackbar();
  const [confirming, setConfirming] = useState<Operation | null>(null);
  const [rollback, setRollback] = useState(false);
  const queue = useQueuePsmo(eid, () => setConfirming(null));
  const { iccid } = profile;
  const enabled = profile.state === "enabled";
  const common = !auth.can("euicc:psmo")
    ? NO_PSMO
    : blocked
      ? blocked
      : !iccid
        ? NO_ICCID
        : profile.pending?.length
          ? PROFILE_PENDING
          : undefined;
  const operations: { op: Operation; reason?: string }[] = [
    { op: "enable", reason: common ?? (enabled ? PROFILE_ENABLED : undefined) },
    {
      op: "disable",
      reason: common ?? (enabled ? undefined : PROFILE_DISABLED),
    },
    { op: profile.fallback_attribute ? "unset" : "set", reason: common },
    {
      op: "delete",
      reason: common ?? (enabled ? DELETE_ENABLED_PROFILE : undefined),
    },
  ];
  const action = confirming && ACTIONS[confirming];
  const subject = iccid ? `profile ${iccid}` : "profile";

  return (
    <>
      <Stack direction="row" spacing={0.5} sx={{ justifyContent: "end" }}>
        {operations.map(({ op, reason }) => (
          <IconAction
            key={op}
            size="small"
            color="primary"
            label={`${ACTIONS[op].label} ${subject}`}
            reason={reason}
            onClick={() => {
              setRollback(false);
              setConfirming(op);
            }}
          >
            {ACTIONS[op].icon}
          </IconAction>
        ))}
      </Stack>
      {confirming && action && iccid && (
        <ConfirmDialog
          title={action.title}
          description={action.describe(iccid)}
          confirmLabel={confirming === "delete" ? "Delete" : "Queue"}
          pendingLabel="Queuing…"
          confirmColor={confirming === "delete" ? "error" : "success"}
          pending={queue.isPending}
          onConfirm={() =>
            queue.mutate(psmoFor(confirming, iccid, rollback), {
              onError: (error) => {
                setConfirming(null);
                showSnackbar(
                  `Failed to queue the PSMO: ${errorMessage(error)}`,
                  "error",
                );
              },
            })
          }
          onClose={() => setConfirming(null)}
        >
          {confirming === "enable" && (
            <FormControlLabel
              sx={{ mt: 1 }}
              control={
                <Checkbox
                  checked={rollback}
                  onChange={(e) => setRollback(e.target.checked)}
                />
              }
              label="Roll back to the previous profile if the eIM cannot be reached with the new one"
            />
          )}
        </ConfirmDialog>
      )}
    </>
  );
}
