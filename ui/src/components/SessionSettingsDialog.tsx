import { useMutation, useQueryClient } from "@tanstack/react-query";
import DurationField, {
  durationError,
  useDuration,
} from "@/components/DurationField";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  MAX_SESSION_LIFETIME_SECONDS,
  MIN_SESSION_LIFETIME_SECONDS,
} from "@/queries/oidc";
import {
  type SessionSettings,
  updateSessionSettings,
} from "@/queries/sessions";

export default function SessionSettingsDialog({
  settings,
  onClose,
}: {
  settings: SessionSettings;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const lifetime = useDuration(settings.password_session_lifetime_seconds);
  const idle = useDuration(settings.idle_timeout_seconds);
  const errors = {
    lifetime: durationError(
      lifetime.seconds,
      MIN_SESSION_LIFETIME_SECONDS,
      MAX_SESSION_LIFETIME_SECONDS,
    ),
    idle: durationError(
      idle.seconds,
      MIN_SESSION_LIFETIME_SECONDS,
      MAX_SESSION_LIFETIME_SECONDS,
    ),
  };

  const update = useMutation({
    mutationFn: () =>
      updateSessionSettings({
        password_session_lifetime_seconds: lifetime.seconds,
        idle_timeout_seconds: idle.seconds,
      }),
    onSuccess: (saved) => {
      queryClient.setQueryData(["sessionSettings"], saved);
      showSnackbar("Session settings updated successfully.", "success");
      onClose();
    },
  });

  return (
    <EditDialog
      title="Edit Session Settings"
      valid={errors.lifetime === undefined && errors.idle === undefined}
      pending={update.isPending}
      error={update.error}
      onSubmit={() => update.mutate()}
      onClose={onClose}
      failure="Could not update the session settings"
    >
      <DurationField
        label="Password session lifetime"
        help="After this, users who logged in with a password log in again."
        error={errors.lifetime}
        duration={lifetime}
      />
      <DurationField
        label="Idle timeout"
        help="After this long without activity, users log in again."
        error={errors.idle}
        duration={idle}
      />
    </EditDialog>
  );
}
