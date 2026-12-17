import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import ActionButton from "@/components/ActionButton";
import ConfirmDialog from "@/components/ConfirmDialog";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import { cancelEimPackage, type EimPackage } from "@/queries/eim";
import { NO_CANCEL } from "@/utils/reasons";

export default function CancelPackageButton({ pkg }: { pkg: EimPackage }) {
  const auth = useAuth();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [confirming, setConfirming] = useState(false);
  const reason = auth.can("eim_package:cancel") ? undefined : NO_CANCEL;
  const running = pkg.state !== "queued";

  const cancel = useMutation({
    mutationFn: () => cancelEimPackage(pkg.id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["eimPackages"] });
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      showSnackbar(`Package ${pkg.id} cancelled.`, "success");
      setConfirming(false);
    },
    onError: (error) => {
      setConfirming(false);
      showSnackbar(
        `Failed to cancel package ${pkg.id}: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  return (
    <>
      <ActionButton
        size="small"
        variant="outlined"
        color="error"
        reason={reason}
        aria-label={`Cancel package ${pkg.id}`}
        onClick={() => setConfirming(true)}
      >
        Cancel
      </ActionButton>
      {confirming && (
        <ConfirmDialog
          title="Cancel Package"
          description={
            running
              ? `Cancel package ${pkg.id}? The eIM stops relaying the download, and the session at the SM-DP+ times out.`
              : `Cancel package ${pkg.id}? The IPA will not receive it.`
          }
          confirmLabel="Cancel package"
          pendingLabel="Cancelling…"
          pending={cancel.isPending}
          onConfirm={() => cancel.mutate()}
          onClose={() => setConfirming(false)}
        />
      )}
    </>
  );
}
