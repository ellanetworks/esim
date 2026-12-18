import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useSnackbar } from "@/contexts/SnackbarContext";
import { queuePSMOs, type Psmo } from "@/queries/eim";

export default function useQueuePsmo(eid: string, onQueued?: () => void) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  return useMutation({
    mutationFn: (psmo: Psmo) => queuePSMOs(eid, [psmo]),
    onSuccess: (pkg) => {
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      void queryClient.invalidateQueries({ queryKey: ["eimPackages"] });
      showSnackbar(`PSMO queued in package ${pkg.id}.`, "success");
      onQueued?.();
    },
  });
}
