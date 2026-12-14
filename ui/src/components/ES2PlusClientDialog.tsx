import { useState } from "react";
import { TextField } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import EditDialog from "@/components/EditDialog";
import { useSnackbar } from "@/contexts/SnackbarContext";
import {
  createES2PlusClient,
  functionRequesterError,
  notificationURLError,
  trustAnchorError,
  updateES2PlusClient,
  type ES2PlusClient,
  type ES2PlusClientSettings,
} from "@/queries/es2plus_clients";
import { nameError } from "@/queries/utils";

const shown = (value: string, error: (v: string) => string | undefined) =>
  value === "" ? undefined : error(value);

export default function ES2PlusClientDialog({
  client,
  onClose,
}: {
  client?: ES2PlusClient;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [name, setName] = useState(client?.name ?? "");
  const [settings, setSettings] = useState<ES2PlusClientSettings>({
    function_requester_identifier: client?.function_requester_identifier ?? "",
    trust_anchor: client?.trust_anchor ?? "",
    notification_url: client?.notification_url ?? "",
  });
  const set = (patch: Partial<ES2PlusClientSettings>) =>
    setSettings((s) => ({ ...s, ...patch }));

  const mutation = useMutation({
    mutationFn: () =>
      client
        ? updateES2PlusClient(client.name, settings)
        : createES2PlusClient(name, settings),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["es2plusClients"] });
      showSnackbar(
        client
          ? "ES2+ client updated successfully."
          : "ES2+ client created successfully.",
        "success",
      );
      onClose();
    },
  });

  const nameProblem = shown(name, nameError);
  const oidProblem = shown(
    settings.function_requester_identifier,
    functionRequesterError,
  );
  const pemProblem = shown(settings.trust_anchor, trustAnchorError);
  const urlProblem = notificationURLError(settings.notification_url);

  return (
    <EditDialog
      title={client ? "Edit ES2+ Client" : "Create ES2+ Client"}
      valid={
        (client !== undefined || nameError(name) === undefined) &&
        functionRequesterError(settings.function_requester_identifier) ===
          undefined &&
        trustAnchorError(settings.trust_anchor) === undefined &&
        urlProblem === undefined
      }
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      {...(client
        ? { failure: "Could not update the ES2+ client" }
        : {
            submitLabel: "Create",
            pendingLabel: "Creating…",
            failure: "Could not create the ES2+ client",
          })}
    >
      {!client && (
        <TextField
          label="Name"
          value={name}
          onChange={(e) => setName(e.target.value.trim())}
          error={nameProblem !== undefined}
          helperText={nameProblem ?? " "}
          required
          autoFocus
        />
      )}
      <TextField
        label="Function requester identifier"
        value={settings.function_requester_identifier}
        onChange={(e) =>
          set({ function_requester_identifier: e.target.value.trim() })
        }
        error={oidProblem !== undefined}
        helperText={oidProblem ?? " "}
        required
        autoFocus={client !== undefined}
      />
      <TextField
        label="Trust anchor"
        value={settings.trust_anchor}
        onChange={(e) => set({ trust_anchor: e.target.value })}
        error={pemProblem !== undefined}
        helperText={pemProblem ?? "PEM certificate of the client's CA."}
        required
        multiline
        minRows={4}
        maxRows={10}
        slotProps={{
          htmlInput: {
            spellCheck: false,
            style: { fontFamily: "monospace", fontSize: 12 },
          },
        }}
      />
      <TextField
        label="Notification URL"
        value={settings.notification_url}
        onChange={(e) => set({ notification_url: e.target.value.trim() })}
        error={urlProblem !== undefined}
        helperText={urlProblem ?? " "}
      />
    </EditDialog>
  );
}
