export const NO_PROFILE_TYPE_WRITE = "Your role cannot change profile types.";

export const NO_PROFILE_WRITE = "Your role cannot change profiles.";

export const profileCountLabel = (n: number) =>
  n === 1 ? "1 profile" : `${n} profiles`;

export const SELF_DELETE_REASON = "You cannot delete your own account.";

export const SELF_ROLE_REASON = "You cannot change your own role.";

export const SELF_PASSWORD_REASON = "Change your own password on your profile.";

export const SELF_UNLINK_REASON = "You cannot unlink your own account.";

export const ROLE_FROM_GROUPS_REASON = "Set by the user's groups.";

export const NO_ISIM = "The profile type has no ISIM.";

export const NO_PROFILE_ORDER = "Your role cannot see activation codes.";

export const NO_PROFILE_CODES = "Your role cannot see profile codes.";

export const NO_OIDC_UPDATE = "Your role cannot change single sign-on.";

export const NO_ES2PLUS_CLIENT_WRITE = "Your role cannot change ES2+ clients.";

export const NO_EUICC_WRITE = "Your role cannot change eUICCs.";

export const NO_PSMO = "Your role cannot queue PSMOs.";

export const NO_ECO = "Only Admins can queue eCOs.";

export const NO_CONFIG_DATA = "Your role cannot export configuration data.";

export const NO_DOWNLOAD = "Your role cannot queue profile downloads.";

export const NO_CANCEL = "Your role cannot cancel packages.";

export const NOT_CANCELLABLE =
  "Only queued or delivered packages and downloads in progress can be cancelled.";

export const DISASSOCIATED =
  "This eIM is no longer an eIM of the device. Register the eUICC again after re-adding it.";

export const NO_ICCID = "The profile has no ICCID.";

export const PROFILE_ENABLED = "The profile is enabled.";

export const PROFILE_DISABLED = "The profile is disabled.";

export const DELETE_ENABLED_PROFILE = "Disable the profile before deleting it.";

export const NO_PASSWORD = "The user has no password.";

export const NOT_LINKED = "The user is not linked to a single sign-on account.";

export const ALREADY_LINKED = "Your account is already linked.";

export const OWN_NO_PASSWORD =
  "You sign in with single sign-on, and have no password.";

export const PROFILE_PENDING = "A command for this profile is already queued.";
