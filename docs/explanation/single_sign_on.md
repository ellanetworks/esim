---
description: How single sign-on works in Ella SM-DP+, how it matches users, and its trade-offs with password login.
---

# Single Sign-On

Users can log in through the organization's identity provider. Ella SM-DP+ works with any OpenID Connect identity provider, such as Microsoft Entra ID, Okta, Google or Keycloak. To set it up, see [Configure Single Sign-On](../how_to/configure_single_sign_on.md).

<figure markdown="span">
  ![Login page with single sign-on](../images/sso_login.png){ width="400" }
  <figcaption>Login page with single sign-on</figcaption>
</figure>

## Password and single sign-on

Users log in with a password, with single sign-on, or both. The two logins differ in who manages the user.

| | Password login | Single sign-on login |
|---|---|---|
| Who checks the user's password | Ella SM-DP+ | The identity provider |
| Who sets the user's role | An Admin | An Admin, or the user's groups at the identity provider |
| How long a login lasts | 30 days by default | 24 hours by default |
| How access is removed | Delete the user in Ella SM-DP+, effective at once | Remove the user at the identity provider, effective when their login expires |

Password login stays available, so a broken identity provider can't lock everyone out.

## Matching users

Ella SM-DP+ matches a user to their account at the identity provider, not to their email address. The email address only links the two at first login. New users are created from a [group mapping](../how_to/manage_single_sign_on_users.md#map-groups-to-roles).

## Offboarding

Ella SM-DP+ isn't told when someone leaves the identity provider. Their session lasts until it expires. To end access at once, [offboard the user](../how_to/manage_single_sign_on_users.md#offboard-a-user) in Ella SM-DP+.
