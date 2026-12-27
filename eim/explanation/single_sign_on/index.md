# Single Sign-On

Users can log in through the organization's identity provider. Ella eIM works with any OpenID Connect identity provider, such as Microsoft Entra ID, Okta, Google or Keycloak. To set it up, see [Configure Single Sign-On](<https://docs.ellanetworks.com/esim/eim/how_to/configure_single_sign_on/index.md>).

## Password and single sign-on

Users log in with a password, with single sign-on, or both. The two logins differ in who manages the user.

|  | Password login | Single sign-on login |
| --- | --- | --- |
| Who checks the user's password | Ella eIM | The identity provider |
| Who sets the user's role | An Admin | An Admin, or the user's groups at the identity provider |
| How long a login lasts | 30 days by default | 24 hours by default |
| How access is removed | Delete the user in Ella eIM, effective at once | Remove the user at the identity provider, effective when their login expires |

Password login stays available, so a broken identity provider can't lock everyone out.

## Matching users

Ella eIM matches a user to their account at the identity provider, not to their email address. The email address only links the two at first login. New users are created from a [group mapping](<https://docs.ellanetworks.com/esim/eim/how_to/manage_single_sign_on_users/index.md#map-groups-to-roles>).

## Offboarding

Ella eIM isn't told when someone leaves the identity provider. Their session lasts until it expires. To end access at once, [offboard the user](<https://docs.ellanetworks.com/esim/eim/how_to/manage_single_sign_on_users/index.md#offboard-a-user>) in Ella eIM.
