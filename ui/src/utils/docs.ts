import { APP_ID } from "@/utils/app";

export const DOCS_URL =
  APP_ID === "eim"
    ? "https://docs.ellanetworks.com/esim/eim/"
    : "https://docs.ellanetworks.com/esim/";

export const SSO_DOCS_URL = `${DOCS_URL}how_to/configure_single_sign_on/`;
