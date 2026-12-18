export type AppID = "esim" | "eim";

export const APP_ID: AppID =
  import.meta.env.VITE_APP === "eim" ? "eim" : "esim";

export const APP_TITLE = APP_ID === "eim" ? "Ella eIM" : "Ella SM-DP+";
