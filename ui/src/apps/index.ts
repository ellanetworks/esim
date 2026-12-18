import { eim } from "@/apps/eim";
import { esim } from "@/apps/esim";
import type { AppDefinition } from "@/apps/types";
import { APP_ID } from "@/utils/app";

export const app: AppDefinition = APP_ID === "eim" ? eim : esim;
