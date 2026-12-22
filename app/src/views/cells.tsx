import type { ReactNode } from "react";
import { rate, UNKNOWN } from "../format";
import { t } from "../i18n";
import type { Endpoint, ProcessKey, Signature, Sort } from "../protocol";

/** Lo que comparten las tres vistas. Abrir una fila es siempre abrir su proceso. */
export interface ViewProps {
  filter: string;
  sort: Sort | null;
  onSort: (sort: Sort | null) => void;
  process?: ProcessKey;
  onOpen?: (process: ProcessKey) => void;
}

export const processId = ({ pid, started_ms }: ProcessKey) => `${pid}-${started_ms}`;

export const speed = (value: number | null, direction: "down" | "up"): ReactNode => (
  <span className={value ? direction : "zero"}>{rate(value)}</span>
);

export const endpoint = ({ ip, port }: Endpoint) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);

export function signature({ status, signer }: Signature): string {
  switch (status) {
    case "unknown":
      return UNKNOWN;
    case "valid":
      return signer ? t("sig_valid_by", { signer }) : t("sig_valid");
    default:
      return t(`sig_${status}`);
  }
}
