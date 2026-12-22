// Espejo de crates/vigia-protocol. Los mensajes canónicos se prueban en ambos lados.

export const PROTOCOL_VERSION = 1;

export type Command = { cmd: "hello"; protocol: number } | { cmd: "open_capture"; path: string };

const ERROR_CODES = [
  "bad_request",
  "protocol_mismatch",
  "not_found",
  "bad_format",
  "truncated",
  "io",
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

export type Event =
  | { evt: "welcome"; protocol: number; engine_version: string }
  | {
      evt: "capture_summary";
      packets: number;
      bytes: number;
      first_ts_us: number | null;
      last_ts_us: number | null;
    }
  | { evt: "error"; code: ErrorCode; message: string };

const isNumber = (x: unknown) => typeof x === "number";
const isNumberOrNull = (x: unknown) => x === null || isNumber(x);

export function isEvent(x: unknown): x is Event {
  if (typeof x !== "object" || x === null) return false;
  const e = x as Record<string, unknown>;
  switch (e.evt) {
    case "welcome":
      return isNumber(e.protocol) && typeof e.engine_version === "string";
    case "capture_summary":
      return (
        isNumber(e.packets) &&
        isNumber(e.bytes) &&
        isNumberOrNull(e.first_ts_us) &&
        isNumberOrNull(e.last_ts_us)
      );
    case "error":
      return ERROR_CODES.some((code) => code === e.code) && typeof e.message === "string";
    default:
      return false;
  }
}
