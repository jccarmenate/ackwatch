// Espejo de crates/vigia-protocol. Los mensajes canónicos se prueban en ambos lados.

export const PROTOCOL_VERSION = 3;

export type View = "processes" | "connections" | "ports";
export type Column =
  | "name" | "pid" | "user" | "signature" | "down_rate" | "up_rate" | "down_bytes" | "up_bytes"
  | "connections" | "ports" | "proto" | "local" | "remote" | "state" | "age" | "rtt" | "retransmits"
  | "address" | "port" | "exposure";
/** El PID solo no identifica: Windows los reutiliza. */
export type ProcessKey = { pid: number; started_ms: number };
export type Sort = { column: Column; desc: boolean };
export type Query = {
  view: View;
  filter: string;
  sort: Sort | null;
  process: ProcessKey | null;
  offset: number;
  limit: number;
};

export type Command =
  | { cmd: "hello"; protocol: number }
  | { cmd: "open_capture"; path: string }
  | { cmd: "monitor_status" }
  | ({ cmd: "query" } & Query)
  | { cmd: "process_detail"; process: ProcessKey }
  | { cmd: "export_csv"; query: Query; path: string; separator: string };

const ERROR_CODES = [
  "bad_request",
  "protocol_mismatch",
  "not_found",
  "bad_format",
  "truncated",
  "io",
  "unavailable",
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

const LEVELS = ["full", "basic"] as const;
const REASONS = ["not_elevated", "already_running", "etw_failed"] as const;

export type RowState = "normal" | "new" | "closed";
export type Proto = "tcp" | "udp";
export type Endpoint = { ip: string; port: number };
export type Signature = {
  status: "pending" | "valid" | "unsigned" | "invalid" | "unknown";
  signer: string | null;
};
export type TcpState =
  | "listen" | "syn_sent" | "syn_received" | "established" | "fin_wait1" | "fin_wait2"
  | "close_wait" | "closing" | "last_ack" | "time_wait" | "closed";

export type ProcessRow = {
  key: ProcessKey;
  depth: number;
  name: string;
  path: string | null;
  user: string | null;
  services: string[];
  signature: Signature;
  state: RowState;
  down_rate: number | null;
  up_rate: number | null;
  down_bytes: number | null;
  up_bytes: number | null;
  connections: number;
  ports: number;
  spark: number[];
};
export type ConnectionRow = {
  id: number;
  process: ProcessKey | null;
  process_name: string | null;
  proto: Proto;
  local: Endpoint;
  remote: Endpoint;
  tcp_state: TcpState | null;
  state: RowState;
  scope: "network" | "tunnel" | "loopback";
  first_seen_ms: number;
  down_bytes: number | null;
  up_bytes: number | null;
  rtt_us: number | null;
  retransmits: number | null;
};
export type PortRow = {
  process: ProcessKey | null;
  process_name: string | null;
  proto: Proto;
  address: string;
  port: number;
  exposure: "local" | "exposed";
  state: RowState;
};

type Rows<Evt, Row> = { evt: Evt; total: number; offset: number; rows: Row[] };
export type MonitorStatus = {
  evt: "monitor_status";
  level: (typeof LEVELS)[number];
  reason: (typeof REASONS)[number] | null;
  lost_events: number;
  down_rate: number | null;
  up_rate: number | null;
  top: { name: string; rate: number } | null;
  tunnel: boolean;
  processes: number;
  connections: number;
  ports: number;
};
export type ProcessDetail = {
  evt: "process_detail";
  process: ProcessRow;
  command_line: string | null;
  loopback_bytes: number | null;
  down: number[];
  up: number[];
};
export type Event =
  | { evt: "welcome"; protocol: number; engine_version: string }
  | {
      evt: "capture_summary";
      packets: number;
      bytes: number;
      first_ts_us: number | null;
      last_ts_us: number | null;
    }
  | MonitorStatus
  | Rows<"process_rows", ProcessRow>
  | Rows<"connection_rows", ConnectionRow>
  | Rows<"port_rows", PortRow>
  | ProcessDetail
  | { evt: "exported"; rows: number }
  | { evt: "error"; code: ErrorCode; message: string };

const isNumber = (x: unknown) => typeof x === "number";
const isNumberOrNull = (x: unknown) => x === null || isNumber(x);
const isOneOf = (options: readonly string[], x: unknown) => options.some((option) => option === x);

/** Comprueba la forma del evento. El contenido de las filas lo cubre la prueba de contrato. */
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
    case "monitor_status":
      return (
        isOneOf(LEVELS, e.level) &&
        (e.reason === null || isOneOf(REASONS, e.reason)) &&
        [e.lost_events, e.processes, e.connections, e.ports].every(isNumber) &&
        isNumberOrNull(e.down_rate) &&
        isNumberOrNull(e.up_rate) &&
        typeof e.tunnel === "boolean"
      );
    case "process_rows":
    case "connection_rows":
    case "port_rows":
      return isNumber(e.total) && isNumber(e.offset) && Array.isArray(e.rows);
    case "process_detail":
      return (
        typeof e.process === "object" &&
        e.process !== null &&
        Array.isArray(e.down) &&
        Array.isArray(e.up)
      );
    case "exported":
      return isNumber(e.rows);
    case "error":
      return isOneOf(ERROR_CODES, e.code) && typeof e.message === "string";
    default:
      return false;
  }
}
