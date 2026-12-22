import { DataTable, type ColumnDef } from "../DataTable";
import { age, bytes, number, UNKNOWN } from "../format";
import { t } from "../i18n";
import type { ConnectionRow } from "../protocol";
import { endpoint, type ViewProps } from "./cells";

const columns: ColumnDef<ConnectionRow>[] = [
  { id: "name", label: "process", width: 180, cell: (row) => row.process_name ?? UNKNOWN },
  { id: "proto", label: "proto", width: 76, cell: (row) => row.proto.toUpperCase() },
  {
    id: "local", label: "local", width: 230,
    cell: (row) => (
      <>
        {endpoint(row.local)}
        {row.scope !== "network" && (
          <span className="mark" title={t(`scope_${row.scope}_help`)}>{t(`scope_${row.scope}`)}</span>
        )}
      </>
    ),
  },
  { id: "remote", label: "remote", width: 230, cell: (row) => endpoint(row.remote) },
  // Los nombres de `netstat`, sin traducir: son los que se buscan.
  { id: "state", label: "state", width: 120, cell: (row) => row.tcp_state?.toUpperCase() ?? UNKNOWN },
  { id: "down_bytes", label: "down_bytes", width: 84, align: "end", cell: (row) => bytes(row.down_bytes) },
  { id: "up_bytes", label: "up_bytes", width: 84, align: "end", cell: (row) => bytes(row.up_bytes) },
  {
    id: "rtt", label: "rtt", width: 76, align: "end",
    cell: (row) => (row.rtt_us === null ? UNKNOWN : `${number(row.rtt_us / 1_000)} ms`),
  },
  { id: "retransmits", label: "retransmits", width: 84, align: "end", cell: (row) => row.retransmits ?? UNKNOWN },
  { id: "age", label: "age", width: 90, align: "end", cell: (row) => age(row.first_seen_ms, Date.now()) },
];

export function Connections({ onOpen, ...rest }: ViewProps) {
  return (
    <DataTable
      view="connections" columns={rest.process ? columns.slice(1) : columns} rowKey={(row) => String(row.id)}
      onOpen={(row) => row.process && onOpen?.(row.process)} {...rest}
    />
  );
}
