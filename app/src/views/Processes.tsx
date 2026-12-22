import { DataTable, type ColumnDef } from "../DataTable";
import { bytes, UNKNOWN } from "../format";
import type { ProcessRow } from "../protocol";
import { Spark } from "../Spark";
import { processId, signature, speed, type ViewProps } from "./cells";

const columns: ColumnDef<ProcessRow>[] = [
  {
    id: "name", label: "name", width: 240,
    cell: (row) => (
      <span style={{ paddingInlineStart: row.depth * 14 }}>
        {row.name}
        {row.services.length > 0 && <small>{row.services.join(", ")}</small>}
      </span>
    ),
  },
  { id: "pid", label: "pid", width: 64, align: "end", cell: (row) => row.key.pid },
  { id: "down_rate", label: "down_rate", width: 90, align: "end", cell: (row) => speed(row.down_rate, "down") },
  { id: "up_rate", label: "up_rate", width: 90, align: "end", cell: (row) => speed(row.up_rate, "up") },
  { label: "spark", width: 100, cell: (row) => <Spark values={row.spark} /> },
  { id: "down_bytes", label: "down_bytes", width: 84, align: "end", cell: (row) => bytes(row.down_bytes) },
  { id: "up_bytes", label: "up_bytes", width: 84, align: "end", cell: (row) => bytes(row.up_bytes) },
  { id: "connections", label: "connections", width: 90, align: "end", cell: (row) => row.connections },
  { id: "ports", label: "ports", width: 70, align: "end", cell: (row) => row.ports },
  { id: "signature", label: "signature", width: 200, cell: (row) => signature(row.signature) },
  { id: "user", label: "user", width: 150, cell: (row) => row.user ?? UNKNOWN },
];

export function Processes({ onOpen, ...rest }: ViewProps) {
  return (
    <DataTable
      view="processes" columns={columns} rowKey={(row) => processId(row.key)}
      onOpen={(row) => onOpen?.(row.key)} {...rest}
    />
  );
}
