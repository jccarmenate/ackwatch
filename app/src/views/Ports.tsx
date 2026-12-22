import { DataTable, type ColumnDef } from "../DataTable";
import { UNKNOWN } from "../format";
import { t } from "../i18n";
import type { PortRow } from "../protocol";
import { processId, type ViewProps } from "./cells";

const columns: ColumnDef<PortRow>[] = [
  { id: "port", label: "port", width: 110, cell: (row) => row.port },
  { id: "proto", label: "proto", width: 90, cell: (row) => row.proto.toUpperCase() },
  { id: "address", label: "address", width: 260, cell: (row) => row.address },
  {
    id: "exposure", label: "exposure", width: 160,
    cell: (row) =>
      row.exposure === "exposed" ? (
        <span title={t("exposure_exposed_help")}>{t("exposure_exposed")}</span>
      ) : (
        t("exposure_local")
      ),
  },
  { id: "name", label: "process", width: 260, grow: true, cell: (row) => row.process_name ?? UNKNOWN },
  { id: "pid", label: "pid", width: 80, align: "end", cell: (row) => row.process?.pid ?? UNKNOWN },
];

export function Ports({ onOpen, ...rest }: ViewProps) {
  return (
    <DataTable
      view="ports" columns={rest.process ? columns.slice(0, 4) : columns}
      rowKey={(row) => [row.proto, row.address, row.port, row.process && processId(row.process)].join()}
      onOpen={(row) => row.process && onOpen?.(row.process)} {...rest}
    />
  );
}
