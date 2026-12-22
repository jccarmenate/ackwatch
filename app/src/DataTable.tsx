import { isValidElement, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { t, type TextKey } from "./i18n";
import type { Column, ProcessKey, RowState, Sort, View } from "./protocol";
import { usePoll } from "./usePoll";

const ROW = 24;
const HEAD = 28;
/** Filas de más por cada lado, para que al desplazarse no se vean huecos. */
const EXTRA = 20;
const STEP = 10;

export interface ColumnDef<Row> {
  /** Sin `id` no se puede ordenar por ella. */
  id?: Column;
  label: TextKey;
  width: number;
  align?: "end";
  /** Se queda con el ancho que sobra. Si no lo dice ninguna, la primera. */
  grow?: boolean;
  /** Elementos sencillos, no componentes: de aquí sale también el texto que se copia. */
  cell: (row: Row) => ReactNode;
}

interface Props<Row> {
  view: View;
  columns: ColumnDef<Row>[];
  filter: string;
  sort: Sort | null;
  onSort: (sort: Sort | null) => void;
  process?: ProcessKey;
  rowKey: (row: Row) => string;
  onOpen?: (row: Row) => void;
}

export function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).filter(Boolean).join(" ");
  return isValidElement<{ children?: ReactNode }>(node) ? textOf(node.props.children) : "";
}

const nextSort = (sort: Sort | null, column: Column): Sort | null => {
  if (sort?.column !== column) return { column, desc: true };
  return sort.desc ? { column, desc: false } : null;
};

export function DataTable<Row extends { state: RowState }>(props: Props<Row>) {
  const { view, columns, filter, sort, onSort, process, rowKey, onOpen } = props;
  const id = useId();
  const grid = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(0);
  const [selected, setSelected] = useState<ReadonlyMap<string, Row>>(new Map());
  /** Fila con el foco. `key` falta mientras no se haya cargado. */
  const [active, setActive] = useState<{ index: number; key?: string }>();

  useLayoutEffect(() => {
    const element = grid.current!;
    const observer = new ResizeObserver(() => setHeight(element.clientHeight));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // A saltos de 10 filas, para no preguntar en cada píxel.
  const offset = Math.max(0, Math.floor(top / ROW / STEP) * STEP - EXTRA);
  const limit = Math.ceil(height / ROW) + 2 * EXTRA + STEP;
  const { event } = usePoll({ cmd: "query", view, filter, sort, process: process ?? null, offset, limit });
  const page = event && "offset" in event ? event : undefined;
  const rows = (page?.rows ?? []) as unknown as Row[];
  const first = page?.offset ?? 0;
  const total = page?.total ?? 0;

  // La fila con el foco se reconoce por su clave: al reordenarse cambia de número.
  const found = active?.key === undefined ? -1 : rows.findIndex((row) => rowKey(row) === active.key);
  const activeIndex = found >= 0 ? first + found : active?.index;
  const arrived = active && active.key === undefined ? rows[active.index - first] : undefined;
  if (active && arrived) {
    setActive({ index: active.index, key: rowKey(arrived) });
    setSelected(new Map([[rowKey(arrived), arrived]]));
  }

  const select = (index: number, row: Row | undefined, add: boolean) => {
    const key = row && rowKey(row);
    setActive({ index, key });
    const next = new Map(add ? selected : []);
    if (key !== undefined && !next.delete(key)) next.set(key, row!);
    setSelected(next);
  };

  const move = (to: number) => {
    if (total === 0) return;
    const index = Math.min(Math.max(to, 0), total - 1);
    select(index, rows[index - first], false);
    const element = grid.current!;
    const [start, end] = [index * ROW, (index + 1) * ROW + HEAD - element.clientHeight];
    if (start < element.scrollTop) element.scrollTop = start;
    else if (end > element.scrollTop) element.scrollTop = end;
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) return; // los botones de la cabecera van aparte
    const page = Math.max(1, Math.floor((height - HEAD) / ROW) - 1);
    const from = activeIndex ?? Math.ceil(top / ROW);
    const targets: Record<string, number> = {
      ArrowDown: activeIndex === undefined ? from : from + 1,
      ArrowUp: from - 1,
      PageDown: from + page,
      PageUp: from - page,
      Home: 0,
      End: total - 1,
    };
    if (e.key in targets) {
      e.preventDefault();
      move(targets[e.key]);
    } else if (e.key === "Enter" && activeIndex !== undefined && rows[activeIndex - first]) {
      onOpen?.(rows[activeIndex - first]);
    }
  };

  const onCopy = (e: React.ClipboardEvent) => {
    if (selected.size === 0) return;
    // De las que siguen cargadas, lo último que se sabe; del resto, lo que había al elegirlas.
    const latest = new Map(rows.map((row) => [rowKey(row), row]));
    const lines = [...selected].map(([key, row]) =>
      columns.map((column) => textOf(column.cell(latest.get(key) ?? row))).join("\t"),
    );
    e.clipboardData.setData("text/plain", lines.join("\n"));
    e.preventDefault();
  };

  const widest = columns.find((column) => column.grow) ?? columns[0];
  const template = columns.map((column) => (column === widest ? `minmax(${column.width}px, 1fr)` : `${column.width}px`)).join(" ");
  const width = columns.reduce((sum, column) => sum + column.width, 0);
  const rowId = (index: number) => `${id}-${index}`;
  const activeLoaded = activeIndex !== undefined && rows[activeIndex - first] !== undefined;

  return (
    <div
      className="grid" ref={grid} role="grid" tabIndex={0}
      aria-label={t(view)} aria-rowcount={total + 1} aria-multiselectable
      aria-activedescendant={activeLoaded ? rowId(activeIndex) : undefined}
      onScroll={(e) => setTop(e.currentTarget.scrollTop)} onKeyDown={onKeyDown} onCopy={onCopy}
    >
      <div className="head" role="row" aria-rowindex={1} style={{ gridTemplateColumns: template, minWidth: width }}>
        {columns.map(({ id: column, label, align }) => {
          const order = sort && column === sort.column ? (sort.desc ? "descending" : "ascending") : undefined;
          return (
            <div key={label} role="columnheader" aria-label={t(label)} aria-sort={order} className={align}>
              {column ? (
                <button onClick={() => onSort(nextSort(sort, column))}>{t(label)}</button>
              ) : (
                t(label)
              )}
            </div>
          );
        })}
      </div>
      <div style={{ height: total * ROW, minWidth: width }}>
        <div style={{ transform: `translateY(${first * ROW}px)` }}>
          {rows.map((row, slot) => {
            const index = first + slot;
            const key = rowKey(row);
            return (
              // La clave es la posición: se reutilizan los elementos y solo cambia el texto.
              <div
                key={slot} id={rowId(index)} role="row" aria-rowindex={index + 2} aria-selected={selected.has(key)}
                className={`row ${row.state}${index % 2 ? " odd" : ""}${index === activeIndex ? " active" : ""}`}
                style={{ gridTemplateColumns: template }}
                onClick={(e) => select(index, row, e.ctrlKey)} onDoubleClick={() => onOpen?.(row)}
              >
                {columns.map((column, i) => {
                  const content = column.cell(row);
                  return (
                    <div key={column.label} role="gridcell" className={column.align} title={textOf(content)}>
                      {content}
                      {i === 0 && row.state !== "normal" && <span className="mark">{t(row.state)}</span>}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
      {page && total === 0 && <p className="empty">{filter.trim() ? t("no_match", { filter }) : t("empty")}</p>}
    </div>
  );
}
