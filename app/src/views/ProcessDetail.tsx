import { useEffect, useRef, useState } from "react";
import { Chart } from "../Chart";
import { bytes, UNKNOWN } from "../format";
import { t } from "../i18n";
import type { ProcessDetail as Detail, ProcessKey, Sort } from "../protocol";
import { usePoll } from "../usePoll";
import { signature } from "./cells";
import { Connections } from "./Connections";
import { Ports } from "./Ports";

const LISTS = { connections: Connections, ports: Ports };
type List = keyof typeof LISTS;

export function ProcessDetail({ process, onClose }: { process: ProcessKey; onClose: () => void }) {
  const { event } = usePoll({ cmd: "process_detail", process }, 500);
  const [last, setLast] = useState<Detail>();
  const [list, setList] = useState<List>("connections");
  const [sorts, setSorts] = useState<Partial<Record<List, Sort | null>>>({});
  const panel = useRef<HTMLElement>(null);
  // Cuando el motor ya no lo conoce, se sigue enseñando lo último que se supo.
  if (event?.evt === "process_detail" && event !== last) setLast(event);

  const loaded = last !== undefined;
  useEffect(() => {
    if (!loaded) return;
    const before = document.activeElement as HTMLElement | null;
    panel.current?.focus();
    return () => before?.focus(); // al cerrar, de vuelta a la fila
  }, [loaded]);

  if (!last) return null;
  const { process: row } = last;
  const Table = LISTS[list];
  return (
    <aside
      className="detail" ref={panel} tabIndex={-1} aria-label={t("details", { name: row.name })}
      onKeyDown={(e) => e.key === "Escape" && onClose()}
    >
      <header>
        <h2>
          {row.name} <small>{row.key.pid}</small>
          {(event?.evt === "error" || row.state === "closed") && <span className="mark">{t("ended")}</span>}
        </h2>
        <button className="button" onClick={onClose}>{t("close")}</button>
      </header>
      <dl>
        <dt>{t("path")}</dt>
        <dd>{row.path ?? UNKNOWN}</dd>
        <dt>{t("signature")}</dt>
        <dd>{signature(row.signature)}</dd>
        <dt>{t("user")}</dt>
        <dd>{row.user ?? UNKNOWN}</dd>
        {row.services.length > 0 && (
          <>
            <dt>{t("services")}</dt>
            <dd>{row.services.join(", ")}</dd>
          </>
        )}
        <dt>{t("down_bytes")}</dt>
        <dd>{bytes(row.down_bytes)}</dd>
        <dt>{t("up_bytes")}</dt>
        <dd>{bytes(row.up_bytes)}</dd>
        <dt>{t("loopback_bytes")}</dt>
        <dd>{bytes(last.loopback_bytes)}</dd>
      </dl>
      {last.command_line && (
        <details>
          <summary>{t("command_line")} <small>{t("command_line_help")}</small></summary>
          <code>{last.command_line}</code>
        </details>
      )}
      {/* Sin medir, el motor manda ceros: enseñarlos sería mentir. */}
      {row.down_bytes !== null && <Chart down={last.down} up={last.up} />}
      <nav>
        {(Object.keys(LISTS) as List[]).map((name) => (
          <button key={name} aria-current={name === list ? "page" : undefined} onClick={() => setList(name)}>
            {t(name)}
          </button>
        ))}
      </nav>
      <Table
        key={list} filter="" process={process} sort={sorts[list] ?? null}
        onSort={(sort) => setSorts({ ...sorts, [list]: sort })}
      />
    </aside>
  );
}
