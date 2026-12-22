import { invoke } from "@tauri-apps/api/core";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import { Meter, percentile } from "./meter";
import { PushSource, WindowSource, type Source } from "./rows";
import "./style.css";

const ROW = 24;
const OVERSCAN = 10;
const TOTAL = 1_000_000;

/** Memoria de JavaScript en MB: en uso y reservada. Solo existe en Chromium. */
const heap = () => {
  const { usedJSHeapSize, totalJSHeapSize } = (performance as unknown as { memory: Record<string, number> }).memory;
  return [usedJSHeapSize, totalJSHeapSize].map((n) => Math.round(n / 2 ** 20));
};

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

/** Altura máxima, en px de CSS, que el navegador acepta para un elemento. */
function maxElementHeight() {
  const probe = document.createElement("div");
  probe.style.height = "1000000000px";
  document.body.append(probe);
  const height = probe.getBoundingClientRect().height;
  probe.remove();
  return Math.floor(height);
}

function App({ mode }: { mode: string }) {
  const [, render] = useState(0);
  const [total, setTotal] = useState(0);
  const [top, setTop] = useState(0);
  const [phase, setPhase] = useState("inicio");
  const [maxHeight] = useState(maxElementHeight);
  const [meter] = useState(() => new Meter());
  const [source] = useState<Source & { latencies: number[] }>(() =>
    mode === "empuje" ? new PushSource() : new WindowSource(() => render((n) => n + 1)),
  );
  const scroller = useRef<HTMLDivElement>(null);
  const follow = useRef(true);

  const visible = innerHeight - ROW; // la barra de estado mide lo mismo que una fila
  const real = Math.max(total * ROW, visible);
  const height = Math.min(real, maxHeight);
  // Por encima del límite del navegador, la barra recorre un espacio reducido.
  const virtualTop = height > visible ? (top * (real - visible)) / (height - visible) : 0;
  const first = Math.max(0, Math.floor(virtualTop / ROW) - OVERSCAN);
  const end = Math.min(total, Math.ceil((virtualTop + visible) / ROW) + OVERSCAN);
  const rows = Array.from({ length: Math.max(0, end - first) }, (_, i) => first + i);

  useLayoutEffect(() => {
    if (follow.current && scroller.current) scroller.current.scrollTop = height;
  }, [height]);

  useLayoutEffect(() => {
    source.need(Math.max(0, first - 100), Math.min(total, end + 100), total);
    const from = Math.floor(virtualTop / ROW), to = Math.min(total, Math.ceil((virtualTop + visible) / ROW));
    meter.blank = false;
    for (let i = from; i < to; i++) if (!source.get(i)) meter.blank = true;
  });

  useEffect(() => {
    const scroll = async (from: number, to: number, ms: number) => {
      const start = performance.now();
      for (let t = 0; t < 1; ) {
        t = Math.min(1, ((await new Promise<number>(requestAnimationFrame)) - start) / ms);
        scroller.current!.scrollTop = from + (to - from) * Math.max(0, t);
      }
    };
    const run = async () => {
      await sleep(3000);
      const report: Record<string, unknown> = { mode, dpr: devicePixelRatio, max_element_height_px: maxHeight, max_rows_24px: Math.floor(maxHeight / ROW), window: `${innerWidth}x${innerHeight}` };

      setPhase("cola");
      meter.start();
      const started = performance.now();
      await new Promise<void>((done) => source.start((n) => { setTotal((t) => Math.max(t, n)); if (n >= TOTAL) done(); }));
      report.feed_s = Math.round((performance.now() - started) / 100) / 10;
      report.cola = { ...meter.stop(), heap_mb: heap() };
      await sleep(500);
      report.last_row_at_bottom = [...document.querySelectorAll(".row")].at(-1)?.firstElementChild?.textContent;

      follow.current = false;
      const bottom = scroller.current!.scrollHeight - scroller.current!.clientHeight;
      setPhase("barrido");
      source.latencies.length = 0;
      meter.start();
      await scroll(0, bottom, 10_000);
      report.barrido = { ...meter.stop(), heap_mb: heap() };
      report.get_rows_ms = { n: source.latencies.length, p50: percentile(source.latencies, 50), p95: percentile(source.latencies, 95) };

      // Velocidad de lectura: unas 250 filas por segundo.
      setPhase("lectura");
      scroller.current!.scrollTop = bottom / 2;
      await sleep(500);
      meter.start();
      await scroll(bottom / 2, bottom / 2 + 30_000, 5000);
      report.lectura = { ...meter.stop(), heap_mb: heap() };
      setPhase("terminado");
      await invoke("save_report", { report });
    };
    void run().catch((error) => invoke("save_report", { report: { error: String(error) } }));
  }, []);

  return (
    <>
      <div id="status">{mode} · {phase} · {total.toLocaleString("es")} filas</div>
      <div id="scroller" ref={scroller} onScroll={(e) => { const y = e.currentTarget.scrollTop; flushSync(() => setTop(y)); }}>
        <div style={{ height }}>
          <div id="viewport">
            <div style={{ transform: `translateY(${first * ROW - virtualTop}px)` }}>
              {rows.map((i, slot) => {
                const r = source.get(i);
                return (
                  // La clave es la posición: se reutilizan los elementos y solo cambia el texto.
                  <div className={i % 2 ? "row odd" : "row"} key={slot}>
                    <span>{i}</span>
                    <span>{r && (r.ts_us / 1e6).toFixed(6)}</span>
                    <span>{r?.src}</span><span>{r?.dst}</span><span>{r?.proto}</span><span>{r?.len}</span>
                    <span>{r?.pid}</span><span>{r?.proc}</span><span>{r?.info}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

const mode = await invoke<string>("mode");
if (mode === "elevacion") {
  // S5: basta con saber que la página carga, habla con Rust y con qué permisos.
  const elevated = await invoke<boolean>("is_elevated");
  document.body.textContent = `Administrador: ${elevated}`;
  await invoke("save_report", { report: { is_elevated: elevated, webview: navigator.userAgent.match(/Edg\/[\d.]+/)?.[0], loaded_at: Date.now() } });
} else {
  createRoot(document.getElementById("root")!).render(<App mode={mode} />);
}
