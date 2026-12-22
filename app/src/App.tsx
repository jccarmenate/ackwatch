import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { send } from "./engine";
import { rate } from "./format";
import { setLang, t, useLang, type Lang } from "./i18n";
import { PROTOCOL_VERSION, type Sort, type View } from "./protocol";
import { usePoll } from "./usePoll";
import { Connections } from "./views/Connections";
import { Ports } from "./views/Ports";
import { Processes } from "./views/Processes";
import "./style.css";

const VIEWS = { processes: Processes, connections: Connections, ports: Ports };
const THEMES = { system: "light dark", light: "light", dark: "dark" };
type Theme = keyof typeof THEMES;

export default function App() {
  useLang();
  const [engine, setEngine] = useState<"ready" | "engine_mismatch" | "engine_unreachable">();

  useEffect(() => {
    send({ cmd: "hello", protocol: PROTOCOL_VERSION }).then(
      ([event]) => {
        if (event?.evt === "welcome") setEngine("ready");
        else if (event?.evt === "error" && event.code === "protocol_mismatch") setEngine("engine_mismatch");
        else setEngine("engine_unreachable");
      },
      () => setEngine("engine_unreachable"),
    );
  }, []);

  if (!engine) return null;
  return engine === "ready" ? <Monitor /> : <main role="alert">{t(engine)}</main>;
}

function Monitor() {
  const language = useLang();
  const [theme, setTheme] = useState(() => (localStorage.getItem("theme") ?? "system") as Theme);
  const [view, setView] = useState<View>("processes");
  const [sorts, setSorts] = useState<Partial<Record<View, Sort | null>>>({});
  const [text, setText] = useState("");
  const [filter, setFilter] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const { event, failed } = usePoll({ cmd: "monitor_status" }, 500);
  const status = event?.evt === "monitor_status" ? event : undefined;

  useLayoutEffect(() => {
    document.documentElement.style.colorScheme = THEMES[theme];
    localStorage.setItem("theme", theme);
  }, [theme]);

  useEffect(() => {
    const timer = setTimeout(() => setFilter(text), 150);
    return () => clearTimeout(timer);
  }, [text]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.preventDefault(); // la búsqueda del navegador solo vería las filas pintadas
        search.current?.select();
        search.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const Table = VIEWS[view];
  return (
    <>
      <header className="bar">
        <nav>
          {(Object.keys(VIEWS) as View[]).map((name) => (
            <button key={name} aria-current={name === view ? "page" : undefined} onClick={() => setView(name)}>
              {t(name)}
              <small>{status?.[name]}</small>
            </button>
          ))}
        </nav>
        <input
          ref={search} type="search" aria-label={t("search")} placeholder={t("search_hint")} spellCheck={false}
          value={text} onChange={(e) => setText(e.target.value)}
        />
        <div className="totals">
          <span className="down">↓ <output aria-label={t("total_down")}>{rate(status?.down_rate ?? null)}</output></span>
          <span className="up">↑ <output aria-label={t("total_up")}>{rate(status?.up_rate ?? null)}</output></span>
        </div>
        <select aria-label={t("language")} value={language} onChange={(e) => setLang(e.target.value as Lang)}>
          <option value="es">Español</option>
          <option value="en">English</option>
        </select>
        <select aria-label={t("theme")} value={theme} onChange={(e) => setTheme(e.target.value as Theme)}>
          {(Object.keys(THEMES) as Theme[]).map((name) => (
            <option key={name} value={name}>{t(`theme_${name}`)}</option>
          ))}
        </select>
      </header>
      {failed && <div className="notice" role="alert">{t("engine_unreachable")}</div>}
      {status?.reason && view !== "ports" && (
        <div className="notice" role="status">{t(`basic_${status.reason}`)}</div>
      )}
      <div className="work">
        <Table
          key={view} filter={filter} sort={sorts[view] ?? null}
          onSort={(sort) => setSorts({ ...sorts, [view]: sort })}
        />
      </div>
      <footer className="status">
        {status && <span>{t(`level_${status.level}`)}</span>}
        {status?.tunnel && <span title={t("vpn_help")}>{t("vpn_on")}</span>}
        {status !== undefined && status.lost_events > 0 && (
          <span title={t("lost_events_help")}>{t("lost_events", { count: status.lost_events })}</span>
        )}
      </footer>
    </>
  );
}
