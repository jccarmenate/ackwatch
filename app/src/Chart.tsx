import { useState, type KeyboardEvent, type PointerEvent } from "react";
import { age, rate } from "./format";
import { t } from "./i18n";

const SECONDS = 300;

/** Un valor por segundo; el último es ahora. Las cifras de arriba son las del instante señalado. */
export function Chart({ down, up }: { down: number[]; up: number[] }) {
  /** Segundos hacia atrás. */
  const [ago, setAgo] = useState(0);
  const oldest = Math.max(down.length - 1, 0);
  const at = Math.min(ago, oldest);
  const max = Math.max(...down, ...up, 0);
  const line = (values: number[]) =>
    values.map((value, i) => `${SECONDS - values.length + i},${1 - value / (max || 1)}`).join(" ");
  const value = (values: number[]) => rate(values[values.length - 1 - at] ?? null);

  const onPointerMove = (e: PointerEvent<HTMLElement>) => {
    const { left, width } = e.currentTarget.getBoundingClientRect();
    setAgo(Math.min(Math.max(Math.round((1 - (e.clientX - left) / width) * (SECONDS - 1)), 0), oldest));
  };
  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowLeft: 1, ArrowRight: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    setAgo(Math.min(Math.max(at + step, 0), oldest));
  };

  return (
    <div className="chart" role="group" aria-label={t("chart_label", { max: rate(max) })} tabIndex={0} onKeyDown={onKeyDown}>
      <div className="legend" aria-live="off">
        <span><i className="key down" /> {t("down_rate")} <b>{value(down)}</b></span>
        <span><i className="key up" /> {t("up_rate")} <b>{value(up)}</b></span>
        <span className="when">{at === 0 ? t("now") : t("ago", { time: age(0, at * 1_000) })}</span>
      </div>
      <div className="plot" onPointerMove={onPointerMove} onPointerLeave={() => setAgo(0)}>
        <svg viewBox={`0 0 ${SECONDS - 1} 1`} preserveAspectRatio="none" aria-hidden>
          <polyline className="down" points={line(down)} />
          <polyline className="up" points={line(up)} />
        </svg>
        {at > 0 && <div className="cross" style={{ right: `${(at / (SECONDS - 1)) * 100}%` }} />}
        <span className="max">{t("peak", { max: rate(max) })}</span>
      </div>
      <div className="axis"><span>{t("ago", { time: "5 min" })}</span><span>{t("now")}</span></div>
    </div>
  );
}
