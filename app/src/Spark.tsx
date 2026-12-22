/** Sin ejes ni texto: la velocidad ya está escrita al lado. */
export function Spark({ values }: { values: number[] }) {
  const max = Math.max(...values, 1);
  const points = values.map((value, i) => `${i},${1 - value / max}`).join(" ");
  return (
    <svg className="spark" viewBox="0 0 59 1" preserveAspectRatio="none" aria-hidden>
      {max > 1 && <polyline points={points} />}
    </svg>
  );
}
