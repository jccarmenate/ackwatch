import { useEffect, useRef, useState } from "react";
import { send } from "./engine";
import type { Command, Event } from "./protocol";

/**
 * Pregunta al motor una y otra vez, de una en una. Con la ventana oculta no pregunta.
 * Si falla, conserva lo último que se supo.
 */
export function usePoll(cmd: Command, everyMs = 250): { event?: Event; failed: boolean } {
  const [state, setState] = useState<{ event?: Event; failed: boolean }>({ failed: false });
  const pending = useRef<Promise<unknown>>(Promise.resolve());
  const question = JSON.stringify(cmd);

  useEffect(() => {
    let alive = true;
    let asking = false;
    let timer: number | undefined;

    const ask = async () => {
      if (asking || document.hidden) return;
      asking = true;
      // La pregunta anterior puede seguir en marcha: si mientras tanto llega otra, esta sobra.
      await pending.current;
      if (!alive) return;
      const answer = send(JSON.parse(question) as Command);
      pending.current = answer.catch(() => {});
      try {
        const [event] = await answer;
        if (alive) setState({ event, failed: false });
      } catch {
        if (alive) setState((last) => ({ ...last, failed: true }));
      }
      asking = false;
      if (alive) timer = window.setTimeout(ask, everyMs);
    };
    const visibility = () => {
      window.clearTimeout(timer);
      void ask();
    };

    void ask();
    document.addEventListener("visibilitychange", visibility);
    return () => {
      alive = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [question, everyMs]);

  return state;
}
