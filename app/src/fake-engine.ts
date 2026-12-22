import { invoke } from "@tauri-apps/api/core";
import { vi } from "vitest";
import fixture from "../../crates/vigia-protocol/tests/fixtures/messages.json";
import type { Command, Event, MonitorStatus } from "./protocol";

const events = fixture.events as Event[];
export const canonical = <E extends Event["evt"]>(evt: E) =>
  events.find((event) => event.evt === evt) as Extract<Event, { evt: E }>;
export const basic = (reason: MonitorStatus["reason"]): Event => ({
  ...canonical("monitor_status"), level: "basic", reason, down_rate: null, up_rate: null,
});

/** Responde con los mensajes canónicos, salvo lo que diga `answers`. Devuelve lo que se ha pedido. */
export function fakeEngine(answers: Partial<Record<Event["evt"], Event>> = {}, other: Record<string, unknown> = {}) {
  const asked: Command[] = [];
  const answer = (evt: Event["evt"]) => answers[evt] ?? canonical(evt);
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name !== "engine_command") return other[name];
    const { cmd } = args as { cmd: Command };
    asked.push(cmd);
    switch (cmd.cmd) {
      case "hello":
        return [answer("welcome")];
      case "query":
        return [answer(({ processes: "process_rows", connections: "connection_rows", ports: "port_rows" } as const)[cmd.view])];
      case "export_csv":
        return [answer("exported")];
      case "open_capture":
        return [answer("capture_summary")];
      default:
        return [answer(cmd.cmd)];
    }
  });
  return asked;
}
