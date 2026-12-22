import { invoke } from "@tauri-apps/api/core";
import { isEvent, type Command, type Event } from "./protocol";

export async function send(cmd: Command): Promise<Event[]> {
  const events = await invoke<unknown[]>("engine_command", { cmd });
  if (!events.every(isEvent)) throw new Error("evento desconocido del motor");
  return events;
}
