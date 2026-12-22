import { useEffect, useState } from "react";
import { send } from "./engine";
import { PROTOCOL_VERSION, type Event } from "./protocol";

const UNREACHABLE = "No se pudo contactar con el motor";

export default function App() {
  const [reply, setReply] = useState<Event | "unreachable">();

  useEffect(() => {
    send({ cmd: "hello", protocol: PROTOCOL_VERSION }).then(
      ([event]) => setReply(event ?? "unreachable"),
      () => setReply("unreachable"),
    );
  }, []);

  if (!reply) return <main />;
  if (reply === "unreachable") return <main role="alert">{UNREACHABLE}</main>;
  if (reply.evt === "error") return <main role="alert">{`Error del motor: ${reply.message}`}</main>;
  if (reply.evt === "welcome") {
    return <main>{`Motor ${reply.engine_version} · protocolo ${reply.protocol}`}</main>;
  }
  return <main role="alert">{UNREACHABLE}</main>;
}
