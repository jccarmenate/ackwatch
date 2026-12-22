import { useSyncExternalStore } from "react";

const es = {
  processes: "Procesos",
  connections: "Conexiones",
  ports: "Puertos",
  search: "Buscar",
  search_hint: "Nombre, PID, dirección, puerto… (Ctrl+F)",
  clear_filter: "Quitar la búsqueda",
  language: "Idioma",
  theme: "Tema",
  theme_system: "Según Windows",
  theme_light: "Claro",
  theme_dark: "Oscuro",
  export: "Exportar a CSV",
  exported: "{rows} filas exportadas",
  export_failed: "No se pudo guardar el fichero. Comprueba que la carpeta exista y que no esté abierto en otro programa.",

  name: "Nombre",
  process: "Proceso",
  pid: "PID",
  user: "Usuario",
  signature: "Firma",
  down_rate: "Bajada",
  up_rate: "Subida",
  spark: "Último minuto",
  down_bytes: "Recibido",
  up_bytes: "Enviado",
  proto: "Protocolo",
  local: "Local",
  remote: "Remoto",
  state: "Estado",
  rtt: "RTT",
  retransmits: "Retransm.",
  age: "Antigüedad",
  port: "Puerto",
  address: "Dirección",
  exposure: "Alcance",

  new: "nuevo",
  closed: "cerrado",
  empty: "No hay nada que mostrar",
  no_match: "Nada coincide con «{filter}»",

  sig_valid: "Válida",
  sig_valid_by: "Válida, {signer}",
  sig_unsigned: "Sin firma",
  sig_invalid: "No válida",
  sig_pending: "Comprobando…",

  exposure_local: "Solo este equipo",
  exposure_exposed: "Red",
  exposure_exposed_help: "Escucha en la red. El firewall puede estar bloqueándolo: Vigía todavía no lo comprueba.",
  scope_tunnel: "VPN",
  scope_tunnel_help: "Pasa por el túnel de la VPN",
  scope_loopback: "Local",
  scope_loopback_help: "No sale de este equipo",

  total_down: "Bajada total",
  total_up: "Subida total",
  level_full: "Vigilancia completa",
  level_basic: "Modo básico",
  vpn_on: "VPN activa",
  vpn_help: "Cada dato pasa dos veces: por su programa y por el túnel. El total de red lo cuenta una sola vez.",
  lost_events: "{count} eventos perdidos",
  lost_events_help: "Windows no pudo entregarlos todos: los volúmenes pueden quedarse cortos.",

  basic_not_elevated: "Sin permisos de administrador no se puede medir cuánto baja y sube cada programa.",
  basic_already_running: "Hay otra ventana de Vigía midiendo el tráfico. Para medirlo aquí, ciérrala y vuelve a abrir esta.",
  basic_etw_failed: "Windows no ha permitido medir el tráfico. Reinicia el equipo si continúa.",
  relaunch: "Reiniciar como administrador",

  engine_unreachable: "El motor de Vigía no responde. Cierra la ventana y vuelve a abrirla.",
  engine_mismatch: "La ventana y el motor son de versiones distintas. Vuelve a instalar Vigía.",

  close: "Cerrar",
  details: "Detalle de {name}",
  ended: "Terminado",
  path: "Ruta",
  services: "Servicios",
  loopback_bytes: "Tráfico dentro del equipo",
  command_line: "Línea de comandos",
  command_line_help: "Puede contener contraseñas",
  last_minutes: "Últimos 5 minutos",
  now: "ahora",
  ago: "hace {time}",
  peak: "máx. {max}",
  chart_label: "Bajada y subida de los últimos 5 minutos. Máximo: {max}",
};

export type TextKey = keyof typeof es;
export type Lang = "es" | "en";

const en = {
  processes: "Processes",
  connections: "Connections",
  ports: "Ports",
  search: "Search",
  search_hint: "Name, PID, address, port… (Ctrl+F)",
  clear_filter: "Clear search",
  language: "Language",
  theme: "Theme",
  theme_system: "Same as Windows",
  theme_light: "Light",
  theme_dark: "Dark",
  export: "Export to CSV",
  exported: "{rows} rows exported",
  export_failed: "The file could not be saved. Check that the folder exists and that no other program has the file open.",

  name: "Name",
  process: "Process",
  pid: "PID",
  user: "User",
  signature: "Signature",
  down_rate: "Down",
  up_rate: "Up",
  spark: "Last minute",
  down_bytes: "Received",
  up_bytes: "Sent",
  proto: "Protocol",
  local: "Local",
  remote: "Remote",
  state: "State",
  rtt: "RTT",
  retransmits: "Retransm.",
  age: "Age",
  port: "Port",
  address: "Address",
  exposure: "Reach",

  new: "new",
  closed: "closed",
  empty: "Nothing to show",
  no_match: "Nothing matches “{filter}”",

  sig_valid: "Valid",
  sig_valid_by: "Valid, {signer}",
  sig_unsigned: "Not signed",
  sig_invalid: "Not valid",
  sig_pending: "Checking…",

  exposure_local: "This computer only",
  exposure_exposed: "Network",
  exposure_exposed_help: "Listens on the network. The firewall may be blocking it: Vigía does not check that yet.",
  scope_tunnel: "VPN",
  scope_tunnel_help: "Goes through the VPN tunnel",
  scope_loopback: "Local",
  scope_loopback_help: "Never leaves this computer",

  total_down: "Total down",
  total_up: "Total up",
  level_full: "Full monitoring",
  level_basic: "Basic mode",
  vpn_on: "VPN on",
  vpn_help: "Data passes twice: through its program and through the tunnel. The network total counts it once.",
  lost_events: "{count} events lost",
  lost_events_help: "Windows could not deliver them all: volumes may fall short.",

  basic_not_elevated: "Without administrator rights, Vigía cannot measure how much each program downloads and uploads.",
  basic_already_running: "Another Vigía window is measuring traffic. To measure here, close it and open this one again.",
  basic_etw_failed: "Windows did not allow traffic to be measured. Restart the computer if this continues.",
  relaunch: "Restart as administrator",

  engine_unreachable: "Vigía’s engine is not responding. Close the window and open it again.",
  engine_mismatch: "The window and the engine are different versions. Install Vigía again.",

  close: "Close",
  details: "Details of {name}",
  ended: "Ended",
  path: "Path",
  services: "Services",
  loopback_bytes: "Traffic inside this computer",
  command_line: "Command line",
  command_line_help: "May contain passwords",
  last_minutes: "Last 5 minutes",
  now: "now",
  ago: "{time} ago",
  peak: "peak {max}",
  chart_label: "Down and up over the last 5 minutes. Peak: {max}",
} satisfies Record<TextKey, string>;

export const texts: Record<Lang, Record<TextKey, string>> = { es, en };

const listeners = new Set<() => void>();
const saved = localStorage.getItem("lang") ?? navigator.language;
let current: Lang = saved.startsWith("es") ? "es" : "en";
document.documentElement.lang = current;

export const lang = () => current;

export function setLang(next: Lang) {
  current = next;
  localStorage.setItem("lang", next);
  document.documentElement.lang = next;
  listeners.forEach((changed) => changed());
}

/** Quien lo usa se vuelve a pintar, con lo que contiene, al cambiar de idioma. */
export function useLang(): Lang {
  return useSyncExternalStore((changed) => {
    listeners.add(changed);
    return () => listeners.delete(changed);
  }, lang);
}

export function t(key: TextKey, vars: Record<string, string | number> = {}): string {
  return texts[current][key].replace(/\{(\w+)\}/g, (_, name: string) => String(vars[name]));
}
