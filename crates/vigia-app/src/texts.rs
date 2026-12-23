//! Todos los textos, en los dos idiomas. Si falta uno, no compila.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    Es,
    En,
}

impl Lang {
    pub fn t(self) -> &'static Texts {
        match self {
            Lang::Es => &ES,
            Lang::En => &EN,
        }
    }
}

macro_rules! texts {
    ($($key:ident: $es:literal, $en:literal;)*) => {
        pub struct Texts {
            $(pub $key: &'static str,)*
        }
        static ES: Texts = Texts { $($key: $es,)* };
        static EN: Texts = Texts { $($key: $en,)* };
    };
}

texts! {
    processes:
        "Procesos",
        "Processes";
    connections:
        "Conexiones",
        "Connections";
    ports:
        "Puertos",
        "Ports";
    firewall:
        "Cortafuegos",
        "Firewall";
    program:
        "Programa",
        "Program";
    attempts:
        "Intentos",
        "Attempts";
    last_seen:
        "Hace",
        "Last seen";
    path:
        "Ruta",
        "Path";
    pending:
        "Pendiente",
        "Pending";
    allowed:
        "Permitido",
        "Allowed";
    blocked:
        "Bloqueado",
        "Blocked";
    search:
        "Buscar",
        "Search";
    search_hint:
        "Nombre, PID, dirección, puerto… (Ctrl+F)",
        "Name, PID, address, port… (Ctrl+F)";
    language:
        "Idioma",
        "Language";
    theme:
        "Tema",
        "Theme";
    theme_system:
        "Sistema",
        "System";
    theme_light:
        "Claro",
        "Light";
    theme_dark:
        "Oscuro",
        "Dark";
    export:
        "Exportar a CSV",
        "Export to CSV";
    exported:
        "{rows} filas exportadas",
        "{rows} rows exported";
    export_failed:
        "No se pudo guardar el fichero. Comprueba que la carpeta exista y que no esté abierto en otro programa.",
        "The file could not be saved. Check that the folder exists and that no other program has the file open.";
    name:
        "Nombre",
        "Name";
    process:
        "Proceso",
        "Process";
    pid:
        "PID",
        "PID";
    user:
        "Usuario",
        "User";
    signature:
        "Firma",
        "Signature";
    down_rate:
        "Bajada",
        "Down";
    up_rate:
        "Subida",
        "Up";
    spark:
        "Último minuto",
        "Last minute";
    down_bytes:
        "Recibido",
        "Received";
    up_bytes:
        "Enviado",
        "Sent";
    proto:
        "Protocolo",
        "Protocol";
    local:
        "Local",
        "Local";
    remote:
        "Remoto",
        "Remote";
    state:
        "Estado",
        "State";
    rtt:
        "RTT",
        "RTT";
    retransmits:
        "Retransm.",
        "Retransm.";
    age:
        "Antigüedad",
        "Age";
    port:
        "Puerto",
        "Port";
    address:
        "Dirección",
        "Address";
    exposure:
        "Alcance",
        "Reach";
    new:
        "nuevo",
        "new";
    closed:
        "cerrado",
        "closed";
    empty:
        "No hay nada que mostrar",
        "Nothing to show";
    no_match:
        "Nada coincide con «{filter}»",
        "Nothing matches “{filter}”";
    sig_valid:
        "Válida",
        "Valid";
    sig_valid_by:
        "Válida, {signer}",
        "Valid, {signer}";
    sig_unsigned:
        "Sin firma",
        "Not signed";
    sig_invalid:
        "No válida",
        "Not valid";
    sig_pending:
        "Comprobando…",
        "Checking…";
    exposure_local:
        "Solo este equipo",
        "This computer only";
    exposure_exposed:
        "Red",
        "Network";
    exposure_exposed_help:
        "Escucha en la red. El firewall puede estar bloqueándolo: Vigía todavía no lo comprueba.",
        "Listens on the network. The firewall may be blocking it: Vigía does not check that yet.";
    scope_tunnel:
        "VPN",
        "VPN";
    scope_tunnel_help:
        "Pasa por el túnel de la VPN",
        "Goes through the VPN tunnel";
    scope_loopback:
        "Local",
        "Local";
    scope_loopback_help:
        "No sale de este equipo",
        "Never leaves this computer";
    total_down:
        "Bajada total",
        "Total down";
    total_up:
        "Subida total",
        "Total up";
    level_full:
        "Vigilancia completa",
        "Full monitoring";
    level_basic:
        "Modo básico",
        "Basic mode";
    vpn_on:
        "VPN activa",
        "VPN on";
    vpn_help:
        "Cada dato pasa dos veces: por su programa y por el túnel. El total de red lo cuenta una sola vez.",
        "Data passes twice: through its program and through the tunnel. The network total counts it once.";
    lost_events:
        "{count} eventos perdidos",
        "{count} events lost";
    lost_events_help:
        "Windows no pudo entregarlos todos: los volúmenes pueden quedarse cortos.",
        "Windows could not deliver them all: volumes may fall short.";
    basic_not_elevated:
        "Sin permisos de administrador no se puede medir cuánto baja y sube cada programa.",
        "Without administrator rights, Vigía cannot measure how much each program downloads and uploads.";
    basic_already_running:
        "Hay otra ventana de Vigía midiendo el tráfico. Para medirlo aquí, ciérrala y vuelve a abrir esta.",
        "Another Vigía window is measuring traffic. To measure here, close it and open this one again.";
    basic_etw_failed:
        "Windows no ha permitido medir el tráfico. Reinicia el equipo si continúa.",
        "Windows did not allow traffic to be measured. Restart the computer if this continues.";
    relaunch:
        "Reiniciar como administrador",
        "Restart as administrator";
    overlay:
        "Velocidad en pantalla",
        "On-screen speed";
    overlay_help:
        "Una ventana pequeña, siempre a la vista, con la velocidad y la aplicación que más consume. La esquina se elige en el icono junto al reloj.",
        "A small, always visible window with the speed and the most demanding application. Choose its corner from the icon next to the clock.";
    overlay_elevate:
        "Para ver la aplicación, abre Vigía como administrador",
        "To see the application, open Vigía as administrator";
    open:
        "Abrir Vigía",
        "Open Vigía";
    corner:
        "Esquina",
        "Corner";
    top_left:
        "Arriba a la izquierda",
        "Top left";
    top_right:
        "Arriba a la derecha",
        "Top right";
    bottom_left:
        "Abajo a la izquierda",
        "Bottom left";
    bottom_right:
        "Abajo a la derecha",
        "Bottom right";
    quit:
        "Salir",
        "Exit";
    close:
        "Cerrar",
        "Close";
    details:
        "Detalle de {name}",
        "Details of {name}";
    ended:
        "Terminado",
        "Ended";
    path:
        "Ruta",
        "Path";
    services:
        "Servicios",
        "Services";
    loopback_bytes:
        "Tráfico dentro del equipo",
        "Traffic inside this computer";
    command_line:
        "Línea de comandos",
        "Command line";
    command_line_help:
        "Puede contener contraseñas",
        "May contain passwords";
    now:
        "ahora",
        "now";
    ago:
        "hace {time}",
        "{time} ago";
    peak:
        "máx. {max}",
        "peak {max}";
    chart_label:
        "Bajada y subida de los últimos 5 minutos. Máximo: {max}",
        "Down and up over the last 5 minutes. Peak: {max}";
}
