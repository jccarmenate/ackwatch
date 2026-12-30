//! Every text, in both languages. If one is missing, it does not compile.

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
    pending:
        "Pendiente",
        "Pending";
    allowed:
        "Permitido",
        "Allowed";
    blocked:
        "Bloqueado",
        "Blocked";
    over_quota:
        "Cuota agotada",
        "Quota used up";
    temporary:
        "Permitido un rato",
        "Allowed for a while";
    ruled:
        "mandan tus reglas",
        "your rules go first";
    ruled_help:
        "Una de tus reglas nombra este programa y decide antes que esto. Está en «Mis reglas».",
        "One of your rules names this program and decides before this does. It is in \"My rules\".";
    time_left:
        "quedan {time}",
        "{time} left";
    off_hours:
        "Bloqueado por horario",
        "Blocked by its hours";
    hours:
        "Horario de bloqueo",
        "Blocked hours";
    days:
        "L M X J V S D",
        "Mo Tu We Th Fr Sa Su";
    day_names:
        "lunes martes miércoles jueves viernes sábado domingo",
        "Monday Tuesday Wednesday Thursday Friday Saturday Sunday";
    every_day:
        "todos los días",
        "every day";
    hours_menu:
        "Horario…",
        "Hours…";
    hours_title:
        "Bloquear {name} a ciertas horas",
        "Block {name} at certain hours";
    hours_several:
        "{count} programas",
        "{count} programs";
    hours_from:
        "Desde",
        "From";
    hours_to:
        "Hasta",
        "To";
    hours_next_day:
        "del día siguiente",
        "the next day";
    hours_help:
        "Se corta aunque lo hayas permitido, también lo que esté descargando, y vuelve solo. Tu decisión no cambia.",
        "It is cut off even if you allowed it, also what it is downloading, and comes back by itself. Your decision does not change.";
    hours_remove:
        "Quitar el horario",
        "Remove the hours";
    fw_hour:
        "1 hora",
        "1 hour";
    fw_allow_hour:
        "Permitir 1 hora",
        "Allow for 1 hour";
    fw_allow_hour_help:
        "Después vuelve a lo que tenías decidido o, si no habías decidido nada, a preguntar.",
        "Afterwards it goes back to what you had decided or, if nothing, to asking.";
    menu_passed:
        "{name} puede conectarse durante 1 hora",
        "{name} can connect for 1 hour";
    fw_off:
        "Cortafuegos apagado",
        "Firewall off";
    fw_what:
        "Al activarlo, ningún programa podrá conectarse sin tu permiso. Ackwatch te preguntará la primera vez que lo intente cada uno, y recordará la respuesta aunque se actualice.",
        "Once it is on, no program can connect without your permission. Ackwatch asks the first time each one tries, and remembers the answer even after updates.";
    fw_how:
        "Sigue protegiendo con Ackwatch cerrada y mientras arranca Windows. Para poder preguntarte, Ackwatch se abrirá al iniciar sesión.",
        "It keeps protecting while Ackwatch is closed and while Windows starts. So that it can ask you, Ackwatch will open when you sign in.";
    fw_kept:
        "Lo que decidas aquí se guarda y valdrá cuando lo actives.",
        "What you decide here is kept and will hold once you turn it on.";
    fw_enable:
        "Activar",
        "Turn on";
    fw_disable:
        "Desactivar",
        "Turn off";
    fw_on:
        "Cortafuegos activado",
        "Firewall on";
    fw_sure:
        "¿Dejar que cualquier programa se conecte?",
        "Let any program connect?";
    fw_yes_disable:
        "Sí, desactivar",
        "Yes, turn off";
    cancel:
        "Cancelar",
        "Cancel";
    fw_connection:
        "Conexión a Internet",
        "Internet connection";
    fw_several:
        "{count} programas elegidos",
        "{count} programs chosen";
    fw_attempts:
        "{count}, el último hace {time}",
        "{count}, the last one {time} ago";
    fw_pending_why:
        "No se conecta hasta que decidas.",
        "It does not connect until you decide.";
    fw_quota_why:
        "Está permitido, pero ha gastado su cuota. Se cambia en «Consumo».",
        "It is allowed, but it has used up its quota. That is changed in \"Usage\".";
    fw_hours_why:
        "Está permitido, pero no a esta hora.",
        "It is allowed, but not at this time.";
    fw_allow:
        "Permitir",
        "Allow";
    fw_block:
        "Bloquear",
        "Block";
    fw_forget:
        "Olvidar",
        "Forget";
    fw_forget_help:
        "Borra la decisión: queda bloqueado y volverá a preguntar.",
        "Deletes the decision: it stays blocked and will ask again.";
    fw_windows:
        "Reglas de Windows",
        "Windows rules";
    fw_windows_help:
        "Lo que Windows necesita para funcionar en una red.",
        "What Windows needs to work on a network.";
    own_rules:
        "Mis reglas",
        "My rules";
    own_rules_help:
        "Se miran en orden y decide la primera que encaje, por encima de lo decidido para el programa, su cuota y su horario.",
        "They are looked at in order and the first one that fits decides, over what was decided for the program, its quota and its hours.";
    own_new:
        "Nueva regla…",
        "New rule…";
    own_new_title:
        "Nueva regla",
        "New rule";
    own_edit_title:
        "Cambiar la regla",
        "Change the rule";
    own_edit:
        "Cambiar",
        "Change";
    own_remove:
        "Quitar",
        "Remove";
    own_up:
        "Subir",
        "Move up";
    own_down:
        "Bajar",
        "Move down";
    own_idle:
        "Ahora no actúa: está fuera de su horario o aún no se ha visto lo que nombra.",
        "It does nothing now: it is out of its hours, or what it names has not been seen yet.";
    own_help:
        "Lo que dejes vacío no cuenta. Separa con comas; * vale por cualquier texto. Un sitio se reconoce por sus direcciones ya vistas: la primera conexión puede escaparse, y afecta a los sitios que las compartan.",
        "What you leave empty does not count. Separate with commas; * stands for any text. A site is known by its addresses already seen: the first connection may slip through, and sites that share them are affected too.";
    own_name:
        "Nombre",
        "Name";
    own_name_hint:
        "Opcional",
        "Optional";
    own_example:
        "p. ej.",
        "e.g.";
    own_action:
        "Qué hace",
        "What it does";
    own_programs:
        "Programas",
        "Programs";
    own_programs_hint:
        "chrome.exe, C:\\Juegos\\*",
        "chrome.exe, C:\\Games\\*";
    own_remote:
        "Destinos",
        "Destinations";
    own_remote_ports:
        "Puertos remotos",
        "Remote ports";
    own_local_ports:
        "Puertos de este equipo",
        "Ports of this computer";
    own_through:
        "Adaptador o IP propia",
        "Adapter or own IP";
    own_users:
        "Cuentas de Windows",
        "Windows accounts";
    own_zone:
        "Zona",
        "Zone";
    own_any_zone:
        "Cualquiera",
        "Any";
    own_way:
        "Quién la inicia",
        "Who starts it";
    own_both_ways:
        "Da igual",
        "Either";
    own_out:
        "Este equipo",
        "This computer";
    own_in:
        "El otro",
        "The other one";
    own_proto:
        "Protocolo",
        "Protocol";
    own_any_proto:
        "Todos",
        "All";
    own_when:
        "Cuándo",
        "When";
    own_timed:
        "Solo a ciertas horas",
        "Only at certain hours";
    own_port:
        "puerto",
        "port";
    own_local_port:
        "puerto propio",
        "own port";
    own_by:
        "por",
        "through";
    own_user:
        "cuenta",
        "account";
    own_empty:
        "Escribe a qué se aplica: tal como está, afectaría a todo.",
        "Say what it applies to: as it is, it would affect everything.";
    own_bad_remote:
        "«{text}» no es una dirección, un rango ni un sitio.",
        "“{text}” is not an address, a range or a site.";
    own_bad_port:
        "«{text}» no es un puerto ni un rango de puertos.",
        "“{text}” is not a port or a range of ports.";
    own_bad_hours:
        "Revisa las horas y elige al menos un día.",
        "Check the times and choose at least one day.";
    own_bad_user:
        "Windows no conoce la cuenta «{text}».",
        "Windows does not know the account “{text}”.";
    own_machine:
        "Lo que se queda dentro del equipo no se toca.",
        "What stays inside the computer is not touched.";
    menu_cut:
        "Cerrar la conexión…",
        "Close the connection…";
    menu_end:
        "Terminar el proceso…",
        "End the process…";
    end_title:
        "¿Terminar este proceso?",
        "End this process?";
    end_help:
        "Se cerrará {name} (PID {pid}) de golpe y se perderá lo que no haya guardado. No se puede deshacer. Algunos programas vuelven a abrirse solos.",
        "{name} (PID {pid}) will be closed at once and whatever it has not saved will be lost. It cannot be undone. Some programs open again by themselves.";
    end_services:
        "También se pararán estos servicios de Windows: {services}.",
        "These Windows services will stop too: {services}.";
    end_yes:
        "Terminar el proceso",
        "End the process";
    end_done:
        "Terminado {name} (PID {pid})",
        "{name} (PID {pid}) has been ended";
    end_gone:
        "Ese proceso ya había terminado",
        "That process was already over";
    end_needed:
        "No se ha terminado {name}: sin él, Windows se pararía o cerraría tu sesión",
        "{name} has not been ended: without it, Windows would stop or close your session";
    end_own:
        "Ackwatch no se termina a sí mismo. Usa «Salir» o, si es su servicio, desactívalo en Ajustes",
        "Ackwatch does not end itself. Use “Exit” or, if it is its service, turn it off in Settings";
    end_admin:
        "Windows no deja terminar {name}. Prueba después de reiniciar Ackwatch como administrador, en Ajustes",
        "Windows does not let {name} be ended. Try after restarting Ackwatch as administrator, in Settings";
    end_denied:
        "Windows no deja terminar {name} ni siquiera como administrador: está protegido o es de un servicio",
        "Windows does not let {name} be ended, not even as administrator: it is protected or belongs to a service";
    end_failed:
        "No se ha podido terminar {name}: {why}",
        "{name} could not be ended: {why}";
    cut_admin:
        "Para cerrar conexiones hay que abrir Ackwatch como administrador",
        "To close connections, open Ackwatch as administrator";
    cut_unable:
        "Windows solo deja cerrar conexiones TCP por IPv4",
        "Windows only lets TCP connections over IPv4 be closed";
    cut_title:
        "¿Cerrar esta conexión?",
        "Close this connection?";
    cut_help:
        "Se cortará lo que {name} tenga a medias con {with}. El programa puede volver a conectarse enseguida: para impedirlo, bloquéalo en el cortafuegos.",
        "Whatever {name} is in the middle of with {with} will be cut. The program may connect again right away: to prevent it, block it in the firewall.";
    cut_yes:
        "Cerrar la conexión",
        "Close the connection";
    cut_done:
        "Cerrada la conexión de {name} con {with}",
        "The connection of {name} with {with} is closed";
    cut_gone:
        "Esa conexión ya no estaba abierta",
        "That connection was no longer open";
    cut_failed:
        "No se ha podido cerrar la conexión: {why}",
        "The connection could not be closed: {why}";
    menu_rule:
        "Crear una regla…",
        "Write a rule…";
    fw_need_admin:
        "Para cambiar el cortafuegos hacen falta permisos de administrador.",
        "Changing the firewall needs administrator permissions.";
    fw_simplewall:
        "simplewall también está activo: cada programa necesita permiso en los dos.",
        "simplewall is also active: each program needs permission in both.";
    import:
        "Importar de simplewall…",
        "Import from simplewall…";
    import_help:
        "Trae lo que permitiste y bloqueaste en simplewall. Lo que ya has decidido aquí no cambia, y en simplewall no se toca nada.",
        "Brings what you allowed and blocked in simplewall. What you have already decided here does not change, and nothing is touched in simplewall.";
    import_title:
        "¿Traer lo que decidiste en simplewall?",
        "Bring what you decided in simplewall?";
    import_allow:
        "Programas permitidos: {count}",
        "Allowed programs: {count}";
    import_block:
        "Programas bloqueados: {count}",
        "Blocked programs: {count}";
    import_gone:
        "Se dejan fuera los que ya no existen: {count}",
        "Left out, because they no longer exist: {count}";
    import_undecided:
        "Se dejan fuera los que no tenían respuesta, que preguntarán: {count}",
        "Left out, because they had no answer and will ask: {count}";
    import_others:
        "Se dejan fuera servicios y aplicaciones de la Tienda: {count}",
        "Left out, services and Store apps: {count}";
    import_rules:
        "No se traen las reglas que escribiste allí: {count}",
        "The rules you wrote there are not brought: {count}";
    import_check:
        "Lo que ya has decidido aquí no cambia. Repasa la lista después: cualquier programa de tu cuenta puede escribir en ese archivo.",
        "What you have already decided here does not change. Go through the list afterwards: any program of your account can write in that file.";
    import_yes:
        "Importar",
        "Import";
    import_done:
        "Lo de simplewall ya está en la lista",
        "What simplewall had is now in the list";
    import_unreadable:
        "No se entiende ese archivo. Tiene que ser el profile.xml de simplewall, guardado como texto y sin cifrar.",
        "That file is not understood. It has to be the profile.xml of simplewall, saved as text and not encrypted.";
    fw_failed:
        "No se pudo cambiar el cortafuegos: {why}",
        "The firewall could not be changed: {why}";
    fw_damaged:
        "No se pudieron leer las decisiones guardadas. Se han apartado y se empieza de cero.",
        "The saved decisions could not be read. They were set aside and you start from scratch.";
    fw_filters:
        "No se pudieron poner al día los filtros de Windows. Siguen los anteriores.",
        "The Windows filters could not be updated. The previous ones remain.";
    fw_watch:
        "Se bloquea, pero Windows no avisa de qué: no podremos preguntarte.",
        "Blocking works, but Windows does not tell what: we cannot ask you.";
    fw_autostart:
        "No se pudo preparar el arranque con Windows. Se seguirá bloqueando, pero solo te preguntará con Ackwatch abierta.",
        "Could not set up starting with Windows. Blocking continues, but it only asks while Ackwatch is open.";
    fw_nobody:
        "Aquí saldrá cada programa que intente conectarse con el cortafuegos activado.",
        "Every program that tries to connect with the firewall on will show here.";
    fw_wants_out:
        "{name} quiere conectarse",
        "{name} wants to connect";
    fw_wants_in:
        "Alguien quiere conectarse a {name}",
        "Someone wants to connect to {name}";
    fw_outbound:
        "saliente",
        "outbound";
    fw_inbound:
        "entrante",
        "inbound";
    fw_held:
        "Bloqueado hasta que respondas",
        "Blocked until you answer";
    fw_broken:
        "La firma de su archivo no es válida: puede estar cambiado",
        "The signature of its file is not valid: it may be altered";
    fw_moved:
        "Se llama como otro programa que ya conocías",
        "It is called like another program you already knew";
    fw_later:
        "Más tarde",
        "Later";
    fw_notice_failed:
        "No se pudo aplicar",
        "Could not be applied";
    fw_more:
        "{count} más esperan",
        "{count} more waiting";
    rule_dns:
        "Nombres de Internet (DNS)",
        "Internet names (DNS)";
    rule_dhcp:
        "Dirección de red (DHCP)",
        "Network address (DHCP)";
    rule_igmp:
        "Grupos de difusión (IGMP)",
        "Multicast groups (IGMP)";
    rule_llmnr:
        "Nombres en la red local (LLMNR)",
        "Local network names (LLMNR)";
    rule_mdns:
        "Nombres en la red local (mDNS)",
        "Local network names (mDNS)";
    rule_netbios:
        "Nombres y carpetas antiguos (NetBIOS)",
        "Old names and folders (NetBIOS)";
    rule_ntp:
        "Hora (NTP)",
        "Time (NTP)";
    rule_ssdp:
        "Encontrar aparatos (SSDP)",
        "Finding devices (SSDP)";
    rule_upnp:
        "Usar aparatos de la red (UPnP)",
        "Using network devices (UPnP)";
    rule_ws_discovery:
        "Encontrar equipos e impresoras (WS-Discovery)",
        "Finding computers and printers (WS-Discovery)";
    rule_ncsi:
        "Indicador de conexión a Internet",
        "Internet connection indicator";
    rule_certificates:
        "Comprobar certificados",
        "Checking certificates";
    rule_lsass:
        "Iniciar sesión en redes de empresa (lsass)",
        "Signing in to work networks (lsass)";
    rule_kms:
        "Activación de Windows en empresas (KMS)",
        "Windows activation at work (KMS)";
    rule_windows_update:
        "Windows Update",
        "Windows Update";
    rule_microsoft_account:
        "Cuenta de Microsoft",
        "Microsoft account";
    rule_printers:
        "Impresoras de red",
        "Network printers";
    rule_rdp:
        "Escritorio remoto hacia este equipo",
        "Remote desktop to this computer";
    rule_smb:
        "Carpetas compartidas (SMB)",
        "Shared folders (SMB)";
    rule_snmp:
        "Supervisión de red (SNMP)",
        "Network monitoring (SNMP)";
    rule_ipsec:
        "VPN de Windows (IPsec, L2TP, IKEv2)",
        "Windows VPN (IPsec, L2TP, IKEv2)";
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
    no_field:
        "Esta tabla no tiene ese dato: «{what}»",
        "This table does not have that: “{what}”";
    bad_value:
        "No se entiende «{what}». Se escribe así: pid:1234, puerto:8000-9000, ip:10.0.0.0/8",
        "“{what}” is not understood. It is written like this: pid:1234, port:8000-9000, ip:10.0.0.0/8";
    listed:
        "Redes con mala fama",
        "Networks with a bad reputation";
    listed_mark:
        "mala fama",
        "bad reputation";
    listed_mark_help:
        "Su red está en la lista DROP de Spamhaus: redes en manos de delincuentes, según quienes la hacen. Está marcada, no bloqueada.",
        "Its network is on the DROP list by Spamhaus: networks run by criminals, according to those who make it. It is marked, not blocked.";
    listed_keep:
        "Marcarlas y avisar de ellas",
        "Mark them and tell about them";
    listed_help:
        "Descarga una lista pequeña de spamhaus.org una vez al día, hasta que lo apagues. No bloquea nada, y no estar en ella no significa ser de fiar.",
        "It downloads a small list from spamhaus.org once a day, until you turn it off. It blocks nothing, and not being on it does not mean being safe.";
    listed_local:
        "Las direcciones se comparan en este equipo: ninguna sale de él.",
        "The addresses are compared on this computer: none of them leaves it.";
    listed_protected:
        "La activó Ackwatch como administrador. Para apagarla, ábrelo como administrador.",
        "Ackwatch turned it on as administrator. To turn it off, open it as administrator.";
    listed_since:
        "Lista de hace {age}",
        "List from {age} ago";
    listed_network:
        "red {network}",
        "network {network}";
    listed_notice:
        "Esa red tiene mala fama (Spamhaus)",
        "That network has a bad reputation (Spamhaus)";
    search_help:
        "Busca en todo o, con dos puntos, en un solo dato:\npid:1234\npuerto:443 o puerto:8000-9000\nip:10.0.0.0/8\nprograma:chrome\nsitio:ejemplo.com\npaís:Alemania\ndueño:\"Google LLC\"\naviso:repetido (en Paquetes)\nlista:sí (redes con mala fama)\n\nCon un guion delante se quita: -programa:chrome",
        "It looks everywhere or, with a colon, in one thing only:\npid:1234\nport:443 or port:8000-9000\nip:10.0.0.0/8\nprogram:chrome\nsite:example.com\ncountry:Germany\nowner:\"Google LLC\"\nissue:repeated (in Packets)\nlist:yes (networks with a bad reputation)\n\nWith a dash in front it is left out: -program:chrome";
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
        "Visible desde la red",
        "Visible from the network";
    exposure_exposed_help:
        "Una regla del Firewall de Windows lo deja pasar. Otro cortafuegos podría bloquearlo: eso no se mira.",
        "A rule of Windows Firewall lets it through. Another firewall could block it: that is not checked.";
    exposure_off_help:
        "El Firewall de Windows está apagado y no bloquea nada. Otro cortafuegos podría bloquearlo: eso no se mira.",
        "Windows Firewall is off and blocks nothing. Another firewall could block it: that is not checked.";
    exposure_some:
        "Solo desde algunas direcciones",
        "From some addresses only";
    exposure_some_help:
        "El Firewall de Windows solo deja pasar a algunas direcciones: casi siempre, las de tu red local.",
        "Windows Firewall lets only some addresses through: almost always, those of your local network.";
    exposure_unknown:
        "Visible, quizá bloqueado",
        "Visible, perhaps blocked";
    exposure_unknown_help:
        "Escucha en la red, pero no se sabe si el Firewall de Windows lo bloquea: sus reglas no lo dicen con claridad, o hace falta abrir Ackwatch como administrador para saber qué programa es.",
        "Listens on the network, but there is no telling whether Windows Firewall blocks it: its rules do not say so clearly, or Ackwatch has to be opened as administrator to know which program it is.";
    exposure_blocked:
        "Bloqueado por Windows",
        "Blocked by Windows";
    exposure_blocked_help:
        "Escucha en la red, pero el Firewall de Windows no deja llegar a nadie: ninguna regla lo permite, o una lo prohíbe.",
        "Listens on the network, but Windows Firewall lets nobody reach it: no rule allows it, or one forbids it.";
    scope_tunnel:
        "VPN",
        "VPN";
    scope_tunnel_help:
        "Pasa por el túnel de la VPN",
        "Goes through the VPN tunnel";
    scope_carrier:
        "Lleva la VPN",
        "Carries the VPN";
    scope_carrier_help:
        "Es la conexión de la propia VPN: por ella sale, cifrado, lo que los demás programas mandan por el túnel",
        "The VPN's own connection: what the other programs send through the tunnel leaves by it, encrypted";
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
        "Cada dato pasa dos veces: por su programa y por la VPN. Se cuenta en su programa y no otra vez en la VPN.",
        "Data passes twice: through its program and through the VPN. It is counted in its program and not again in the VPN.";
    lost_events:
        "{count} eventos perdidos",
        "{count} events lost";
    lost_events_help:
        "Windows no pudo entregarlos todos: los volúmenes pueden quedarse cortos.",
        "Windows could not deliver them all: volumes may fall short.";
    usage_damaged:
        "El consumo guardado estaba dañado y se empieza de cero. Revisa las cuotas, los programas que no se cuentan y si se guarda el historial.",
        "The saved usage was damaged and starts from scratch. Check the quotas, the programs that are not counted and whether the history is kept.";
    basic_not_elevated:
        "Sin permisos de administrador no se puede medir cuánto baja y sube cada programa.",
        "Without administrator rights, Ackwatch cannot measure how much each program downloads and uploads.";
    basic_already_running:
        "Otro Ackwatch está midiendo el tráfico, quizá el de otra cuenta. Cuando se cierre, se medirá aquí.",
        "Another Ackwatch is measuring traffic, maybe the one of another account. Once it closes, this one will measure.";
    basic_etw_failed:
        "Windows no ha permitido medir el tráfico. Reinicia el equipo si continúa.",
        "Windows did not allow traffic to be measured. Restart the computer if this continues.";
    relaunch:
        "Reiniciar como administrador",
        "Restart as administrator";
    service_keep:
        "Seguir contando con la ventana cerrada",
        "Keep counting with the window closed";
    service_help:
        "Instala un servicio de Windows que cuenta, guarda el historial y mantiene las cuotas desde que se enciende el equipo.",
        "Installs a Windows service that counts, keeps the history and applies the quotas from the moment the computer starts.";
    service_on:
        "Servicio activo",
        "Service on";
    service_silent:
        "El servicio de Ackwatch no responde. Se vuelve a intentar solo; mientras, esto es lo último que se supo.",
        "The Ackwatch service does not answer. It is tried again by itself; meanwhile, this is the last that was known.";
    service_start:
        "Iniciarlo de nuevo",
        "Start it again";
    service_other:
        "El servicio instalado es de otra versión de Ackwatch y no se puede usar desde esta ventana.",
        "The installed service is of another version of Ackwatch and cannot be used from this window.";
    service_update:
        "Actualizar el servicio",
        "Update the service";
    service_history:
        "Para ver el historial hacen falta permisos de administrador.",
        "Seeing the history needs administrator permissions.";
    service_moving:
        "Cambiando el servicio de Windows…",
        "Changing the Windows service…";
    service_done:
        "El servicio sigue contando aunque cierres la ventana",
        "The service goes on counting even if you close the window";
    service_removed:
        "El servicio se ha quitado. Lo que contó sigue ahí",
        "The service has been removed. What it counted is still there";
    service_failed:
        "No se ha podido cambiar el servicio: {why}",
        "The service could not be changed: {why}";
    overlay:
        "Velocidad en pantalla",
        "On-screen speed";
    overlay_help:
        "Una ventana pequeña, siempre a la vista, con la velocidad y la aplicación que más consume. Los clics la atraviesan.",
        "A small, always visible window with the speed and the most demanding application. Clicks go through it.";
    overlay_edit:
        "Editar la velocidad en pantalla…",
        "Edit the on-screen speed…";
    overlay_edit_short:
        "Editar…",
        "Edit…";
    sounds:
        "Sonidos de los avisos",
        "Sounds of the notices";
    sounds_edit:
        "Elegir los sonidos de los avisos…",
        "Choose the sounds of the notices…";
    sounds_edit_short:
        "Elegir…",
        "Choose…";
    sounds_help:
        "Con un juego o un vídeo a pantalla completa no suena ninguno, porque el aviso tampoco sale.",
        "With a game or a video in full screen none is heard, because the notice does not appear either.";
    sound_connect:
        "Un programa quiere conectarse",
        "A program wants to connect";
    sound_quota:
        "Cuota agotada",
        "Quota used up";
    sound_alert:
        "Alerta",
        "Alert";
    sound_hear:
        "Escuchar",
        "Listen";
    sound_silence:
        "Silencio",
        "Silence";
    sound_windows:
        "El de Windows",
        "The one of Windows";
    sound_notice:
        "Aviso",
        "Notice";
    sound_ding:
        "Campanilla",
        "Bell";
    sound_chimes:
        "Campanas",
        "Chimes";
    sound_chord:
        "Acorde",
        "Chord";
    sound_alarm:
        "Alarma",
        "Alarm";
    overlay_shows:
        "Qué muestra",
        "What it shows";
    overlay_down:
        "Bajada",
        "Download";
    overlay_up:
        "Subida",
        "Upload";
    overlay_top:
        "Programa que más usa",
        "Program using the most";
    overlay_one:
        "Al menos una cosa tiene que verse",
        "At least one thing has to show";
    overlay_size:
        "Tamaño",
        "Size";
    overlay_small:
        "Pequeño",
        "Small";
    overlay_normal:
        "Normal",
        "Normal";
    overlay_large:
        "Grande",
        "Large";
    overlay_back:
        "Fondo",
        "Background";
    overlay_opacity:
        "Opacidad del fondo",
        "Background opacity";
    overlay_place:
        "Sitio",
        "Place";
    overlay_drag:
        "O arrástrala con el ratón a donde quieras, también a otra pantalla. Al cerrar esto, los clics vuelven a atravesarla.",
        "Or drag it with the mouse wherever you want, also to another screen. When this closes, clicks go through it again.";
    overlay_reset:
        "Restablecer",
        "Reset";
    open:
        "Abrir Ackwatch",
        "Open Ackwatch";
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
    network:
        "Red",
        "Network";
    host_guess_help:
        "Un nombre que Windows recuerda para esta dirección. Varios sitios pueden compartirla: puede que este programa pidiera otro.",
        "A name Windows remembers for this address. Several sites can share it: this program may have asked for another.";
    list_network:
        "Los que usan la red",
        "Using the network";
    list_network_help:
        "Con conexiones, puertos o tráfico",
        "With connections, ports or traffic";
    list_all:
        "Todos",
        "All";
    list_tree:
        "Árbol",
        "Tree";
    list_tree_help:
        "Todos, cada uno debajo del que lo abrió",
        "All of them, each under the one that started it";
    reach_internet:
        "Internet",
        "Internet";
    reach_lan:
        "Red local",
        "Local network";
    reach_machine:
        "Este equipo",
        "This computer";
    reach_all:
        "Todas",
        "All";
    no_match_reach:
        "Nada coincide con «{filter}» aquí. Prueba en «Todas».",
        "Nothing matches “{filter}” here. Try “All”.";
    tcp_listening:
        "Escuchando",
        "Listening";
    tcp_opening:
        "Abriéndose",
        "Opening";
    tcp_open:
        "Abierta",
        "Open";
    tcp_closing:
        "Cerrándose",
        "Closing";
    tcp_left:
        "La cerró el otro lado",
        "Other side closed";
    tcp_closed:
        "Cerrada",
        "Closed";
    search_clear:
        "Borrar la búsqueda",
        "Clear the search";
    settings:
        "Ajustes",
        "Settings";
    menu_details:
        "Ver detalles",
        "See details";
    menu_connections:
        "Ver sus conexiones",
        "See its connections";
    menu_packets:
        "Ver sus paquetes",
        "See its packets";
    menu_folder:
        "Abrir su carpeta",
        "Open its folder";
    install:
        "Instalar Ackwatch en este equipo…",
        "Install Ackwatch on this computer…";
    install_title:
        "Instalar Ackwatch en este equipo",
        "Install Ackwatch on this computer";
    install_help:
        "Se copia a Archivos de programa y aparece en el menú Inicio. Windows pedirá permiso. Tus reglas, ajustes, consumo e historial se conservan, y después puedes borrar el archivo que descargaste.",
        "It is copied to Program Files and appears in the Start menu. Windows will ask for permission. Your rules, settings, usage and history are kept, and afterwards you can delete the file you downloaded.";
    install_desktop:
        "Acceso directo en el escritorio",
        "Shortcut on the desktop";
    install_yes:
        "Instalar",
        "Install";
    install_no:
        "Usarlo sin instalar",
        "Use it without installing";
    install_newer:
        "Está instalado Ackwatch {old}, y este es el {new}. ¿Actualizar el instalado?\n\nCon No se abre el que está instalado.",
        "Ackwatch {old} is installed, and this is {new}. Update the installed one?\n\nNo opens the one that is installed.";
    install_failed:
        "No se ha podido instalar Ackwatch: {why}",
        "Ackwatch could not be installed: {why}";
    install_open:
        "sigue abierto. Ciérralo con Salir, en el icono junto al reloj, y vuelve a intentarlo.",
        "it is still open. Close it with Exit, from the icon next to the clock, and try again.";
    opens:
        "Abrirlo al encender el equipo",
        "Open it when the computer starts";
    opens_firewall:
        "Con el cortafuegos activado se abre siempre, para poder preguntarte por los programas nuevos.",
        "With the firewall on it always opens, to be able to ask you about new programs.";
    opens_failed:
        "No se ha podido cambiar si se abre al encender el equipo: {why}",
        "Whether it opens when the computer starts could not be changed: {why}";
    remove:
        "Quitar Ackwatch de este equipo…",
        "Remove Ackwatch from this computer…";
    remove_title:
        "Quitar Ackwatch de este equipo",
        "Remove Ackwatch from this computer";
    remove_help:
        "Se quitará:\n• El cortafuegos: lo que ahora bloquea podrá conectarse\n• El servicio y la apertura al iniciar Windows\n• La copia de Archivos de programa y sus accesos directos",
        "This will be removed:\n• The firewall: what it blocks now will be able to connect\n• The service, and opening when Windows starts\n• The copy in Program Files and its shortcuts";
    remove_data:
        "Borrar también mis reglas, ajustes, consumo e historial",
        "Also delete my rules, settings, usage and history";
    remove_data_help:
        "No se puede deshacer. Sin marcarla, siguen ahí por si vuelves.",
        "This cannot be undone. If not ticked, they stay in case you come back.";
    remove_yes:
        "Quitar",
        "Remove";
    remove_done:
        "Ackwatch ya no está puesto en este equipo.",
        "Ackwatch is no longer set up on this computer.";
    remove_kept:
        "Tus reglas, ajustes, consumo e historial siguen guardados.",
        "Your rules, settings, usage and history are still saved.";
    remove_restart:
        "Su copia de Archivos de programa estaba abierta: Windows la borrará al reiniciar.",
        "Its copy in Program Files was open: Windows will delete it when it restarts.";
    remove_program:
        "Falta este programa, que no puede borrarse a sí mismo. Bórralo tú:\n{path}",
        "This program is left, which cannot delete itself. Delete it yourself:\n{path}";
    remove_failed:
        "No se ha podido quitar todo: {why}\n\nAbre Ackwatch como administrador y vuelve a intentarlo.",
        "Not everything could be removed: {why}\n\nOpen Ackwatch as administrator and try again.";
    crashed:
        "Ackwatch no se puede abrir o ha tenido que cerrarse.\n\n{why}\n\nSi lo habías activado, el cortafuegos sigue puesto.",
        "Ackwatch cannot be opened or had to close.\n\n{why}\n\nIf you had turned it on, the firewall is still in place.";
    menu_folder_failed:
        "No se pudo abrir la carpeta",
        "The folder could not be opened";
    menu_copy:
        "Copiar",
        "Copy";
    menu_check:
        "Ver en VirusTotal",
        "Look up in VirusTotal";
    menu_owner:
        "Ver de quién es",
        "See whose it is";
    menu_site_help:
        "Abre esa página en el navegador. Esta dirección sale del equipo.",
        "Opens that page in the browser. This address leaves the computer.";
    country:
        "País",
        "Country";
    owner:
        "Dueño",
        "Owner";
    places:
        "País y dueño de cada dirección",
        "Country and owner of each address";
    places_none:
        "Falta la lista de direcciones",
        "The list of addresses is missing";
    places_month:
        "Lista de {month}",
        "List of {month}";
    places_get:
        "Descargar la lista (12 MB)",
        "Download the list (12 MB)";
    places_update:
        "Actualizar la lista",
        "Update the list";
    places_busy:
        "Descargando…",
        "Downloading…";
    places_help:
        "Se descarga de db-ip.com, solo cuando lo pides. Las direcciones se buscan en este equipo: ninguna sale de él. El país es aproximado.",
        "It is downloaded from db-ip.com, only when you ask. The addresses are looked up on this computer: none of them leaves it. The country is approximate.";
    places_done:
        "Tienes la última lista de direcciones, la de {month}",
        "You have the latest list of addresses, that of {month}";
    places_problem:
        "No se pudo: {why}",
        "It failed: {why}";
    places_failed:
        "No se pudo preparar la lista de direcciones ({why}). Comprueba la conexión y que tu cortafuegos deje salir a Ackwatch.",
        "The list of addresses could not be prepared ({why}). Check the connection, and that your firewall lets Ackwatch out.";
    updates_ask:
        "¿Buscar cada día si hay una versión nueva de Ackwatch? Se mira en github.com, y no se instala nada sin que lo pidas.",
        "Look every day for a new version of Ackwatch? It asks github.com, and nothing is installed unless you ask.";
    updates_yes:
        "Sí, buscar",
        "Yes, look";
    updates_no:
        "No buscar",
        "Do not look";
    updates_keep:
        "Buscar versiones nuevas",
        "Look for new versions";
    updates_now:
        "Buscar ahora",
        "Look now";
    updates_help:
        "Tienes la {version}. Se mira en github.com una vez al día.",
        "You have {version}. It asks github.com once a day.";
    update_newest:
        "Tienes la última versión, la {version}",
        "You have the latest version, {version}";
    update_look_failed:
        "No se pudo saber si hay una versión nueva ({why}). Comprueba la conexión y que tu cortafuegos deje salir a Ackwatch.",
        "It could not be known whether there is a new version ({why}). Check the connection, and that your firewall lets Ackwatch out.";
    update_found:
        "Hay una versión nueva de Ackwatch, la {version}.",
        "There is a new version of Ackwatch, {version}.";
    update_get:
        "Actualizar",
        "Update";
    update_news:
        "Novedades",
        "What is new";
    update_later:
        "Ahora no",
        "Not now";
    update_busy:
        "Descargando la {version}. Ackwatch se reiniciará solo…",
        "Downloading {version}. Ackwatch will restart by itself…";
    update_ready:
        "La {version} ya está puesta. Se usará al reiniciar Ackwatch.",
        "Version {version} is in place. It will be used once Ackwatch restarts.";
    update_reopen:
        "Reiniciar ahora",
        "Restart now";
    update_failed:
        "No se ha actualizado ({why}). Sigues con la versión que tenías.",
        "It was not updated ({why}). You still have the version you had.";
    update_unsigned:
        "No se ha actualizado: lo que hay en GitHub no lleva la firma de Ackwatch. Sigues con la versión que tenías; no descargues esa a mano.",
        "It was not updated: what is in GitHub is not signed by Ackwatch. You still have the version you had; do not download that one by hand.";
    update_denied:
        "No se ha actualizado: Windows no deja cambiar el programa en su carpeta. Reinicia Ackwatch como administrador y vuelve a intentarlo.",
        "It was not updated: Windows does not let the program be changed in its folder. Restart Ackwatch as administrator and try again.";
    menu_block:
        "Bloquear en el cortafuegos",
        "Block in the firewall";
    menu_block_some:
        "Bloquear los {count} en el cortafuegos",
        "Block all {count} in the firewall";
    menu_allowed:
        "{name} queda permitido en el cortafuegos",
        "{name} is now allowed in the firewall";
    menu_allowed_some:
        "{count} programas quedan permitidos en el cortafuegos",
        "{count} programs are now allowed in the firewall";
    info:
        "Información",
        "Information";
    info_none:
        "Elige un programa de la lista para ver sus datos, sus reglas y sus herramientas.",
        "Choose a program from the list to see its data, its rules and its tools.";
    machine_way:
        "Sale a Internet por",
        "Way out to the Internet";
    machine_exposed:
        "Visibles desde la red",
        "Visible from the network";
    machine_port:
        "1 puerto",
        "1 port";
    machine_ports:
        "{count} puertos",
        "{count} ports";
    machine_on:
        "Encendido",
        "On";
    machine_off:
        "Apagado",
        "Off";
    machine_closed:
        "Con la ventana cerrada",
        "With the window closed";
    machine_counts:
        "Sigue contando",
        "Keeps counting";
    machine_stops:
        "No cuenta",
        "Does not count";
    panel:
        "Panel",
        "Panel";
    panel_help:
        "Muestra u oculta el panel de la derecha",
        "Shows or hides the panel on the right";
    more:
        "Más…",
        "More…";
    rows_of:
        "{rows} de {all}",
        "{rows} of {all}";
    rows:
        "{rows} filas",
        "{rows} rows";
    quota_choose:
        "Elige una aplicación de la lista",
        "Choose an application from the list";
    traffic:
        "Tráfico: {name}",
        "Traffic: {name}";
    rules:
        "Reglas",
        "Rules";
    rule_none:
        "Sin decidir",
        "Not decided";
    tools:
        "Herramientas",
        "Tools";
    menu_block_off:
        "Para bloquear, activa antes el cortafuegos en su pestaña",
        "To block, turn the firewall on first, in its tab";
    menu_blocked:
        "{name} queda bloqueado en el cortafuegos",
        "{name} is now blocked in the firewall";
    menu_blocked_some:
        "{count} programas quedan bloqueados en el cortafuegos",
        "{count} programs are now blocked in the firewall";
    vital_title:
        "¿Bloquear {name}?",
        "Block {name}?";
    vital_title_some:
        "¿Bloquear los {count} programas?",
        "Block all {count} programs?";
    vital_help:
        "Es parte de Windows: {names}. Sin red pueden fallar cosas como las actualizaciones, iniciar sesión con tu cuenta o las carpetas compartidas. Se deshace en la pestaña Cortafuegos.",
        "Part of Windows: {names}. Without the network, things like updates, signing in with your account or shared folders may fail. It is undone in the Firewall tab.";
    minute_label:
        "Bajada y subida del último minuto. Máximo: {max}",
        "Down and up over the last minute. Peak: {max}";
    usage:
        "Consumo",
        "Usage";
    today:
        "Hoy",
        "Today";
    month:
        "Últimos 30 días",
        "Last 30 days";
    month_down:
        "Recibido (30 días)",
        "Received (30 days)";
    month_up:
        "Enviado (30 días)",
        "Sent (30 days)";
    quota:
        "Cuota",
        "Quota";
    quota_used:
        "{used} de {limit}",
        "{used} of {limit}";
    quota_day:
        "hoy",
        "today";
    quota_month:
        "30 días",
        "30 days";
    quota_out:
        "agotada",
        "used up";
    quota_out_tells:
        "Ha llegado a su cuota. Solo se avisa: no se bloquea.",
        "It has reached its quota. It only tells: it is not blocked.";
    quota_out_blocks:
        "Ha llegado a su cuota. Mientras el cortafuegos esté activado, queda bloqueado.",
        "It has reached its quota. While the firewall is on, it stays blocked.";
    quota_menu:
        "Cuota…",
        "Quota…";
    quota_hint:
        "Avisa, y si quieres bloquea, cuando una aplicación llega a un tope.",
        "Tells you, and blocks if you want, when an application reaches a limit.";
    quota_admin:
        "Para poner cuotas hacen falta permisos de administrador.",
        "Setting quotas needs administrator permissions.";
    quota_title:
        "Cuota de {name}",
        "Quota for {name}";
    quota_amount:
        "Cantidad",
        "Amount";
    quota_per_day:
        "Al día",
        "Per day";
    quota_per_month:
        "En los últimos 30 días",
        "In the last 30 days";
    quota_block:
        "Bloquear al llegar",
        "Block on reaching it";
    quota_only_tells:
        "Cuenta lo recibido más lo enviado. Al llegar, solo te avisa.",
        "It counts received plus sent. On reaching it, it only tells you.";
    quota_block_on:
        "Al llegar, el cortafuegos lo bloquea hasta que vuelva a haber margen. Lo que hayas decidido sobre el programa no cambia.",
        "On reaching it, the firewall blocks it until there is room again. What you decided about the program does not change.";
    quota_block_off:
        "El cortafuegos está desactivado: mientras siga así, solo te avisará.",
        "The firewall is off: while it stays off, it only tells you.";
    quota_service:
        "Es un servicio de Windows: comparte programa con los demás y no se puede bloquear solo. Al llegar, te avisa.",
        "It is a Windows service: it shares its program with the others and cannot be blocked alone. On reaching it, it tells you.";
    quota_save:
        "Guardar",
        "Save";
    quota_remove:
        "Quitar la cuota",
        "Remove the quota";
    quota_saved:
        "Cuota de {name}: {limit}",
        "Quota for {name}: {limit}";
    quota_removed:
        "{name} ya no tiene cuota",
        "{name} no longer has a quota";
    quota_failed:
        "No se pudo cambiar la cuota: {why}",
        "The quota could not be changed: {why}";
    quota_reached:
        "{name} ha llegado a su cuota",
        "{name} has reached its quota";
    quota_cut_day:
        "Queda bloqueado hasta mañana. Puedes cambiarlo en Consumo.",
        "It stays blocked until tomorrow. You can change it in Usage.";
    quota_cut_month:
        "Queda bloqueado hasta que vuelva a haber margen. Puedes cambiarlo en Consumo.",
        "It stays blocked until there is room again. You can change it in Usage.";
    quota_not_cut:
        "No se ha bloqueado: el cortafuegos está desactivado.",
        "It was not blocked: the firewall is off.";
    quota_told:
        "Es solo un aviso: sigue conectado.",
        "This is only a notice: it stays connected.";
    quota_ok:
        "Entendido",
        "Got it";
    ignore:
        "No contar",
        "Do not count";
    ignore_undo:
        "Volver a contar",
        "Count it again";
    ignore_help:
        "Para una VPN que salga con lo que gastan los demás. Tampoco saldrá como la que más consume.",
        "For a VPN that shows what the others use as its own. It will not show as the top one either.";
    ignored:
        "no se cuenta",
        "not counted";
    ignore_done:
        "{name} ya no se cuenta",
        "{name} is no longer counted";
    ignore_undone:
        "{name} vuelve a contarse desde ahora",
        "{name} is counted again from now on";
    ignore_failed:
        "No se pudo cambiar: {why}",
        "It could not be changed: {why}";
    alerts:
        "Alertas",
        "Alerts";
    alert:
        "Alerta",
        "Alert";
    alert_when:
        "Hace",
        "Ago";
    alert_details:
        "Detalles",
        "Details";
    alert_connected:
        "Primera conexión",
        "First connection";
    alert_connected_help:
        "Avisa la primera vez que un programa se conecta a Internet, y si otro con su nombre lo hace desde otra carpeta. Que se actualice no cuenta.",
        "Tells you the first time a program connects to the Internet, and when another with its name does from another folder. An update does not count.";
    alert_connected_title:
        "{name} se ha conectado a Internet por primera vez",
        "{name} has connected to the Internet for the first time";
    alert_moved_title:
        "Otro {name}, de otra carpeta, se ha conectado a Internet",
        "Another {name}, from another folder, has connected to the Internet";
    alert_listed:
        "Mala fama",
        "Bad reputation";
    alert_listed_help:
        "Avisa cuando un programa se conecta a una red de la lista de Spamhaus, una vez por cada red, también el primer día. Hay que activar la lista en Ajustes.",
        "Tells you when a program connects to a network on the list by Spamhaus, once for each network, also on the first day. The list has to be turned on in Settings.";
    alert_listed_title:
        "{name} se ha conectado a una red con mala fama",
        "{name} has connected to a network with a bad reputation";
    alert_listening:
        "Puerto abierto",
        "Open port";
    alert_listening_help:
        "Avisa cuando un programa abre un puerto TCP al que se puede llegar desde la red: una vez por programa, y los siguientes se añaden a esa alerta. Los que sirven para usar este equipo desde otro avisan siempre. Los que bloquea el Firewall de Windows no cuentan, hasta que deja de hacerlo.",
        "Tells you when a program opens a TCP port that can be reached from the network: once per program, and the next ones are added to that alert. Those used to control this computer from another always tell. Those that Windows Firewall blocks do not count, until it stops doing so.";
    alert_listening_title:
        "{name} ha abierto un puerto que se ve desde la red",
        "{name} has opened a port that can be reached from the network";
    alert_ports_title:
        "{name} ha abierto varios puertos que se ven desde la red",
        "{name} has opened several ports that can be reached from the network";
    alert_remote_title:
        "{name} ha abierto un puerto para usar este equipo desde otro",
        "{name} has opened a port to use this computer from another";
    alert_port:
        "Puerto {port}",
        "Port {port}";
    alert_ports:
        "{count} puertos: {ports}",
        "{count} ports: {ports}";
    alert_port_open:
        "El puerto {ports} sigue abierto",
        "Port {ports} is still open";
    alert_port_closed:
        "El puerto ya está cerrado",
        "The port is now closed";
    alert_ports_open:
        "Siguen abiertos: {ports}",
        "Still open: {ports}";
    alert_ports_closed:
        "Ya no tiene ninguno abierto",
        "None of them is open any more";
    alert_port_remote:
        "Puerto {port}, para usar este equipo desde otro",
        "Port {port}, to use this computer from another";
    alert_spike:
        "Mucho consumo",
        "Heavy use";
    alert_spike_help:
        "Avisa cuando un programa gasta en un día el triple de su media, y al menos 500 MB. Una vez al día, y solo si se ha visto otros tres días.",
        "Tells you when a program uses in one day three times its average, and at least 500 MB. Once a day, and only if it was seen on three other days.";
    alert_spike_title:
        "{name} está gastando mucho más de lo normal",
        "{name} is using much more than usual";
    alert_used:
        "{used} hoy, y su media es de {usual} al día",
        "{used} today, and its average is {usual} a day";
    alert_proxy:
        "Cambio de proxy",
        "Proxy change";
    alert_proxy_help:
        "Avisa cuando cambia el proxy de Windows: por él pasa lo que haces en Internet.",
        "Tells you when the proxy of Windows changes: what you do on the Internet goes through it.";
    alert_proxy_title:
        "Ha cambiado el proxy de Windows",
        "The proxy of Windows has changed";
    alert_no_proxy:
        "Ya no hay ninguno",
        "There is none any more";
    alert_dns:
        "Cambio de DNS",
        "DNS change";
    alert_dns_help:
        "Avisa cuando alguien pone a mano otros servidores DNS en un adaptador: son los que dicen dónde está cada web. Los que da cada red o una VPN no cuentan.",
        "Tells you when somebody sets other DNS servers by hand on an adapter: they are the ones that say where each site is. Those that each network or a VPN gives do not count.";
    alert_dns_title:
        "Alguien ha puesto otros servidores DNS",
        "Somebody has set other DNS servers";
    alert_hosts:
        "Archivo hosts",
        "Hosts file";
    alert_hosts_help:
        "Avisa cuando aparece un nombre en el archivo hosts de Windows, o cuando uno pasa a llevar a otra dirección de Internet: así se puede llevar una web a un sitio falso. No se sabe qué programa lo cambió.",
        "Tells you when a name appears in the hosts file of Windows, or when one starts leading to another address of the Internet: a site can be taken to a fake one that way. Which program changed it is not known.";
    alert_hosts_title:
        "El archivo hosts de Windows ha cambiado",
        "The hosts file of Windows has changed";
    alert_host:
        "{name} lleva a {address}",
        "{name} leads to {address}";
    alert_hosts_more:
        "y {count} más",
        "and {count} more";
    alert_see:
        "Ver",
        "See";
    alert_mute:
        "No avisar de este programa",
        "Do not tell about this program";
    alert_mute_some:
        "No avisar de estos {count} programas",
        "Do not tell about these {count} programs";
    alert_mute_help:
        "Quita sus alertas y no vuelve a avisar, ni de lo grave. Se deshace en «Sin aviso».",
        "Removes their alerts and stops telling, even about what is critical. It is undone in “Left out”.";
    alert_remove:
        "Quitar de la lista",
        "Remove from the list";
    alert_remove_some:
        "Quitar las {count} de la lista",
        "Remove all {count} from the list";
    alert_remove_help:
        "Lo que ya se ha avisado no vuelve a avisar. También con la tecla Supr.",
        "What was already told is not told again. The Delete key does it too.";
    alert_allow_some:
        "Permitir los {count}",
        "Allow all {count}";
    alert_block_some:
        "Bloquear los {count}",
        "Block all {count}";
    alert_wall:
        "Ir al cortafuegos",
        "Go to the firewall";
    alert_signed_by:
        "Lo firma {signer}",
        "Signed by {signer}";
    alert_signed:
        "Tiene una firma válida",
        "Its signature is valid";
    alert_unsigned:
        "Nadie lo firma",
        "Nobody signs it";
    alert_broken:
        "Su firma no es válida",
        "Its signature is not valid";
    alert_unknown:
        "No se sabe si está firmado",
        "It is not known whether it is signed";
    alert_muted:
        "Ya no se avisará de {name}",
        "{name} will no longer be told about";
    alert_muted_some:
        "Ya no se avisará de {count} programas",
        "{count} programs will no longer be told about";
    alerts_which:
        "Qué se vigila…",
        "What is watched…";
    alerts_which_help:
        "Todo queda en esta lista. En la pantalla solo salen las graves.",
        "Everything stays in this list. Only the critical ones appear on the screen.";
    alerts_chosen:
        "{count} alertas elegidas",
        "{count} alerts selected";
    alerts_new_one:
        "{name}: 1 nueva",
        "{name}: 1 new";
    alerts_new:
        "{name}: {count} nuevas",
        "{name}: {count} new";
    alerts_clear:
        "Limpiar lista",
        "Clear list";
    alerts_clear_help:
        "Quita las alertas que se ven ahora. Las graves se quedan, salvo que elijas «Graves». Lo que ya se ha avisado no vuelve a avisar.",
        "Removes the alerts that are showing. The critical ones stay, unless you choose “Critical”. What was already told is not told again.";
    alerts_only_critical:
        "Solo quedan graves. Para limpiarlas, elige antes «Graves»",
        "Only critical ones are left. To clear them, choose “Critical” first";
    alerts_undo:
        "Deshacer ({count})",
        "Undo ({count})";
    alerts_undo_help:
        "Devuelve a la lista las últimas alertas que quitaste, hasta que salgas de la pestaña",
        "Puts the last alerts you removed back in the list, until you leave the tab";
    alert_services:
        "Es parte de Windows y no se bloquea desde aquí: dejaría sin red a muchos de sus servicios, como las actualizaciones.",
        "It is part of Windows and is not blocked from here: many of its services, like updates, would lose the network.";
    severity:
        "Importancia",
        "Importance";
    severity_critical:
        "Grave",
        "Critical";
    severity_criticals:
        "Graves",
        "Critical";
    severity_review:
        "A revisar",
        "To review";
    severity_usual:
        "Normal",
        "Usual";
    severity_all:
        "Todas",
        "All";
    empty_severity:
        "Ninguna así en los últimos 30 días",
        "None like that in the last 30 days";
    why_listed:
        "Esa red está en la lista de Spamhaus, la de las que se usan para atacar, estafar o mandar correo basura.",
        "That network is on the list by Spamhaus, of those used to attack, to scam or to send junk mail.";
    why_broken:
        "La firma de su archivo no es válida: puede que alguien lo haya cambiado después de firmarlo.",
        "The signature of its file is not valid: somebody may have changed it after it was signed.";
    why_moved:
        "Se llama como un programa que ya conocías, pero está en otra carpeta y nadie lo firma. Los virus se disfrazan así.",
        "It is called like a program you already knew, but it is in another folder and nobody signs it. Viruses disguise themselves like that.";
    why_unsigned:
        "No se sabe quién ha hecho este programa. Pasa con muchos programas pequeños, y también con los que esconden algo.",
        "It is not known who made this program. It happens with many small programs, and also with those that hide something.";
    why_signed:
        "Está firmado: se sabe quién lo ha hecho.",
        "It is signed: it is known who made it.";
    why_remote:
        "Por ese puerto se puede manejar este equipo desde otro.",
        "Through that port this computer can be controlled from another.";
    why_listening:
        "Un puerto es una puerta: por ella, otros equipos de tu red pueden hablar con este programa. Windows, los juegos y los programas de música lo hacen mucho.",
        "A port is a door: through it, other computers on your network can talk to this program. Windows, games and music programs do it a lot.";
    why_spike:
        "Puede ser una descarga grande o una copia en la nube, o que envía algo sin que lo sepas.",
        "It may be a big download or a copy to the cloud, or it may be sending something without you knowing.";
    why_proxy:
        "Un proxy es un intermediario: lo que haces en Internet puede pasar por él, y quien lo maneja puede verlo.",
        "A proxy is a middleman: what you do on the Internet may go through it, and whoever runs it may see it.";
    why_no_proxy:
        "Lo que haces en Internet ya no pasa por ningún proxy.",
        "What you do on the Internet no longer goes through a proxy.";
    why_dns:
        "Los servidores DNS dicen a qué dirección te lleva cada web. Uno malo puede llevarte a una falsa.",
        "DNS servers say where each site takes you. A bad one can take you to a fake one.";
    why_hosts:
        "Esa web se abrirá en la dirección que dice el archivo, aunque sea un sitio falso.",
        "That site will open at the address in the file, even if it is a fake one.";
    why_hosts_nowhere:
        "Esos nombres no llevan a ningún sitio de fuera. Se suele hacer para quitar anuncios.",
        "Those names do not lead anywhere outside. It is usually done to block ads.";
    why_near:
        "Lleva a un equipo de tu propia red, como un filtro de anuncios.",
        "It leads to a computer on your own network, like an ad filter.";
    todo_nothing:
        "Qué hacer: nada, es normal.",
        "What to do: nothing, it is normal.";
    todo_wait:
        "Qué hacer: espera un momento, se está comprobando quién lo firma.",
        "What to do: wait a moment, who signs it is being checked.";
    todo_listed:
        "Qué hacer: bloquéalo y pasa el antivirus. Si es tu navegador, cierra la página que tenías abierta.",
        "What to do: block it and run your antivirus. If it is your browser, close the page you had open.";
    todo_broken:
        "Qué hacer: bloquéalo y vuelve a descargar el programa de su web.",
        "What to do: block it and download the program from its site again.";
    todo_moved:
        "Qué hacer: bloquéalo y pasa el antivirus, salvo que hayas puesto tú esa otra copia.",
        "What to do: block it and run your antivirus, unless you put that other copy there yourself.";
    todo_unsigned:
        "Qué hacer: si lo has instalado o abierto tú, es normal. Si no te suena, bloquéalo.",
        "What to do: if you installed or opened it, it is normal. If you do not know it, block it.";
    todo_remote:
        "Qué hacer: si usas este equipo desde otro, es normal. Si no, desactívalo en los ajustes del programa o, si es de Windows, en Configuración, Sistema, Escritorio remoto.",
        "What to do: if you use this computer from another, it is normal. If not, turn it off in the settings of the program or, if it belongs to Windows, in Settings, System, Remote Desktop.";
    todo_spike:
        "Qué hacer: mira en Consumo si baja o sube. Si sube mucho y no sabes qué es, bloquéalo.",
        "What to do: see in Usage whether it downloads or uploads. If it uploads a lot and you do not know what, block it.";
    todo_proxy:
        "Qué hacer: si lo has puesto tú, tu empresa o una VPN, es normal. Si no, quítalo en Configuración, Red e Internet, Proxy.",
        "What to do: if you, your company or a VPN set it, it is normal. If not, remove it in Settings, Network and Internet, Proxy.";
    todo_dns:
        "Qué hacer: si los has puesto tú, es normal. Si no, vuelve a «Automático» en Configuración, Red e Internet.",
        "What to do: if you set them, it is normal. If not, go back to “Automatic” in Settings, Network and Internet.";
    todo_hosts:
        "Qué hacer: si no lo has puesto tú, borra esa línea del archivo hosts, en Windows, System32, drivers, etc.",
        "What to do: if you did not put it there, delete that line of the hosts file, in Windows, System32, drivers, etc.";
    todo_near:
        "Qué hacer: si tienes un filtro así, es normal. Si no, averigua qué equipo es.",
        "What to do: if you have a filter like that, it is normal. If not, find out which computer it is.";
    alerts_muted:
        "Sin aviso: {count}",
        "Left out: {count}";
    alerts_unmute:
        "Volver a avisar de {name}",
        "Tell about {name} again";
    alerts_learning:
        "Las primeras 24 horas solo aprende qué es lo normal en este equipo, y no avisa más que de las redes con mala fama. Quedan {time}.",
        "For the first 24 hours it only learns what is usual on this computer, and only tells about networks with a bad reputation. {time} left.";
    alerts_failed:
        "No se pudo cambiar: {why}",
        "It could not be changed: {why}";
    alerts_admin:
        "Para ver las alertas hacen falta permisos de administrador.",
        "Seeing the alerts needs administrator permissions.";
    alerts_basic:
        "Aquí aparece lo que se sale de lo normal: un programa que se conecta por primera vez, un puerto que se abre a la red, mucho consumo o un cambio de proxy. Solo se vigila con Ackwatch abierto como administrador o, si lo activas en Ajustes, siempre.",
        "What is not as usual appears here: a program that connects for the first time, a port opened to the network, heavy use or a change of proxy. It is only watched with Ackwatch open as administrator or, if you turn it on in Settings, always.";
    alerts_blind:
        "Ahora mismo no se vigila nada",
        "Nothing is being watched right now";
    empty_alerts:
        "Nada fuera de lo normal en los últimos 30 días",
        "Nothing unusual in the last 30 days";
    history:
        "Historial",
        "History";
    months:
        "ene feb mar abr may jun jul ago sept oct nov dic",
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec";
    received:
        "Recibido",
        "Received";
    sent:
        "Enviado",
        "Sent";
    history_day:
        "Un día",
        "A day";
    history_week:
        "7 días",
        "7 days";
    history_month:
        "30 días",
        "30 days";
    history_year:
        "Un año",
        "A year";
    history_before:
        "Antes",
        "Earlier";
    history_after:
        "Después",
        "Later";
    history_applications:
        "Aplicaciones",
        "Applications";
    history_destinations:
        "Destinos",
        "Destinations";
    history_countries:
        "Países",
        "Countries";
    history_local:
        "Red local",
        "Local network";
    history_unknown:
        "Sin anotar",
        "Not noted";
    history_unknown_help:
        "El país se anota desde la versión 0.2.36, y solo si está la lista de direcciones, que se descarga en Ajustes.",
        "The country is noted since version 0.2.36, and only with the list of addresses, which is downloaded in Settings.";
    history_total:
        "Total",
        "Total";
    history_last:
        "Última vez",
        "Last time";
    history_loading:
        "Leyendo el historial…",
        "Reading the history…";
    history_chart:
        "Recibido y enviado. Lo más alto: {max}. Con las flechas se recorre y con Entrar se amplía",
        "Received and sent. Highest: {max}. The arrows go through it and Enter zooms in";
    history_keep:
        "Guardar historial",
        "Keep history";
    history_keep_help:
        "Anota con quién se conecta cada aplicación, a qué hora y cuánto gasta, no lo que dice. Se queda en este equipo, un año, y solo lo pueden abrir los administradores.",
        "Notes who each application connects to, at what time and how much it uses, not what it says. It stays on this computer, for a year, and only administrators can open it.";
    history_admin:
        "Hacen falta permisos de administrador.",
        "Administrator permissions are needed.";
    history_on:
        "El historial se guarda desde ahora",
        "The history is kept from now on";
    history_off:
        "El historial ya no se guarda. Lo anterior sigue ahí",
        "The history is no longer kept. What there was is still there";
    history_clear:
        "Borrar…",
        "Delete…";
    history_clear_title:
        "¿Borrar todo el historial?",
        "Delete the whole history?";
    history_clear_help:
        "Se borran todos los días guardados, no solo los que se ven. No se puede deshacer. El consumo y las cuotas no cambian.",
        "Every kept day is deleted, not only those shown. It cannot be undone. Usage and quotas do not change.";
    history_clear_all:
        "Borrar todo",
        "Delete everything";
    history_cleared:
        "Historial borrado",
        "History deleted";
    history_rest:
        "otros destinos",
        "other destinations";
    history_rest_help:
        "Ese día hubo demasiados destinos: el resto se guarda sumado.",
        "There were too many destinations that day: the rest is kept added up.";
    history_own:
        "local",
        "local";
    history_own_help:
        "La conexión la abrió el otro equipo, hacia este puerto.",
        "The other computer opened the connection, to this port.";
    empty_history:
        "Aquí aparece con quién se ha conectado cada aplicación. Solo se anota, y solo se ve lo de antes, con Ackwatch abierto como administrador.",
        "Who each application has connected to appears here. It is only noted, and what there was before only seen, with Ackwatch open as administrator.";
    empty_usage:
        "Aquí aparece lo que gasta cada aplicación. Se cuenta con Ackwatch abierto como administrador o, si lo activas en Ajustes, siempre.",
        "What each application uses appears here. It is counted with Ackwatch open as administrator or, if you turn it on in Settings, always.";
    empty_network:
        "Ningún proceso usa la red ahora mismo",
        "No process is using the network right now";
    no_match_network:
        "Nada coincide con «{filter}» entre los que usan la red",
        "Nothing matches “{filter}” among those using the network";
    port_free:
        "libre",
        "free";
    port_taken:
        "lo usa {names}",
        "used by {names}";
    port_taken_unknown:
        "ocupado, pero Windows no dice por quién",
        "taken, but Windows does not say by whom";
    port_excluded:
        "nadie lo usa, pero Windows no lo presta: está en un rango reservado (suele ser por Hyper-V, WSL o Docker)",
        "nobody uses it, but Windows does not lend it: it is in a reserved range (usually because of Hyper-V, WSL or Docker)";
    port_reserved:
        "Direcciones web que Windows reserva en este puerto: {urls}",
        "Web addresses Windows reserves on this port: {urls}";
    net_adapters:
        "Adaptadores de red",
        "Network adapters";
    net_adapters_help:
        "Por dónde se conecta este equipo.",
        "How this computer connects.";
    net_offline:
        "Sin conexión: no hay ningún adaptador activo",
        "Offline: there is no active adapter";
    net_way_out:
        "Salida a Internet",
        "Way out to the Internet";
    net_addresses:
        "Direcciones",
        "Addresses";
    net_gateway:
        "Puerta de enlace",
        "Gateway";
    net_dns:
        "Servidores DNS",
        "DNS servers";
    proxies:
        "Proxies configurados",
        "Configured proxies";
    proxies_help:
        "Cada programa mira en un sitio distinto. Aquí están todos.",
        "Each program looks in a different place. These are all of them.";
    proxies_none:
        "Ningún proxy configurado",
        "No proxy configured";
    proxy_user:
        "Ajustes de Windows",
        "Windows Settings";
    proxy_machine:
        "Servicios (WinHTTP)",
        "Services (WinHTTP)";
    proxy_environment:
        "Variable de entorno",
        "Environment variable";
    proxy_chrome:
        "Política de Chrome",
        "Chrome policy";
    proxy_edge:
        "Política de Edge",
        "Edge policy";
    proxy_except:
        "Salvo: {value}",
        "Except: {value}";
    proxy_script:
        "Instrucciones en {value}",
        "Instructions at {value}";
    proxy_detect:
        "Se busca uno en la red (WPAD)",
        "Looks for one on the network (WPAD)";
    lookup:
        "¿Qué proxy se usaría?",
        "Which proxy would be used?";
    lookup_help:
        "Lo que Windows elegiría para una dirección. No se visita; si la red da instrucciones, Windows puede descargarlas.",
        "What Windows would choose for an address. It is not visited; if the network gives instructions, Windows may download them.";
    lookup_ask:
        "Preguntar",
        "Ask";
    lookup_direct:
        "directa, sin proxy",
        "direct, no proxy";
    lookup_through:
        "pasa por {proxy}",
        "goes through {proxy}";
    lookup_failed:
        "Windows no pudo averiguarlo. Comprueba la dirección.",
        "Windows could not find out. Check the address.";
    checking:
        "Comprobando…",
        "Checking…";
    scan:
        "Proxies en este equipo",
        "Proxies on this computer";
    scan_help:
        "Pregunta a cada programa que escucha aquí si es un proxy. Nada sale del equipo.",
        "Asks each program listening here whether it is a proxy. Nothing leaves the computer.";
    scan_ask:
        "Buscar proxies",
        "Find proxies";
    scan_none:
        "Ningún programa de este equipo responde como proxy",
        "No program on this computer answers as a proxy";
    packets:
        "Paquetes",
        "Packets";
    time:
        "Segundos",
        "Seconds";
    direction:
        "Sentido",
        "Direction";
    packet_in:
        "Entra",
        "In";
    packet_out:
        "Sale",
        "Out";
    source:
        "Origen",
        "Source";
    destination:
        "Destino",
        "Destination";
    size:
        "Tamaño",
        "Size";
    contents:
        "Contenido",
        "Contents";
    empty_packets:
        "Elige por dónde escuchar y pulsa Capturar, o abre una captura guardada. Lo que pase aparecerá aquí, cada paquete con su programa.",
        "Choose where to listen and press Capture, or open a saved capture. What goes through will appear here, each packet with its program.";
    packet_none:
        "Elige un paquete de la lista para ver qué dice.",
        "Choose a packet from the list to see what it says.";
    packet_gone:
        "Este paquete ya no se guarda: hizo falta sitio para los nuevos.",
        "This packet is no longer kept: room was needed for the new ones.";
    capture_missing:
        "Para capturar paquetes hace falta Npcap, un programa gratuito que Ackwatch no puede incluir. Instálalo y vuelve aquí.",
        "Capturing packets requires Npcap, a free program that Ackwatch cannot include. Install it and come back here.";
    capture_elevate:
        "Para capturar paquetes hace falta reiniciar como administrador, o instalar Npcap, un programa gratuito que Ackwatch no puede incluir.",
        "Capturing packets requires restarting as administrator, or installing Npcap, a free program that Ackwatch cannot include.";
    capture_native:
        "sin Npcap",
        "without Npcap";
    capture_native_help:
        "Se captura con lo que trae Windows. No se puede elegir qué capturar, ni ver lo que este equipo se envía a sí mismo, y los paquetes tardan hasta un segundo en salir.\nCon Npcap sí, y sin administrador. Pulsa para abrir npcap.com.",
        "It captures with what comes with Windows. You cannot choose what to capture, nor see what this computer sends to itself, and packets take up to a second to show.\nWith Npcap you can, and without administrator. Press to open npcap.com.";
    capture_busy:
        "Otro programa está capturando con lo que trae Windows, y solo cabe uno. Ciérralo o instala Npcap.",
        "Another program is capturing with what comes with Windows, and only one fits. Close it or install Npcap.";
    capture_site:
        "Abrir npcap.com",
        "Open npcap.com";
    capture_url:
        "https://npcap.com/#download",
        "https://npcap.com/#download";
    capture_adapter:
        "Por dónde escuchar",
        "Where to listen";
    capture_machine:
        "Este equipo consigo mismo",
        "This computer to itself";
    capture_way_out:
        "salida a Internet",
        "way out to the Internet";
    capture_start:
        "Capturar",
        "Capture";
    capture_stop:
        "Detener",
        "Stop";
    capture_stopping:
        "Deteniendo…",
        "Stopping…";
    capture_help:
        "Guarda en memoria lo que envían y reciben los programas, también su contenido, hasta que lo vacíes o cierres Ackwatch.",
        "Keeps in memory what programs send and receive, their contents too, until you clear it or close Ackwatch.";
    capture_only:
        "Capturar solo…",
        "Capture only…";
    capture_only_help:
        "Lo que no pasa no se guarda, así que cabe más tiempo de lo que buscas. Se escribe así: port 443, host 192.168.1.1, net 10.0.0.0/8, udp, not port 443. Se unen con and y or.\nPara verlo por programa usa el buscador.",
        "What does not pass is not kept, so more time of what you want fits. It is written like this: port 443, host 192.168.1.1, net 10.0.0.0/8, udp, not port 443. They are joined with and and or.\nTo see it by program use the search.";
    capture_only_examples:
        "Ejemplos de filtro",
        "Examples of filters";
    capture_only_all:
        "Todo",
        "Everything";
    capture_only_web:
        "Webs",
        "Web sites";
    capture_only_names:
        "Consultas de nombres (DNS)",
        "Name queries (DNS)";
    capture_only_address:
        "Una dirección",
        "One address";
    capture_only_port:
        "Un puerto",
        "One port";
    capture_bad_filter:
        "Ese filtro no se entiende: {why}",
        "That filter is not understood: {why}";
    issue:
        "Aviso",
        "Issue";
    issue_repeated:
        "Ya se había enviado: se perdió por el camino, o la confirmación tardó en llegar.",
        "It had already been sent: it was lost on the way, or the confirmation took long to come.";
    issue_missing:
        "No se ha visto algo que iba antes: se perdió, llega desordenado o no se capturó.",
        "Something that went before it has not been seen: it was lost, it comes out of order or it was not captured.";
    issue_not_captured:
        "No se ha visto algo que iba antes. Esta captura perdió paquetes por ir demasiado deprisa, así que puede no ser cosa de la red.",
        "Something that went before it has not been seen. This capture missed packets because they came too fast, so it may not be the network.";
    issue_no_answer:
        "Vuelve a pedir la conexión: nadie ha contestado a la anterior.",
        "It asks for the connection again: nobody has answered the previous time.";
    issue_refused:
        "El otro lado no acepta la conexión: ahí no escucha nadie, o un cortafuegos la rechaza.",
        "The other side does not accept the connection: nobody listens there, or a firewall refuses it.";
    issue_cut:
        "Corta la conexión de golpe, sin despedirse. Algunos programas lo hacen siempre al terminar.",
        "It cuts the connection at once, without saying goodbye. Some programs always do it when they end.";
    losses:
        "Repetidos o perdidos",
        "Repeated or lost";
    timeline:
        "Gráfica",
        "Chart";
    timeline_help:
        "Muestra u oculta cómo se reparten en el tiempo los paquetes de la lista",
        "Shows or hides how the packets in the list are spread over time";
    timeline_chart:
        "Tráfico en el tiempo. Lo más alto: {max}. Con las flechas se recorre y con Entrar la lista va a ese momento",
        "Traffic over time. Highest: {max}. The arrows go through it and Enter takes the list to that moment";
    timeline_at:
        "Del segundo {from} al {to}",
        "From second {from} to {to}";
    timeline_all:
        "Media del segundo {from} al {to}",
        "Average from second {from} to {to}";
    timeline_unknown:
        "Sin sentido",
        "No direction";
    mark:
        "Resaltar",
        "Highlight";
    mark_help:
        "Colorea lo que encuentra esta búsqueda sin ocultar lo demás. Hasta tres a la vez",
        "Colors what this search finds without hiding the rest. Up to three at once";
    mark_next:
        "Ir al siguiente: {search}",
        "Go to the next one: {search}";
    mark_leave:
        "Dejar de resaltar {search}",
        "Stop highlighting {search}";
    mark_nowhere:
        "En la lista no hay ninguno",
        "There are none in the list";
    marked:
        "Resaltado {n}",
        "Highlighted {n}";
    capture_clear:
        "Vaciar",
        "Clear";
    capture_save:
        "Guardar…",
        "Save…";
    capture_saving:
        "Guardando…",
        "Saving…";
    capture_save_help:
        "Todos los paquetes, con el programa de cada uno, en un archivo pcapng. Incluye su contenido.",
        "Every packet, with the program of each one, in a pcapng file. It includes their contents.";
    capture_saved:
        "Guardados {rows} paquetes",
        "{rows} packets saved";
    capture_count:
        "{count} paquetes",
        "{count} packets";
    capture_missed:
        "{count} perdidos",
        "{count} missed";
    capture_missed_help:
        "Llegaron más deprisa de lo que se podían leer: no están en la lista.",
        "They came faster than they could be read: they are not in the list.";
    capture_discarded:
        "{count} antiguos descartados",
        "{count} old ones discarded";
    capture_discarded_help:
        "Se guardan los últimos 300.000 paquetes o 256 MB. Los más antiguos dejan sitio a los nuevos. Para conservarlos, marca «Guardar en disco» antes de capturar.",
        "The last 300,000 packets or 256 MB are kept. The oldest make room for the new ones. To keep them, turn on “Save to disk” before capturing.";
    capture_disk:
        "Guardar en disco",
        "Save to disk";
    capture_disk_help:
        "En memoria caben 300.000 paquetes o 256 MB. Con esto, los que ya no caben pasan a archivos pcapng en la carpeta que elijas, y al parar se guardan también los que quedan.\nIncluyen el contenido de lo que envían y reciben los programas, y no se borran solos.",
        "300,000 packets or 256 MB fit in memory. With this, those that no longer fit go to pcapng files in the folder you choose, and when it stops the ones that are left are saved too.\nThey include the contents of what programs send and receive, and are not deleted by themselves.";
    capture_disk_most:
        "hasta {most} GB",
        "up to {most} GB";
    capture_disk_folder:
        "Otra carpeta…",
        "Another folder…";
    capture_disk_size:
        "{size} en disco",
        "{size} on disk";
    capture_disk_size_help:
        "Lo que ya no cabe en la lista está en archivos. Al parar se puede ir de uno a otro.",
        "What no longer fits in the list is in files. Once it stops you can go from one to another.";
    capture_disk_gone:
        "falta el principio",
        "the beginning is missing";
    capture_disk_gone_help:
        "Se llegó al máximo elegido, así que se han borrado los archivos más antiguos de esta captura.",
        "The chosen limit was reached, so the oldest files of this capture have been deleted.";
    capture_disk_full:
        "Ya no se guarda en disco: falta sitio. Lo último está en memoria.",
        "Nothing else is saved to disk: there is no room. The latest is in memory.";
    capture_disk_failed:
        "Ya no se guarda en disco: {why}. Lo último está en memoria.",
        "Nothing else is saved to disk: {why}. The latest is in memory.";
    capture_before:
        "Parte anterior",
        "Previous part";
    capture_after:
        "Parte siguiente",
        "Next part";
    capture_failed:
        "No se pudo capturar: {why}",
        "It could not capture: {why}";
    capture_open:
        "Abrir…",
        "Open…";
    capture_open_help:
        "Una captura guardada con Ackwatch o con otro programa (pcap o pcapng), en lugar de lo que hay en la lista.",
        "A capture saved with Ackwatch or another program (pcap or pcapng), instead of what is in the list.";
    capture_lose_title:
        "Paquetes sin guardar",
        "Packets not saved";
    capture_lose:
        "Hay {count} paquetes capturados que no se han guardado. Si sigues, se pierden.",
        "There are {count} captured packets that have not been saved. If you go on, they are lost.";
    capture_lose_anyway:
        "Seguir sin guardarlos",
        "Go on without saving them";
    capture_reading:
        "leyendo…",
        "reading…";
    capture_beginning:
        "solo el principio",
        "only the beginning";
    capture_beginning_help:
        "El archivo tiene más. Caben 300.000 paquetes o 256 MB.",
        "There is more in the file. 300,000 packets or 256 MB fit.";
    capture_damaged:
        "archivo dañado o cortado",
        "damaged or cut file";
    capture_damaged_help:
        "Se muestra lo que se ha podido leer, hasta donde falla.",
        "What could be read is shown, up to where it fails.";
    capture_unreadable:
        "Ese archivo no es una captura que se pueda leer: tiene que ser pcap o pcapng.",
        "That file is not a capture that can be read: it has to be pcap or pcapng.";
    capture_unopened:
        "No se pudo abrir el archivo: {why}",
        "The file could not be opened: {why}";
    capture_would_lose:
        "No se ha guardado: ese archivo es del que salen estos paquetes y tiene más. Elige otro nombre.",
        "Not saved: that file is where these packets come from, and it has more. Choose another name.";
    traffic_conversations:
        "Conversaciones",
        "Conversations";
    traffic_programs:
        "Programas",
        "Programs";
    traffic_protocols:
        "Protocolos",
        "Protocols";
    duration:
        "Duración",
        "Duration";
    talk_remote:
        "Con quién",
        "With whom";
    talk_with:
        "{name} con {remote}",
        "{name} with {remote}";
    talk_follow:
        "Seguir la conversación",
        "Follow the conversation";
    talk_leave:
        "Dejar de seguir {name}",
        "Stop following {name}";
    talk_packet:
        "Paquete",
        "Packet";
    talk:
        "Conversación",
        "Conversation";
    talk_text:
        "Texto",
        "Text";
    talk_bytes:
        "Bytes",
        "Bytes";
    talk_copy:
        "Copiar todo",
        "Copy all";
    talk_sum:
        "Enviado {up}, recibido {down}",
        "{up} sent, {down} received";
    talk_sent:
        "Enviado, {count}",
        "Sent, {count}";
    talk_received:
        "Recibido, {count}",
        "Received, {count}";
    talk_missing:
        "Faltan {count} bytes que no se capturaron.",
        "{count} bytes that were not captured are missing.";
    talk_sealed:
        "Va cifrada ({protocol}): solo la pueden leer los dos extremos.",
        "It is encrypted ({protocol}): only the two ends can read it.";
    talk_sealed_here:
        "Desde aquí va cifrada ({protocol}): solo la pueden leer los dos extremos.",
        "From here on it is encrypted ({protocol}): only the two ends can read it.";
    talk_site:
        "Sitio: {host}",
        "Site: {host}";
    talk_silent:
        "No se han dicho nada: solo hay paquetes de control.",
        "Nothing was said: there are only control packets.";
    talk_more:
        "Es más larga: se muestra el primer MB.",
        "It is longer: the first MB is shown.";
    talk_gone:
        "Esta conversación ya no se guarda.",
        "This conversation is no longer kept.";
    check:
        "¿Dónde falla?",
        "Where does it fail?";
    check_help:
        "Recorre el camino hasta Internet y se para en lo primero que no funciona. Pregunta a tu router, a Microsoft, a Cloudflare y a Google.",
        "It goes through the way to the Internet and stops at the first thing that does not work. It asks your router, Microsoft, Cloudflare and Google.";
    check_ask:
        "Comprobar",
        "Check";
    check_adapter:
        "Adaptador",
        "Adapter";
    check_router:
        "Router",
        "Router";
    check_internet:
        "Internet",
        "Internet";
    check_dns:
        "Nombres (DNS)",
        "Names (DNS)";
    check_portal:
        "Página de acceso",
        "Sign-in page";
    check_proxy:
        "Proxy",
        "Proxy";
    check_reached:
        "se llega",
        "it is reached";
    check_by_vpn:
        "se llega por {name}",
        "it is reached through {name}";
    check_portal_none:
        "no la hay",
        "there is none";
    check_fine:
        "Todo el camino funciona. Si un programa sigue sin ir, el fallo está en él, en el sitio al que va o en un cortafuegos que lo bloquea.",
        "The whole way works. If a program still fails, the fault is in it, in the site it goes to or in a firewall that blocks it.";
    check_no_adapter:
        "No hay ningún adaptador conectado. Enciende el Wi-Fi o conecta el cable; si ya lo está, mira en Windows que el adaptador no esté desactivado.",
        "No adapter is connected. Turn on the Wi-Fi or plug in the cable; if it already is, see in Windows that the adapter is not disabled.";
    check_no_address:
        "La red no ha dado una dirección válida a este equipo (tiene: {detail}). Desconéctate y vuelve a conectarte; si sigue igual, reinicia el router.",
        "The network has not given this machine a valid address (it has: {detail}). Disconnect and connect again; if it stays the same, restart the router.";
    check_no_gateway:
        "Este equipo no sabe por dónde salir: ningún adaptador tiene puerta de enlace. Vuelve a conectarte o, si pusiste la dirección a mano, revísala.",
        "This machine does not know the way out: no adapter has a gateway. Connect again or, if you set the address by hand, review it.";
    check_no_router:
        "El router ({detail}) no responde. Acércate a él o revisa el cable y, si sigue igual, reinícialo.",
        "The router ({detail}) does not answer. Get closer to it or check the cable and, if it stays the same, restart it.";
    check_no_internet:
        "La red de aquí funciona, pero desde ella no se llega a Internet. Reinicia el router; si sigue igual, el corte es de tu proveedor.",
        "The network here works, but the Internet is not reached from it. Restart the router; if it stays the same, the outage is your provider's.";
    check_no_vpn:
        "No se llega a Internet por la VPN ({detail}). Desconéctala y vuelve a comprobar: si entonces funciona, el fallo es suyo.",
        "The Internet is not reached through the VPN ({detail}). Disconnect it and check again: if it works then, the fault is its own.";
    check_blocked:
        "Un cortafuegos o una VPN de este equipo no deja salir a Ackwatch, así que no se puede saber si la red funciona. Permítele la salida y vuelve a comprobar.",
        "A firewall or a VPN in this machine does not let Ackwatch out, so there is no telling whether the network works. Allow it and check again.";
    check_no_dns:
        "Se llega a Internet, pero sus servidores de nombres ({detail}) no responden, y por su nombre no se abre ningún sitio. Reinicia el router o pon otros en Windows, como 1.1.1.1.",
        "The Internet is reached, but its name servers ({detail}) do not answer, and no site opens by its name. Restart the router or set others in Windows, such as 1.1.1.1.";
    check_sign_in:
        "Esta red pide entrar en una página antes de dejar salir, como las de hoteles y aeropuertos. Abre el navegador, visita cualquier sitio y entra.",
        "This network wants you to sign in on a page before it lets you out, like those of hotels and airports. Open the browser, visit any site and sign in.";
    check_no_proxy:
        "El proxy configurado ({detail}) no responde, y los programas que lo usan no pueden salir. Abre el programa que lo pone o quítalo en Windows.",
        "The configured proxy ({detail}) does not answer, and the programs that use it cannot get out. Open the program that sets it or remove it in Windows.";
    route:
        "Ruta y pérdidas",
        "Route and losses";
    route_help:
        "Por quién pasa lo que envías a una dirección, cuánto tarda en contestar cada uno y cuánto se pierde. Se mide cada segundo hasta que lo pares.",
        "Who goes between you and an address, how long each one takes to answer and how much is lost. It is measured every second until you stop it.";
    route_target:
        "Dirección o nombre que medir",
        "Address or name to measure";
    route_ask:
        "Medir",
        "Measure";
    route_stop:
        "Parar",
        "Stop";
    route_who:
        "Por quién pasa",
        "Who it goes through";
    route_lost:
        "Pérdidas",
        "Lost";
    route_last:
        "Último",
        "Last";
    route_mean:
        "Media",
        "Mean";
    route_worst:
        "Peor",
        "Worst";
    route_silent:
        "No contesta",
        "No answer";
    route_unknown:
        "no se encuentra",
        "it is not found";
    route_note:
        "Que uno del medio pierda o no conteste no es un fallo si los siguientes contestan: muchos no dan importancia al ping. Cuentan las pérdidas que siguen hasta el final.",
        "That one in the middle loses or does not answer is not a fault if the next ones do: many do not care about ping. What counts is what is lost all the way to the end.";
    route_by_port:
        "El ping no puede salir de este equipo: lo impide un cortafuegos o una VPN. Se mide solo el destino, conectando con su puerto 443.",
        "Ping cannot get out of this machine: a firewall or a VPN stops it. Only the destination is measured, by connecting to its port 443.";
    route_v6:
        "En IPv6 se mide solo el destino, conectando con su puerto 443.",
        "Over IPv6 only the destination is measured, by connecting to its port 443.";
    route_blocked:
        "Un cortafuegos o una VPN de este equipo no deja salir a Ackwatch, así que no se puede medir. Permítele la salida y vuelve a medir.",
        "A firewall or a VPN in this machine does not let Ackwatch out, so it cannot be measured. Allow it and measure again.";
    servers:
        "Comparar servidores de nombres (DNS)",
        "Compare name servers (DNS)";
    servers_help:
        "Pregunta por un sitio a los servidores de tu red y a los de Cloudflare, Google y Quad9, que recibirán el nombre que escribas. Dice cuál tarda menos y si el tuyo oculta algo.",
        "Asks for a site to the servers of your network and to those of Cloudflare, Google and Quad9, which will receive the name you write. It tells which one is faster and whether yours hides something.";
    servers_name:
        "Sitio por el que preguntar",
        "Site to ask for";
    servers_ask:
        "Comparar",
        "Compare";
    servers_who:
        "Servidor",
        "Server";
    servers_time:
        "Tarda",
        "Takes";
    servers_answer:
        "Contesta",
        "Answers";
    servers_missing:
        "No existe",
        "It does not exist";
    servers_empty:
        "Existe, sin dirección",
        "It exists, without an address";
    servers_refused:
        "Con un error",
        "With an error";
    servers_blocked:
        "No se puede preguntar",
        "It cannot be asked";
    servers_hidden:
        "Tu servidor ({server}) no da este sitio y los públicos sí. Suele ser un filtro, un bloqueador de anuncios o un bloqueo de tu proveedor o de tu empresa.",
        "Your server ({server}) does not give this site and the public ones do. It is usually a filter, an ad blocker or a block by your provider or your company.";
    servers_silent:
        "Que uno no conteste puede ser cosa suya, o de un cortafuegos o una VPN que no deja preguntarle.",
        "That one does not answer may be its own doing, or that of a firewall or a VPN that does not let it be asked.";
    servers_differ:
        "Que den direcciones distintas es normal: los sitios grandes tienen muchas.",
        "That they give different addresses is normal: large sites have many.";
    door:
        "Puerto y certificado de un equipo",
        "Port and certificate of a machine";
    door_help:
        "Conecta con una dirección y un puerto, y mira el certificado que enseña: de quién es, quién lo firma y si alguien puede estar leyendo esa conexión.",
        "Connects to an address and a port, and looks at the certificate it shows: whose it is, who signs it and whether somebody may be reading that connection.";
    door_target:
        "Dirección y puerto que mirar",
        "Address and port to look at";
    door_ask:
        "Mirar",
        "Look";
    door_port:
        "Puerto {port}",
        "Port {port}";
    door_open:
        "Abierto, {time}",
        "Open, {time}";
    door_closed:
        "Cerrado: el equipo contesta, pero nadie atiende ese puerto",
        "Closed: the machine answers, but nobody is at that port";
    door_silent:
        "Sin respuesta: no hay nadie, o un cortafuegos no deja llegar",
        "No answer: there is nobody, or a firewall does not let it through";
    door_bare:
        "Ese puerto no ha enseñado ningún certificado: no usa TLS, o no se ha podido leer.",
        "That port has not shown any certificate: it does not use TLS, or it could not be read.";
    certificate:
        "Certificado de",
        "Certificate of";
    certificate_issuer:
        "Lo firma",
        "Signed by";
    certificate_until:
        "Caduca",
        "Ends";
    certificate_chain:
        "Cadena",
        "Chain";
    certificate_good:
        "Es de ese sitio y lo respalda una entidad reconocida por Windows.",
        "It is that of the site, and somebody Windows recognizes vouches for it.";
    certificate_local:
        "Lo respalda un certificado instalado en este equipo ({root}), y no uno de los que reconoce Windows. Un antivirus, tu empresa o quien lo instalara puede leer esta conexión. En una página interna de una empresa, o hecha por ti, es normal.",
        "A certificate installed in this machine ({root}) vouches for it, and not one of those Windows recognizes. An antivirus, your company or whoever installed it can read this connection. On an internal page of a company, or one of your own, it is normal.";
    certificate_unknown:
        "Este equipo no conoce a quien lo firma. Puede ser un aparato que se firma a sí mismo, como un router, o alguien que se hace pasar por el sitio.",
        "This machine does not know who signs it. It may be a device that signs its own, such as a router, or somebody posing as the site.";
    certificate_bad:
        "Windows no lo da por bueno.",
        "Windows does not take it as good.";
    certificate_other:
        "Es para otro nombre, y no para {host}.",
        "It is for another name, and not for {host}.";
    certificate_date:
        "Está fuera de fecha: ha caducado o todavía no vale.",
        "It is out of date: it has ended, or it is not valid yet.";
    wifi_now:
        "señal {signal} %, {band} GHz, canal {channel}, baja a {down} y sube a {up} Mbps",
        "signal {signal}%, {band} GHz, channel {channel}, {down} down and {up} up Mbps";
    wifi_ask:
        "Buscar redes alrededor",
        "Look for networks around";
    wifi_ask_help:
        "Tarda unos segundos. Sirve para saber si tu canal está muy ocupado.",
        "It takes a few seconds. It tells whether your channel is crowded.";
    wifi_found:
        "En {band} GHz llegan {count} redes, contando la tuya, y {same} usan tu canal.",
        "{count} networks reach you in {band} GHz, yours included, and {same} use your channel.";
    wifi_found_crossed:
        "En {band} GHz llegan {count} redes, contando la tuya: {same} usan tu canal y {near} otros que se cruzan con él. Si son muchas, la banda de 5 GHz irá mejor.",
        "{count} networks reach you in {band} GHz, yours included: {same} use your channel and {near} others that cross it. If they are many, the 5 GHz band will work better.";
    wifi_failed:
        "No se han podido buscar.",
        "They could not be looked for.";
    wifi_refused:
        "Windows solo enseña las redes de alrededor a quien tiene permiso de ubicación. Ackwatch no la mira: solo cuenta las redes.",
        "Windows only shows the networks around to those allowed to use the location. Ackwatch does not look at it: it only counts the networks.";
    wifi_allow:
        "Abrir el permiso en Windows",
        "Open the permission in Windows";
    capture_on:
        "Capturando paquetes",
        "Capturing packets";
}
