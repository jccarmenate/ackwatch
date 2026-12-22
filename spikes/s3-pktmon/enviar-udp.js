// Envía paquetes UDP numerados a ritmo constante, para contar pérdidas con exactitud.
// uso: node enviar-udp.js <ip> <segundos> [Mbit/s]
const [ip, seconds, mbit = "50"] = process.argv.slice(2);
const PORT = 9; // descarte
const SIZE = 1400;
const total = Math.round((mbit * 1e6 * seconds) / 8 / SIZE);
const socket = require("node:dgram").createSocket("udp4");
let sent = 0, errors = 0;
const start = performance.now();
const timer = setInterval(() => {
  const due = Math.min(total, Math.round((total * (performance.now() - start)) / (seconds * 1000)));
  while (sent < due) {
    const packet = Buffer.alloc(SIZE);
    packet.write("VIGIA-S3");
    packet.writeUInt32BE(sent++, 8);
    socket.send(packet, PORT, ip, (error) => { if (error) errors++; });
  }
  if (sent < total) return;
  clearInterval(timer);
  setTimeout(() => {
    console.log(`SENT packets=${sent} errors=${errors} port=${socket.address().port}`);
    socket.close();
  }, 500);
}, 5);
