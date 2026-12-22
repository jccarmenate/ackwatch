//! S5: cliente del servicio.
//! uso: client ping <veces> | stream <bytes> | suplantar

use std::{
    error::Error,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::windows::fs::OpenOptionsExt,
    time::Instant,
};

use tokio::net::windows::named_pipe::ServerOptions;

const PIPE: &str = r"\\.\pipe\vigia-spike";
/// Leer y escribir, sin FILE_CREATE_PIPE_INSTANCE (0x4), que GENERIC_WRITE sí incluye.
const READ_WRITE: u32 = 0x0012_019B;
/// El servidor puede saber quién es el cliente, pero no actuar en su nombre.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["ping", count] => ping(count.parse()?),
        ["stream", bytes] => stream(bytes.parse()?),
        ["suplantar"] => impersonate(),
        _ => Err("uso: client ping <veces> | stream <bytes> | suplantar".into()),
    }
}

fn open() -> Result<File, Box<dyn Error>> {
    let pipe = OpenOptions::new()
        .access_mode(READ_WRITE)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE);
    if pipe.as_ref().is_err_and(|e| e.raw_os_error() == Some(5)) {
        println!("DENEGADO (error 5)");
        std::process::exit(3);
    }
    Ok(pipe?)
}

fn ping(count: u32) -> Result<(), Box<dyn Error>> {
    let mut pipe = BufReader::new(open()?);
    let mut times = Vec::new();
    let mut line = String::new();
    for seq in 0..count {
        let start = Instant::now();
        pipe.get_mut()
            .write_all(format!("{{\"cmd\":\"ping\",\"seq\":{seq}}}\n").as_bytes())?;
        line.clear();
        pipe.read_line(&mut line)?;
        times.push(start.elapsed().as_micros());
        let answer: serde_json::Value = serde_json::from_str(&line)?;
        if answer["seq"] != seq {
            return Err(format!("respuesta inesperada: {line}").into());
        }
    }
    times.sort_unstable();
    let at = |p: usize| times[(times.len() - 1) * p / 100];
    println!(
        "PERMITIDO rtt_us p50={} p99={} respuesta={}",
        at(50),
        at(99),
        line.trim()
    );
    Ok(())
}

fn stream(bytes: usize) -> Result<(), Box<dyn Error>> {
    let mut pipe = open()?;
    let start = Instant::now();
    pipe.write_all(format!("{{\"cmd\":\"stream\",\"bytes\":{bytes}}}\n").as_bytes())?;
    let mut buffer = vec![0; 64 * 1024];
    let mut received = 0;
    while received < bytes {
        match pipe.read(&mut buffer)? {
            0 => return Err(format!("cortado en {received} bytes").into()),
            n => received += n,
        }
    }
    println!(
        "PERMITIDO MB_per_s={:.0}",
        bytes as f64 / 1e6 / start.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Intenta añadir una instancia propia al pipe del servicio: quien pueda hacerlo recibirá
/// conexiones de otros clientes.
#[tokio::main]
async fn impersonate() -> Result<(), Box<dyn Error>> {
    match ServerOptions::new().first_pipe_instance(false).create(PIPE) {
        Ok(_) => println!("PERMITIDO suplantar el pipe"),
        Err(error) => println!("DENEGADO suplantar el pipe ({error})"),
    }
    Ok(())
}
