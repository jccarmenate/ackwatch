//! Contra el Windows de verdad. Pasan con y sin administrador.

use std::net::{TcpListener, TcpStream, UdpSocket};

use vigia_engine::system::{Adapter, Socket};
use vigia_protocol::{Proto, TcpState};
use vigia_win::{adapters, tables};

fn mine() -> Vec<Socket> {
    let mut sockets = tables::sockets().unwrap();
    sockets.retain(|socket| socket.pid == Some(std::process::id()));
    sockets
}

fn assert_sees_listener_and_connection(address: &str) {
    let listener = TcpListener::bind(address).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let sockets = mine();
    let waiting = Socket {
        proto: Proto::Tcp,
        local: listener.local_addr().unwrap(),
        remote: None,
        state: Some(TcpState::Listen),
        pid: Some(std::process::id()),
    };
    assert!(sockets.contains(&waiting), "{sockets:?}");
    let connected = Socket {
        local: client.local_addr().unwrap(),
        remote: client.peer_addr().ok(),
        state: Some(TcpState::Established),
        ..waiting
    };
    assert!(sockets.contains(&connected), "{sockets:?}");
}

#[test]
fn sees_its_own_listener_and_connection() {
    assert_sees_listener_and_connection("127.0.0.1:0");
}

#[test]
fn sees_ipv6() {
    assert_sees_listener_and_connection("[::1]:0");
}

#[test]
fn sees_its_own_udp_socket() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let expected = Socket {
        proto: Proto::Udp,
        local: socket.local_addr().unwrap(),
        remote: None,
        state: None,
        pid: Some(std::process::id()),
    };
    assert!(mine().contains(&expected));
}

#[test]
fn adapters_include_the_loopback_address() {
    let adapters = adapters::adapters().unwrap();
    let local = |adapter: &&Adapter| adapter.addresses.iter().any(|a| a.is_loopback());
    assert!(!adapters.iter().find(local).unwrap().tunnel);
}

/// Cuánto cuesta leer las tablas: se hace dos veces por segundo.
#[test]
#[ignore = "release"]
fn sockets_cost() {
    let start = std::time::Instant::now();
    for _ in 0..100 {
        tables::sockets().unwrap();
    }
    let rows = tables::sockets().unwrap().len();
    println!(
        "sockets(): {:?} de media, {rows} filas",
        start.elapsed() / 100
    );
    let tunnels = adapters::adapters()
        .unwrap()
        .into_iter()
        .filter(|a| a.tunnel)
        .count();
    println!("túneles activos: {tunnels}");
}
