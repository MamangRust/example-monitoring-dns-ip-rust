use std::mem::{MaybeUninit, ManuallyDrop};
use std::net::Ipv4Addr;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::convert::TryInto;

use anyhow::{bail, Context, Result};
use clap::Parser;
use libbpf_rs::skel::OpenSkel;
use libbpf_rs::skel::SkelBuilder;
use libbpf_rs::{ PerfBufferBuilder};
use libbpf_rs::{TcHook, TC_EGRESS, TC_INGRESS};
use plain::Plain;

mod bpf {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf/monitor.skel.rs"));
}


#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct DnsEvent {
    pub pid: u32,
    pub tid: u32,
    pub comm: [u8; 16],
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub query_name: [u8; 255],
    pub query_type: u16,
    pub _pad: [u8; 7],
    pub timestamp: u64,
}
unsafe impl Plain for DnsEvent {}

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct NetworkEvent {
    pub pid: u32,
    pub tid: u32,
    pub comm: [u8; 16],
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub _pad: [u8; 7],
    pub bytes: u64,
    pub timestamp: u64,
}
unsafe impl Plain for NetworkEvent {}

#[derive(Debug, Parser)]
struct Command {
    #[arg(short, long)]
    iface: String,
}

fn main() -> Result<()> {
    let opts = Command::parse();

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
    })?;

    let  skel_builder = bpf::MonitorSkelBuilder::default();

    let mut open_object = MaybeUninit::uninit();
    let open_skel = skel_builder.open(&mut open_object)?;

    let skel = open_skel.load()?;
    let mut skel = ManuallyDrop::new(skel);

    let ifindex = get_ifindex(&opts.iface)?;
    let ifindex_i32: i32 = ifindex
        .try_into()
        .context("interface index too large to fit into i32")?;

    let mut tc_hook_dns = TcHook::new(skel.progs.monitor_dns_packets.as_fd());
    tc_hook_dns.ifindex(ifindex_i32);
    tc_hook_dns.attach_point(TC_EGRESS);

    // Create the clsact qdisc first using tc_hook (ingress)
    let mut tc_hook_net = TcHook::new(skel.progs.monitor_network_traffic.as_fd());
    tc_hook_net.ifindex(ifindex_i32);
    tc_hook_net.attach_point(TC_INGRESS);

    if let Err(e) = tc_hook_net.create() {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);

        if errno != 17 && errno != 22 {
            return Err(e).context("Failed to create clsact qdisc");
        }
    }

    if let Err(e) = tc_hook_net.attach() {
        return Err(e).context(
            "Failed to attach network traffic TC program. Try running manually: sudo tc qdisc add dev <iface> clsact"
        );
    }
    println!("[*] Attached network traffic TC program to {} (ingress)", opts.iface);

    if let Err(e) = tc_hook_dns.attach() {
        return Err(e).context("Failed to attach DNS TC program to egress");
    }
    println!("[*] Attached DNS TC program to {} (egress)", opts.iface);

    let dns_pb = PerfBufferBuilder::new(&skel.maps.dns_events)
        .sample_cb(handle_dns_event)
        .build()
        .context("Failed to create DNS perf buffer")?;

    let net_pb = PerfBufferBuilder::new(&skel.maps.network_events)
        .sample_cb(handle_network_event)
        .build()
        .context("Failed to create Network perf buffer")?;

    println!("[*] Monitoring... Press Ctrl-C to stop.");

    while running.load(Ordering::SeqCst) {
        dns_pb.poll(Duration::from_millis(100))?;
        net_pb.poll(Duration::from_millis(100))?;
    }

    println!("\n[*] Detaching programs...");

    let mut tc_hook_net_detach = TcHook::new(skel.progs.monitor_network_traffic.as_fd());
    tc_hook_net_detach.ifindex(ifindex_i32);
    tc_hook_net_detach.attach_point(TC_INGRESS);
    let _ = tc_hook_net_detach.detach();

    let mut tc_hook_dns_detach = TcHook::new(skel.progs.monitor_dns_packets.as_fd());
    tc_hook_dns_detach.ifindex(ifindex_i32);
    tc_hook_dns_detach.attach_point(TC_EGRESS);
    let _ = tc_hook_dns_detach.detach();

    unsafe {
        ManuallyDrop::drop(&mut skel);
    }

    Ok(())
}

fn get_ifindex(iface: &str) -> Result<u32> {
    let c_str = std::ffi::CString::new(iface)?;
    let idx = unsafe { libc::if_nametoindex(c_str.as_ptr()) };
    if idx == 0 {
        bail!("Interface '{}' not found", iface);
    }
    Ok(idx)
}

fn handle_dns_event(_cpu: i32, data: &[u8]) {
    let mut event = std::mem::MaybeUninit::<DnsEvent>::uninit();
    let event_slice = unsafe {
        std::slice::from_raw_parts_mut(
            event.as_mut_ptr() as *mut u8,
            std::mem::size_of::<DnsEvent>(),
        )
    };
    if data.len() != event_slice.len() {
        eprintln!("Failed to parse DNS event: size mismatch (expected {}, got {})", event_slice.len(), data.len());
        return;
    }
    event_slice.copy_from_slice(data);
    let event = unsafe { event.assume_init() };

    let src_ip = event.src_ip;
    let dst_ip = event.dst_ip;
    let src_port = event.src_port;
    let dst_port = event.dst_port;
    let query_type = event.query_type;

    let src = Ipv4Addr::from(u32::from_be(src_ip));
    let dst = Ipv4Addr::from(u32::from_be(dst_ip));
    let sport = u16::from_be(src_port);
    let dport = u16::from_be(dst_port);

    let qname = std::ffi::CStr::from_bytes_until_nul(&event.query_name)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|_| format!("{:?}", event.query_name));

    println!(
        "[DNS] {}:{} -> {}:{} | Query: {} (Type: {})",
        src, sport, dst, dport, qname, query_type
    );
}

fn handle_network_event(_cpu: i32, data: &[u8]) {
    let mut event = std::mem::MaybeUninit::<NetworkEvent>::uninit();
    let event_slice = unsafe {
        std::slice::from_raw_parts_mut(
            event.as_mut_ptr() as *mut u8,
            std::mem::size_of::<NetworkEvent>(),
        )
    };
    if data.len() != event_slice.len() {
        eprintln!("Failed to parse Network event: size mismatch (expected {}, got {})", event_slice.len(), data.len());
        return;
    }
    event_slice.copy_from_slice(data);
    let event = unsafe { event.assume_init() };

    let src_ip = event.src_ip;
    let dst_ip = event.dst_ip;
    let src_port = event.src_port;
    let dst_port = event.dst_port;
    let protocol = event.protocol;
    let bytes = event.bytes;

    let src = Ipv4Addr::from(u32::from_be(src_ip));
    let dst = Ipv4Addr::from(u32::from_be(dst_ip));
    let sport = u16::from_be(src_port);
    let dport = u16::from_be(dst_port);

    let proto_str = match protocol {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "OTHER",
    };

    println!(
        "[NET] {}:{} -> {}:{} | Proto: {} | Bytes: {}",
        src, sport, dst, dport, proto_str, bytes
    );
}