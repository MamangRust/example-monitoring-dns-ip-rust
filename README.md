# eBPF-Powered DNS & Network Traffic Monitor (`monitoring-dns`)

A high-performance, ultra-low-overhead network and DNS tracking engine powered by **eBPF (Extended Berkeley Packet Filter)** in the Linux Kernel, with a safe, modern userspace controller written in **Rust** using **`libbpf-rs`** and **`libbpf-cargo`**.

The tool operates directly within the Linux Kernel's Traffic Control (TC) subsystem to dynamically intercept packets with zero-copy efficiency, streaming parsed telemetry (DNS Queries, Network Connections, Byte Counts, Protocols) up to userspace via asynchronous ring buffers.

---

## Features

*   **Real-time DNS Query Auditing (Egress)**: 
    *   Hooks into the Traffic Control **Egress** hook (`TC_EGRESS`) of the designated network interface.
    *   Inspects UDP outgoing packets bound for port `53`.
    *   Parses DNS query headers, extracting QNAMEs (domain names) and Query Types directly in the kernel space.
    *   Propagates structured records up to userspace via a fast `dns_events` Perf Map.
*   **Comprehensive Network Flow Tracking (Ingress)**:
    *   Hooks into the Traffic Control **Ingress** hook (`TC_INGRESS`).
    *   Parses IPv4 headers to isolate protocol types (TCP, UDP, ICMP, and others).
    *   Tracks packet sizes, connection endpoints (`src_ip:port` ➔ `dst_ip:port`), and timestamps.
    *   Propagates raw network statistics to userspace via a dedicated `network_events` Perf Map.
*   **Zero-Overhead Filtering**: Discards non-relevant packets immediately in the kernel before copying any memory to userspace.
*   **Graceful Subsystem Cleanup**: Automatically destroys the `clsact` queuing discipline (qdisc) and detaches filters upon receiving termination signals (`Ctrl-C`).

---

## Architecture Flow

```mermaid
graph TD
    classDef kernel fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,stroke-width:1.5px
    classDef userspace fill:#1e293b,stroke:#22d3ee,color:#cffafe,stroke-width:2px
    classDef map fill:#052e16,stroke:#4ade80,color:#dcfce7,stroke-width:1.5px
    classDef hardware fill:#0f172a,stroke:#38bdf8,color:#e0f2fe,stroke-width:2px

    subgraph UserSpace["Userspace (Rust Controller)"]
        CLI["Clap CLI Parser<br/>(Interface Flag: --iface)"]:::userspace
        SKEL["MonitorSkel Loader<br/>(libbpf-rs)"]:::userspace
        MD["ManuallyDrop Wrapper<br/>(Manual BPF lifecycle management)"]:::userspace
        POLL["Asynchronous PerfBuffer Poll<br/>(100ms interval)"]:::userspace
        PRINTER["Console Live Metrics Stream<br/>[DNS] & [NET] Logs"]:::userspace
        CLEAN["ManuallyDrop::drop(&mut skel)<br/>(Explicit detach & unload)"]:::userspace
    end

    subgraph KernelSpace["Linux Kernel Subsystem"]
        subgraph TC["Traffic Control Subsystem (clsact)"]
            INGRESS["TC Ingress Filter<br/>(monitor_network_traffic)"]:::kernel
            EGRESS["TC Egress Filter<br/>(monitor_dns_packets)"]:::kernel
        end

        subgraph BpfMaps["eBPF Shared Maps"]
            NET_MAPS[("BPF Perf Map<br/>(network_events)")]:::map
            DNS_MAPS[("BPF Perf Map<br/>(dns_events)")]:::map
        end
    end

    NIC["Physical Interface<br/>(e.g., wlp0s20f3 / eth0)"]:::hardware

    %% Traffic Flow
    NIC -->|Ingress RX Traffic| INGRESS
    EGRESS -->|Egress TX Traffic| NIC

    %% Maps Propagation
    INGRESS -->|Submit Network Events| NET_MAPS
    EGRESS -->|Submit DNS Events| DNS_MAPS

    %% Userspace Interaction
    SKEL -->|1. Open & Load| MD
    MD -->|2. Setup clsact & Attach Hooks| TC
    NET_MAPS -.->|3. Async Stream Events| POLL
    DNS_MAPS -.->|3. Async Stream Events| POLL
    POLL -->|4. Format & Map telemetry| PRINTER
    CLEAN -.->|5. Detach and unload on interrupt| TC
```

---

## Project Structure

```
monitoring-dns/
├── Cargo.toml                  # Cargo dependencies & build configuration
├── build.rs                    # libbpf-cargo skeleton compiler script
├── src/
│   ├── main.rs                 # Userspace Rust client, TC attachment, & telemetry printer
│   └── bpf/
│       ├── monitor.bpf.c       # Kernel-space eBPF C program (TC hooks)
│       └── monitor.skel.rs     # Generated Rust bindings for the BPF program
```

---

## Prerequisites

To build and run this application, ensure your environment meets the following specifications:

*   **Linux Kernel**: v5.8 or higher (recommends BTF support enabled, i.e. `/sys/kernel/btf/vmlinux` exists)
*   **Rust Toolchain**: Stable/Nightly Cargo & Rust
*   **System Libraries**:
    *   `clang` (v11+)
    *   `llvm`
    *   `libbpf-dev`
    *   `zlib1g-dev`
    *   `libelf-dev`

Install dependencies on Debian/Ubuntu systems:
```bash
sudo apt update
sudo apt install -y build-essential clang llvm libelf-dev libbpf-dev zlib1g-dev pkg-config
```

---

## Building & Running

### 1. Build the eBPF skeleton and Rust project
During compilation, `build.rs` will invoke `clang` to compile `monitor.bpf.c` into BPF bytecode, package it, and emit `monitor.skel.rs` containing type-safe Rust controls.

```bash
cargo build --release
```

### 2. Identify your active network interface
List your system's network interfaces to find the target interface (e.g. `wlp0s20f3` for Wi-Fi or `eth0` for Ethernet):

```bash
ip link show
```

### 3. Start monitoring (requires administrative privileges)
eBPF loading and TC hook injection require root permissions (`CAP_SYS_ADMIN` and `CAP_NET_ADMIN` capabilities):

```bash
sudo ./target/release/monitoring-dns --iface <your-interface-name>
```

For example:
```bash
sudo ./target/release/monitoring-dns --iface wlp0s20f3
```

---

## Live Output Reference

Upon starting, the monitor will stream live network metrics:

```text
[*] Attached network traffic TC program to wlp0s20f3 (ingress)
[*] Attached DNS TC program to wlp0s20f3 (egress)
[*] Monitoring... Press Ctrl-C to stop.

[NET] 192.168.1.15:443 -> 192.168.1.50:52410 | Proto: TCP | Bytes: 1450
[DNS] 192.168.1.50:53291 -> 8.8.8.8:53 | Query: google.com (Type: 1)
[NET] 8.8.8.8:53 -> 192.168.1.50:53291 | Proto: UDP | Bytes: 85
[NET] 142.251.12.100:80 -> 192.168.1.50:41258 | Proto: TCP | Bytes: 78
```

*   **`[NET]` logs**: Reveal ingress connection flows, protocols (`TCP`, `UDP`, `ICMP`, etc.), and packet payload sizes.
*   **`[DNS]` logs**: Capture outgoing queries, displaying target domain names and requested record types (e.g., `Type: 1` represents an `A` record).

---

## License

Distributed under the **MIT License**. Feel free to use, modify, and distribute this codebase for educational and operational telemetry systems.
