# netband

**Per-process network bandwidth monitor for Linux, powered by eBPF.**

`netband` shows you *which processes* are sending and receiving the most
network traffic on your machine, in real time. Think of it as a lightweight,
process-attributed version of the bandwidth numbers you'd get from `iftop` or
`nload` — but grouped by process instead of by connection or interface.

```
PID      PROCESS              SENT       RECV      TOTAL
1337     firefox             0.482M    12.904M    13.386M
884      curl               10.221M     0.033M    10.254M
2051     Spotify             0.004M     1.772M     1.776M
```

## How it works

netband loads a small set of eBPF programs into the kernel and attaches them to
the root cgroup, so it observes traffic for every process on the host:

1. **`track_sock_create`** (`cgroup/sock_create`) — when a socket is created,
   it records `socket cookie → {PID, process name}`. This runs in process
   context, which is the reliable place to capture the owning PID.
2. **`count_egress` / `count_ingress`** (`cgroup_skb/egress|ingress`) — on every
   packet, it looks up the owner by socket cookie and accumulates the byte count
   into a per-PID map, one for each direction.
3. **`on_exit`** (`tracepoint/sched/sched_process_exit`) — removes a PID's
   entries when the process exits, keeping the maps clean.

The userspace Go program polls the per-PID maps every 2 seconds, computes the
byte delta since the last tick, converts it to megabits per second, and prints a
table sorted by total throughput. Traffic that can't be attributed to a socket
owner (for example, packets seen before the owner was recorded) is grouped under
PID `0` / `UNATTRIBUTED`.

## Requirements

- **Linux** with a reasonably recent kernel (cgroup v2 mounted at
  `/sys/fs/cgroup`, and eBPF/BTF support — kernel 5.8+ recommended).
- **Root privileges** (or `CAP_BPF` / `CAP_NET_ADMIN`) to load eBPF programs.
- **Go 1.26+** to build the userspace program.
- Only needed if you want to regenerate the eBPF bytecode: `clang`/`llvm` and
  `libbpf` headers (see [Regenerating the eBPF code](#regenerating-the-ebpf-code)).

The compiled eBPF objects (`netband_bpfel.o` / `netband_bpfeb.o`) and their Go
bindings are checked into the repository, so a plain `go build` works without a
BPF toolchain installed.

## Build & run

```bash
go build -o netband .
sudo ./netband
```

Press **Ctrl+C** to stop. netband detaches its eBPF programs on exit.

### Options

| Flag                | Default | Description                                          |
| ------------------- | ------- | ---------------------------------------------------- |
| `-interval <secs>`  | `2`     | Sampling interval in seconds.                        |
| `-json`             | off     | Emit newline-delimited JSON instead of the table.    |

With `-json`, each tick prints one JSON object to stdout (status messages go to
stderr), which pipes cleanly into tools like `jq`:

```bash
sudo ./netband -json -interval 1 | jq '.processes[0]'
```

```json
{
  "timestamp": "2025-01-01T12:00:00Z",
  "interval_seconds": 1,
  "processes": [
    { "pid": 884, "name": "curl", "sent_mbps": 10.221, "recv_mbps": 0.033, "total_mbps": 10.254 }
  ]
}
```

## Regenerating the eBPF code

The Go bindings and `.o` objects are generated from `bpf/netband.c` with
[`bpf2go`](https://github.com/cilium/ebpf). Regenerate them after editing the C
source:

```bash
go generate ./...
```

This requires `clang`, `llvm`, and the BPF headers (e.g. `libbpf-dev`) on your
system.

## Project layout

| Path                 | Description                                             |
| -------------------- | ------------------------------------------------------- |
| `main.go`            | Userspace: loads/attaches programs, polls maps, prints. |
| `bpf/netband.c`      | eBPF programs and maps.                                  |
| `bpf/vmlinux.h`      | Generated kernel type definitions (for CO-RE).          |
| `gen.go`             | `go:generate` directive for `bpf2go`.                   |
| `netband_bpf*.go`    | Generated Go bindings (do not edit).                    |
| `netband_bpf*.o`     | Compiled eBPF objects, embedded into the binary.        |

## Limitations

- Rates are averaged over the 2-second polling interval and measured at the
  socket/`skb` layer, so they won't exactly match link-layer counters.
- Short-lived processes may briefly land in `UNATTRIBUTED` if traffic is seen
  before their socket ownership is recorded.
- Linux-only, by design (it depends on cgroup and eBPF).

## License

The eBPF programs are declared `GPL` as required by the kernel. Add a top-level
license of your choice for the userspace code.
