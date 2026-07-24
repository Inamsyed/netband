// Package main implements netband, a CLI tool that uses eBPF to track
// per-process network throughput and prints a live table of the busiest
// processes.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Configurable at startup via command-line flags (see main).
var (
	intervalSeconds = 2.0
	jsonOutput      = false
)

// prevSample holds a PID's cumulative sent/recv bytes from the previous tick,
// used to compute per-tick deltas.
type prevSample struct {
	sent uint64
	recv uint64
}

var prev = make(map[uint32]prevSample)

type row struct {
	pid      uint32
	name     string
	sentMbps float64
	recvMbps float64
	total    float64
}

func main() {
	flag.Float64Var(&intervalSeconds, "interval", intervalSeconds,
		"sampling interval in seconds")
	flag.BoolVar(&jsonOutput, "json", jsonOutput,
		"emit newline-delimited JSON instead of a table")
	flag.Parse()

	if intervalSeconds <= 0 {
		fmt.Println("interval must be greater than 0")
		os.Exit(1)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Println("failed to remove memlock:", err)
		os.Exit(1)
	}

	objs := netbandObjects{}
	if err := loadNetbandObjects(&objs, nil); err != nil {
		fmt.Println("failed to load objects:", err)
		os.Exit(1)
	}
	defer objs.Close()

	sockLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    "/sys/fs/cgroup",
		Attach:  ebpf.AttachCGroupInetSockCreate,
		Program: objs.TrackSockCreate,
	})
	if err != nil {
		fmt.Println("failed to attach sock_create:", err)
		os.Exit(1)
	}
	defer sockLink.Close()

	egLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    "/sys/fs/cgroup",
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: objs.CountEgress,
	})
	if err != nil {
		fmt.Println("failed to attach egress:", err)
		os.Exit(1)
	}
	defer egLink.Close()

	inLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    "/sys/fs/cgroup",
		Attach:  ebpf.AttachCGroupInetIngress,
		Program: objs.CountIngress,
	})
	if err != nil {
		fmt.Println("failed to attach ingress:", err)
		os.Exit(1)
	}
	defer inLink.Close()

	exitLink, err := link.Tracepoint("sched", "sched_process_exit", objs.OnExit, nil)
	if err != nil {
		fmt.Println("failed to attach sched_process_exit:", err)
		os.Exit(1)
	}
	defer exitLink.Close()

	// Keep stdout pure JSON when requested; log status to stderr instead.
	if jsonOutput {
		fmt.Fprintln(os.Stderr, "netband running... press Ctrl+C to stop")
	} else {
		fmt.Println("netband running... press Ctrl+C to stop")
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)

	ticker := time.NewTicker(time.Duration(intervalSeconds * float64(time.Second)))
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			if !jsonOutput {
				fmt.Println("\nstopping.")
			}
			return
		case <-ticker.C:
			printRates(objs.EgressByPid, objs.IngressByPid)
		}
	}
}

// printRates reads the cumulative egress (sent) and ingress (recv) byte maps,
// computes the per-tick delta for each PID, converts it to Mbps, and prints
// a single table sorted by total throughput.
func printRates(egress, ingress *ebpf.Map) {
	curSent := readMap(egress)
	curRecv := readMap(ingress)

	// Union of all PIDs seen in either direction.
	pids := make(map[uint32]struct{})
	for pid := range curSent {
		pids[pid] = struct{}{}
	}
	for pid := range curRecv {
		pids[pid] = struct{}{}
	}

	var rows []row
	for pid := range pids {
		s := curSent[pid]
		r := curRecv[pid]
		p := prev[pid]

		dSent := deltaBytes(s.bytes, p.sent)
		dRecv := deltaBytes(r.bytes, p.recv)

		prev[pid] = prevSample{sent: s.bytes, recv: r.bytes}

		if dSent == 0 && dRecv == 0 {
			continue
		}

		name := "UNATTRIBUTED"
		if pid != 0 {
			// Prefer whichever direction actually recorded a name.
			if s.name != "" {
				name = s.name
			} else if r.name != "" {
				name = r.name
			}
		}

		sentMbps := bytesToMbps(dSent)
		recvMbps := bytesToMbps(dRecv)

		rows = append(rows, row{
			pid:      pid,
			name:     name,
			sentMbps: sentMbps,
			recvMbps: recvMbps,
			total:    sentMbps + recvMbps,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		return rows[i].total > rows[j].total
	})

	if jsonOutput {
		printRatesJSON(rows)
	} else {
		printRatesTable(rows)
	}

	// Drop PIDs that no longer exist in the kernel maps.
	for pid := range prev {
		if _, ok := pids[pid]; !ok {
			delete(prev, pid)
		}
	}
}

// printRatesTable renders the sorted rows as a human-readable table.
func printRatesTable(rows []row) {
	fmt.Printf("\n%-8s %-16s %10s %10s %10s\n",
		"PID", "PROCESS", "SENT", "RECV", "TOTAL")
	for _, r := range rows {
		fmt.Printf("%-8d %-16s %8.3fM %8.3fM %8.3fM\n",
			r.pid, r.name, r.sentMbps, r.recvMbps, r.total)
	}
}

// printRatesJSON emits one JSON object per tick (newline-delimited), suitable
// for piping into tools like jq.
func printRatesJSON(rows []row) {
	out := make([]jsonRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, jsonRow{
			PID:      r.pid,
			Name:     r.name,
			SentMbps: r.sentMbps,
			RecvMbps: r.recvMbps,
			Total:    r.total,
		})
	}
	sample := jsonSample{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		IntervalSeconds: intervalSeconds,
		Processes:       out,
	}
	if b, err := json.Marshal(sample); err == nil {
		fmt.Println(string(b))
	}
}

// jsonSample is one JSON record emitted per sampling tick.
type jsonSample struct {
	Timestamp       string    `json:"timestamp"`
	IntervalSeconds float64   `json:"interval_seconds"`
	Processes       []jsonRow `json:"processes"`
}

// jsonRow is a single process's throughput in a JSON sample.
type jsonRow struct {
	PID      uint32  `json:"pid"`
	Name     string  `json:"name"`
	SentMbps float64 `json:"sent_mbps"`
	RecvMbps float64 `json:"recv_mbps"`
	Total    float64 `json:"total_mbps"`
}

// sample holds one PID's cumulative bytes plus its in-kernel name.
type sample struct {
	bytes uint64
	name  string
}

// readMap iterates a per-PID netstat map into a Go map keyed by PID.
func readMap(m *ebpf.Map) map[uint32]sample {
	out := make(map[uint32]sample)
	var key uint32
	var st netbandNetstat
	iter := m.Iterate()
	for iter.Next(&key, &st) {
		out[key] = sample{bytes: st.Bytes, name: commToString(st.Comm)}
	}
	return out
}

// deltaBytes returns cur-prev, guarding against counter resets or PID reuse:
// if cur < prev, it counts from zero (Prometheus-style).
func deltaBytes(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// bytesToMbps converts a per-tick byte delta into megabits per second.
func bytesToMbps(b uint64) float64 {
	return float64(b) * 8 / 1e6 / intervalSeconds
}

// commToString converts the fixed-size, null-terminated C char array holding a
// process name into a Go string.
func commToString(c [16]int8) string {
	b := make([]byte, 0, 16)
	for _, ch := range c {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}
