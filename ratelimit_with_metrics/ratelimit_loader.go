package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

const (
	bpfObject  = "./ratelimit.bpf.o"
	pinBase    = "/sys/fs/bpf/ratelimit"
	cgroupPath = "/sys/fs/cgroup"
	targetPort = 8888
)

type Config struct {
	TargetPort uint16
	Pad        uint16
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("must be run as root")
	}

	must(os.MkdirAll(pinBase, 0755))

	spec, err := ebpf.LoadCollectionSpec(bpfObject)
	must(err)

	coll, err := ebpf.NewCollection(spec)
	must(err)
	defer coll.Close()

	// Pin all maps
	for name, m := range coll.Maps {
		path := filepath.Join(pinBase, name)
		if err := m.Pin(path); err != nil && !os.IsExist(err) {
			log.Fatalf("pin map %s: %v", name, err)
		}
	}

	// Update config map
	cfgMap := coll.Maps["config_map"]
	var key uint32 = 0
	cfg := Config{TargetPort: targetPort}
	must(cfgMap.Put(key, cfg))

	// Attach program
	prog := coll.Programs["ratelimit"]

	cg, err := os.Open(cgroupPath)
	must(err)
	defer cg.Close()

	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: prog,
	})
	must(err)
	defer l.Close()

	log.Printf("eBPF ratelimiter attached (target_port=%d)", targetPort)

	select {}
}
