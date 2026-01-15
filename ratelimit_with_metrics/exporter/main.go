package main

import (
	"log"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	totalBytesMapPath   = "/sys/fs/bpf/ratelimit/total_bytes_map"
	droppedBytesMapPath = "/sys/fs/bpf/ratelimit/dropped_bytes_map"
	allowedBytesMapPath = "/sys/fs/bpf/ratelimit/allowed_bytes_map"

	scrapeInterval = 2 * time.Second
)

/* =========================
 * Prometheus metrics
 * ========================= */

var (
	totalBytes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_uid_bytes_total",
			Help: "Total bytes seen per UID",
		},
		[]string{"uid", "username"},
	)

	droppedBytes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_uid_bytes_dropped_total",
			Help: "Total bytes dropped due to rate limiting per UID",
		},
		[]string{"uid", "username"},
	)

	allowedBytes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_uid_bytes_allowed_total",
			Help: "Total bytes allowed (not dropped) per UID",
		},
		[]string{"uid", "username"},
	)
)

/* =========================
 * UID → username cache
 * ========================= */

var (
	userCache     = make(map[uint32]string)
	userCacheLock sync.RWMutex
)

func lookupUsername(uid uint32) string {
	userCacheLock.RLock()
	if name, ok := userCache[uid]; ok {
		userCacheLock.RUnlock()
		return name
	}
	userCacheLock.RUnlock()

	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	username := "unknown"
	if err == nil && u.Username != "" {
		username = u.Username
	}

	userCacheLock.Lock()
	userCache[uid] = username
	userCacheLock.Unlock()

	return username
}

/* =========================
 * Helpers
 * ========================= */

func mustOpenMap(path string) *ebpf.Map {
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		log.Fatalf("failed to open pinned map %s: %v", path, err)
	}
	return m
}

func syncMapToGauge(m *ebpf.Map, g *prometheus.GaugeVec) {
	var (
		uid   uint32
		value uint64
	)

	iter := m.Iterate()
	for iter.Next(&uid, &value) {
		uidStr := strconv.FormatUint(uint64(uid), 10)
		username := lookupUsername(uid)
		g.WithLabelValues(uidStr, username).Set(float64(value))
	}

	if err := iter.Err(); err != nil {
		log.Printf("map iteration error: %v", err)
	}
}

/* =========================
 * Main
 * ========================= */

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("this exporter must run as root")
	}

	totalMap := mustOpenMap(totalBytesMapPath)
	droppedMap := mustOpenMap(droppedBytesMapPath)
	allowedMap := mustOpenMap(allowedBytesMapPath)

	defer totalMap.Close()
	defer droppedMap.Close()
	defer allowedMap.Close()

	prometheus.MustRegister(totalBytes)
	prometheus.MustRegister(droppedBytes)
	prometheus.MustRegister(allowedBytes)

	go func() {
		ticker := time.NewTicker(scrapeInterval)
		defer ticker.Stop()

		for range ticker.C {
			syncMapToGauge(totalMap, totalBytes)
			syncMapToGauge(droppedMap, droppedBytes)
			syncMapToGauge(allowedMap, allowedBytes)
		}
	}()

	http.Handle("/metrics", promhttp.Handler())
	log.Println("Prometheus exporter listening on :9100")
	log.Fatal(http.ListenAndServe(":9100", nil))
}
