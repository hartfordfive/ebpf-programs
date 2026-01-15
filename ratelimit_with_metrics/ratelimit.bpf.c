// ratelimit_8888_uid_metrics.bpf.c
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>

#define TARGET_PORT 8888
#define RATE_LIMIT_BYTES (100 * 1024) // 100 KB per second per UID
#define NSEC_PER_SEC 1000000000ULL
#define LOCAL_UID_MAX 1000

struct ratelimit_state {
    __u64 window_start_ns;
    __u64 bytes;
};

/* =========================
 * Rate limit state map
 * ========================= */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   // UID
    __type(value, struct ratelimit_state);
} ratelimit_map SEC(".maps");

/* =========================
 * Metrics maps (Prometheus)
 * ========================= */

/* Total bytes seen per UID */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   // UID
    __type(value, __u64);
} total_bytes_map SEC(".maps");

/* Total bytes dropped due to rate limiting per UID */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   // UID
    __type(value, __u64);
} dropped_bytes_map SEC(".maps");

/* Total bytes allowed (not dropped) per UID */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   // UID
    __type(value, __u64);
} allowed_bytes_map SEC(".maps");

/* =========================
 * Helpers
 * ========================= */

static __always_inline void inc_counter(void *map, __u32 uid, __u64 value)
{
    __u64 *counter = bpf_map_lookup_elem(map, &uid);
    if (counter) {
        __sync_fetch_and_add(counter, value);
    } else {
        bpf_map_update_elem(map, &uid, &value, BPF_ANY);
    }
}

// Returns 0 if limit has been reached, otherwise 1 is returned to allow
static __always_inline int check_rate_limit(__u32 uid, __u32 pkt_len)
{
    struct ratelimit_state *state;
    __u64 now = bpf_ktime_get_ns();

    state = bpf_map_lookup_elem(&ratelimit_map, &uid);
    if (!state) {
        struct ratelimit_state new_state = {
            .window_start_ns = now,
            .bytes = pkt_len,
        };
        bpf_map_update_elem(&ratelimit_map, &uid, &new_state, BPF_ANY);
        return 1;
    }

    if (now - state->window_start_ns > NSEC_PER_SEC) {
        state->window_start_ns = now;
        state->bytes = pkt_len;
        return 1;
    }

    if (state->bytes + pkt_len > RATE_LIMIT_BYTES) {
        return 0;
    }

    state->bytes += pkt_len;
    return 1;
}

/* =========================
 * Egress hook
 * ========================= */

SEC("cgroup_skb/egress")
int ratelimit_egress(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip = data;
    if ((void *)(ip + 1) > data_end)
        return 1;

    // Only localhost traffic (127.0.0.1)
    if (ip->daddr != htonl(0x7f000001))
        return 1;

    __u16 dport = 0;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return 1;
        dport = bpf_ntohs(tcp->dest);
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) > data_end)
            return 1;
        dport = bpf_ntohs(udp->dest);
    } else {
        return 1;
    }

    if (dport != TARGET_PORT)
        return 1;

    __u32 uid = (__u32)bpf_get_current_uid_gid();

    // Skip rate limiting for local/system UIDs
    if (uid < LOCAL_UID_MAX)
        return 1;

    /* =========================
     * Metrics accounting
     * ========================= */

    __u64 pkt_len = skb->len;

    // Total bytes seen
    inc_counter(&total_bytes_map, uid, pkt_len);

    if (!check_rate_limit(uid, pkt_len)) {
        // Dropped bytes
        inc_counter(&dropped_bytes_map, uid, pkt_len);
        return 0;
    }

    // Allowed bytes
    inc_counter(&allowed_bytes_map, uid, pkt_len);
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
