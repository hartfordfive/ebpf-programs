// ratelimit_uid_dynamic_port.bpf.c
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>

#define RATE_LIMIT_BYTES (100 * 1024) // 100 KB/s per UID
#define NSEC_PER_SEC 1000000000ULL
#define LOCAL_UID_MAX 1000

/* =========================
 * Config
 * ========================= */

struct config {
    __u16 target_port;
    __u16 pad; // struct field present only for struct alignment, not used otherwise
    __u32 rate_limit_bytes;
    __u32 local_uid_max;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} config_map SEC(".maps");

static __always_inline __u16 get_target_port(void)
{
    __u32 key = 0;
    struct config *cfg = bpf_map_lookup_elem(&config_map, &key);
    if (!cfg)
        return 0;
    return cfg->target_port;
}

/* =========================
 * Rate limit state
 * ========================= */

struct ratelimit_state {
    __u64 window_start_ns;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   // UID
    __type(value, struct ratelimit_state);
} ratelimit_map SEC(".maps");

/* =========================
 * Metrics maps
 * ========================= */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u64);
} total_bytes_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u64);
} dropped_bytes_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u64);
} allowed_bytes_map SEC(".maps");

/* =========================
 * Helpers
 * ========================= */

static __always_inline void inc_counter(void *map, __u32 uid, __u64 val)
{
    __u64 *v = bpf_map_lookup_elem(map, &uid);
    if (v)
        __sync_fetch_and_add(v, val);
    else
        bpf_map_update_elem(map, &uid, &val, BPF_ANY);
}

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

    if (state->bytes + pkt_len > RATE_LIMIT_BYTES)
        return 0;

    state->bytes += pkt_len;
    return 1;
}

/* =========================
 * Egress program
 * ========================= */

SEC("cgroup_skb/egress")
int ratelimit_egress(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip = data;
    if ((void *)(ip + 1) > data_end)
        return 1;

    // Only localhost traffic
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

    __u16 target_port = get_target_port();
    if (target_port == 0 || dport != target_port)
        return 1;

    __u32 uid = (__u32)bpf_get_current_uid_gid();

    if (uid < LOCAL_UID_MAX)
        return 1;

    __u64 pkt_len = skb->len;

    inc_counter(&total_bytes_map, uid, pkt_len);

    if (!check_rate_limit(uid, pkt_len)) {
        inc_counter(&dropped_bytes_map, uid, pkt_len);
        return 0;
    }

    inc_counter(&allowed_bytes_map, uid, pkt_len);
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
