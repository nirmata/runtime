
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define DEFAULT_DENY 1
#define LEARNING_MODE 2

#define DECISION_ALLOW 0
#define DECISION_DENY 1

#include <dnsname.h>

#define FAMILY_IPV4 4
#define FAMILY_IPV6 6

/* In practice, prefix length is at minimum 32 because its what controls
 * how many bits of an entry get read until it matches. And we always would
 * want to read the `family` field, which is 32 bits hence the 32 */
struct lpm_key {
    __u32 prefixlen;
    __u32 family;
    __u8 addr[16];
};

/* Padding-free by construction: a hash key is compared as raw bytes.
 * domain_id is 0 when the address was never seen in a snooped DNS answer. */
struct ip_event_key {
    __u32 family;
    __u8 daddr[16];
    __u32 decision;
    __u32 domain_id;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct lpm_key);
    __type(value, __u8);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} banned_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct lpm_key);
    __type(value, __u8);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} allowed_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} flags SEC(".maps");

/* 2048: the decision dimension can double the number of distinct keys. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, struct ip_event_key);
    __type(value, __u32);
} ip_events SEC(".maps");

/* A name absent here was never named by a policy; its answers can only reach
 * ip_observed_domain below. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct domain_key);
    __type(value, __u32);
} domain_ids SEC(".maps");

/* Written by the snooper, read by the egress program. LRU so a rotating answer
 * set evicts stale addresses instead of failing inserts. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} ip_domain SEC(".maps");

/* Names no policy names, learned from answers while the pod is observed. Kept
 * apart from domain_ids and ip_domain so an observed name can never take an
 * address away from a policy-named domain or evict one under churn. */
#define OBSERVED_DOMAIN_ID_BIT 0x80000000

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, struct domain_key);
    __type(value, __u32);
} observed_domain_ids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} ip_observed_domain SEC(".maps");

/* Network byte order throughout; 8 bytes with no padding. */
struct dns_query_key {
    __u32 resolver;
    __u16 port;
    __u16 txid;
};

/* Queries the observed pod sent, so an observed answer is only trusted when it
 * replies to one of them. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, struct dns_query_key);
    __type(value, __u8);
} dns_pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} allowed_domains SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} banned_domains SEC(".maps");

enum egress_stat {
    EGRESS_STAT_COUNT_MAP_FULL = 0,
    EGRESS_STAT_MAX = 1,
};

/* a single entry map that denotes that the event recording map failed because it's full */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, EGRESS_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");
