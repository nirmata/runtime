// +build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "maps.h"

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD

struct iphdr {
    __u8  ihl_version;
    __u8  tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8  ttl;
    __u8  protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
};

struct ipv6hdr {
    __u8 priority_version;
    __u8 flow_lbl[3];
    __be16 payload_len;
    __u8 nexthdr;
    __u8 hop_limit;
    __u8 saddr[16];
    __u8 daddr[16];
};

// One translation unit, not a second bpf2go object: the snooper writes
// ip_domain and the egress program below reads it, and two objects would each
// get their own copy of every map.
#include "dns.c"

// The counter is __u32: a narrower lookup would only bump its low byte on
// little-endian and wrap at 255.
static __always_inline void record_ip_event(const struct lpm_key *dst, __u32 decision, __u32 domain_id)
{
    struct ip_event_key key = {};
    key.family = dst->family;
    __builtin_memcpy(key.daddr, dst->addr, sizeof(key.daddr));
    key.decision = decision;
    key.domain_id = domain_id;

    __u32 *val = bpf_map_lookup_elem(&ip_events, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
        return;
    }

    __u32 init_count = 1;
    if (bpf_map_update_elem(&ip_events, &key, &init_count, BPF_NOEXIST) != 0) {
        // lost the create race with another CPU: the entry exists now, add to it
        val = bpf_map_lookup_elem(&ip_events, &key);
        if (val) {
            __sync_fetch_and_add(val, 1);
            return;
        }
        __u32 stat = EGRESS_STAT_COUNT_MAP_FULL;
        __u64 *v = bpf_map_lookup_elem(&stats, &stat);
        if (v) {
            *v += 1; // per-CPU value, so no atomic
        }
    }
}

// Ordered decision -> record -> return, so no enforcement return can skip the
// observation branch.
SEC("cgroup_skb/egress")
int cgroup_egress(struct __sk_buff *skb)
{
    record_dns_query(skb);

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // a full-length probe: the trie resolves it against whatever prefix covers it
    struct lpm_key k = {};
    // 0 means the address never appeared in a snooped A record, so no domain
    // verdict applies and the id is never looked up.
    __u32 domain_id = 0;
    // names the destination on the observation only; never consulted for a verdict
    __u32 observed_id = 0;

    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = data;
        if ((void *)(ip + 1) > data_end)
            return 1;

        __u32 daddr = ip->daddr;
        /* shorter prefixes will still match, but we must do this to check if there is an entry for the exact address */
        k.prefixlen = 32 + 32; 
        k.family = FAMILY_IPV4;
        __builtin_memcpy(k.addr, &daddr, sizeof(daddr));

        __u32 *id = bpf_map_lookup_elem(&ip_domain, &daddr);
        if (id) {
            domain_id = *id;
        } else {
            id = bpf_map_lookup_elem(&ip_observed_domain, &daddr);
            if (id)
                observed_id = *id;
        }
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = data;
        if ((void *)(ip6 + 1) > data_end)
            return 1;

        k.prefixlen = 32 + 128;
        k.family = FAMILY_IPV6;
        __builtin_memcpy(k.addr, ip6->daddr, sizeof(k.addr));
    } else {
        return 1;
    }

    // read the flags
    __u32 zero_key = 0;
    __u8 *f = bpf_map_lookup_elem(&flags, &zero_key);

    // invalid state. it should always be present
    if (f == NULL) {
        return 3;
    };

    __u32 decision = DECISION_ALLOW;

    // if there's an explicit deny
    if (bpf_map_lookup_elem(&banned_ips, &k) != NULL || (domain_id && 
        bpf_map_lookup_elem(&banned_domains, &domain_id))) {
            decision = DECISION_DENY;
    }

    // if DEFAULT_DENY, and that IP/domain is not in the allow list
    if (*f & (1 << DEFAULT_DENY)) {
        if (bpf_map_lookup_elem(&allowed_ips, &k) == NULL &&
            !(domain_id && bpf_map_lookup_elem(&allowed_domains, &domain_id))) {
            decision = DECISION_DENY;
        }
    }

    if (*f & (1 << LEARNING_MODE)) {
        record_ip_event(&k, decision, domain_id ? domain_id : observed_id);
    }

    // 1 = pass, 0 = drop
    if (decision == DECISION_DENY) {
        return 0;
    }
    return 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
