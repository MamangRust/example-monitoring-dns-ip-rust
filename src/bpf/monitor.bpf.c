#include <linux/bpf.h>
#include <linux/if_ether.h> 
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>  
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>  
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/socket.h>
#include <linux/icmp.h>

#define MAX_DNS_NAME_LEN 255
#define MAP_SIZE 10240

struct dns_event_t {
    __u32 pid;
    __u32 tid;
    char comm[16];
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    char query_name[MAX_DNS_NAME_LEN];
    __u16 query_type;
    __u64 timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} dns_events SEC(".maps");

struct network_event_t {
    __u32 pid;
    __u32 tid;
    char comm[16];
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u64 bytes;
    __u64 timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} network_events SEC(".maps");

static __always_inline void submit_dns_event(struct xdp_md *ctx,
                                           struct dns_event_t *event) {
    bpf_perf_event_output(ctx, &dns_events, BPF_F_CURRENT_CPU,
                         event, sizeof(*event));
}

static __always_inline void submit_network_event(struct __sk_buff *skb,
                                                struct network_event_t *event) {
    bpf_perf_event_output(skb, &network_events, BPF_F_CURRENT_CPU,
                         event, sizeof(*event));
}

SEC("tc")
int monitor_dns_packets(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;
    
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;
    
    if (ip->protocol != IPPROTO_UDP)
        return TC_ACT_OK;
    
    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_OK;
    
    // egress: src port 53 = DNS response, dst port 53 = DNS query
    if (udp->dest != bpf_htons(53) && udp->source != bpf_htons(53))
        return TC_ACT_OK;
    
    struct dns_event_t event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.src_ip = ip->saddr;
    event.dst_ip = ip->daddr;
    event.src_port = bpf_ntohs(udp->source);
    event.dst_port = bpf_ntohs(udp->dest);

    void *dns_data = (void *)(udp + 1);
    if (dns_data + 12 > data_end)
        return TC_ACT_OK;

    __u8 *dns_header = dns_data;
    if (dns_header[2] & 0x80)  // skip responses, only queries
        return TC_ACT_OK;

    __u8 *qname = dns_data + 12;
    int name_len = 0;
    int label_len = 0;

    #pragma unroll
    for (int i = 0; i < MAX_DNS_NAME_LEN; i++) {
        if (qname + i >= data_end)
            break;
        if (label_len == 0) {
            label_len = qname[i];
            if (label_len == 0) break;
            if (i > 0 && name_len < MAX_DNS_NAME_LEN - 1)
                event.query_name[name_len++] = '.';
        } else {
            if (name_len < MAX_DNS_NAME_LEN - 1)
                event.query_name[name_len++] = qname[i];
            label_len--;
        }
    }

    if (qname + name_len + 4 <= data_end)
        event.query_type = ((__u16)qname[name_len + 1] << 8) | qname[name_len + 2];

    bpf_perf_event_output(skb, &dns_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    return TC_ACT_OK;
}

SEC("tc")
int monitor_network_traffic(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;
    
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;
    
    struct network_event_t event = {};
    event.timestamp = bpf_ktime_get_ns();

    event.pid = 0;
    event.tid = 0;
    __builtin_memset(event.comm, 0, sizeof(event.comm));
    
    event.src_ip = ip->saddr;
    event.dst_ip = ip->daddr;
    event.protocol = ip->protocol;
    event.bytes = skb->len;
    
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_OK;
        event.src_port = bpf_ntohs(tcp->source);
        event.dst_port = bpf_ntohs(tcp->dest);
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) > data_end)
            return TC_ACT_OK;
        event.src_port = bpf_ntohs(udp->source);
        event.dst_port = bpf_ntohs(udp->dest);
    }
    
    submit_network_event(skb, &event);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";