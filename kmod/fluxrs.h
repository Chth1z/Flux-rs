/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef FLUXRS_H
#define FLUXRS_H

#include <linux/types.h>
#include <linux/ioctl.h>
#include <linux/in6.h>
#ifndef FLUXRS_UAPI_ONLY
#include <linux/skbuff.h>
#include <net/netfilter/nf_tproxy.h>
#endif

#define FLUXRS_IOCTL_MAGIC 'F'

/* Lockstep `FLUX_UID_SELECTED_MAX` / `FLUX_LPM_MAX_ENTRIES` /
 * `FLUX_SELF_ADDR_MAX_ENTRIES` in bpf/include/flux_abi.h.
 */
#define FLUXRS_UID_SLOT_MAX 1024u
#define FLUXRS_LPM_MAX 65536u
#define FLUXRS_SELF_MAX 256u
#define FLUXRS_EGRESS_MAX 256u

#define FLUXRS_CIDR_BLACKLIST 0u
#define FLUXRS_CIDR_WHITELIST 1u
#define FLUXRS_BYPASS_RESERVED 1u
#define FLUXRS_BYPASS_POLICY 2u

#define FLUXRS_CLASS_OTHER 0u
#define FLUXRS_CLASS_WIFI 1u
#define FLUXRS_CLASS_CELLULAR 2u
#define FLUXRS_CLASS_DOWNSTREAM 3u

struct fluxrs_listeners {
	__be32 v4_addr;
	__be16 v4_port;
	__be16 pad0;
	struct in6_addr v6_addr;
	__be16 v6_port;
	__be16 pad1;
};

struct fluxrs_uids {
	__u32 count;
	__u32 uids[FLUXRS_UID_SLOT_MAX];
};

struct fluxrs_status {
	__u32 live;
	__u32 steal_ready;
	__u64 selected_seen;
	__u64 stolen;
	__u64 miss_listener;
	__u64 miss_queue;
	__u64 miss_prepare;
	__u64 miss_dst;
	__u64 miss_uplink;
	__u32 capture_wifi;
	__u32 capture_cellular;
	__u32 egress_map_count;
	__u32 pad0;
};

/* Header of FLUXRS_SET_BYPASS. Packed immediately after, in the same
 * userspace buffer: pfx4[v4_count], pfx6[v6_count], __be32 self4[self4_count],
 * in6_addr self6[self6_count]. The ioctl size encodes only this header.
 */
struct fluxrs_bypass {
	__u32 cidr_mode;
	__u32 v4_count;
	__u32 v6_count;
	__u32 self4_count;
	__u32 self6_count;
};

struct fluxrs_pfx4 {
	__be32 addr;
	__u8 prefixlen;
	__u8 tag;
	__u8 pad[2];
};

struct fluxrs_pfx6 {
	struct in6_addr addr;
	__u8 prefixlen;
	__u8 tag;
	__u8 pad[2];
};

struct fluxrs_class_ent {
	__u32 ifindex;
	__u8 cls;
	__u8 pad[3];
};

struct fluxrs_egress_map {
	__u32 count;
};

struct fluxrs_capture {
	__u32 wifi;
	__u32 cellular;
};

#define FLUXRS_SET_LISTENERS \
	_IOW(FLUXRS_IOCTL_MAGIC, 1, struct fluxrs_listeners)
#define FLUXRS_SET_UIDS _IOW(FLUXRS_IOCTL_MAGIC, 2, struct fluxrs_uids)
#define FLUXRS_CLEAR_UIDS _IO(FLUXRS_IOCTL_MAGIC, 3)
#define FLUXRS_GET_STATUS _IOR(FLUXRS_IOCTL_MAGIC, 4, struct fluxrs_status)
#define FLUXRS_SET_BYPASS _IOW(FLUXRS_IOCTL_MAGIC, 5, struct fluxrs_bypass)
#define FLUXRS_SET_EGRESS_MAP \
	_IOW(FLUXRS_IOCTL_MAGIC, 6, struct fluxrs_egress_map)
#define FLUXRS_SET_CAPTURE _IOW(FLUXRS_IOCTL_MAGIC, 7, struct fluxrs_capture)

#ifndef FLUXRS_UAPI_ONLY
typedef struct sock *(*fluxrs_get_sock_v4_t)(struct net *net, struct sk_buff *skb,
					     const u8 protocol, const __be32 saddr,
					     const __be32 daddr, const __be16 sport,
					     const __be16 dport,
					     const struct net_device *in,
					     const enum nf_tproxy_lookup_t lookup_type);

typedef struct sock *(*fluxrs_get_sock_v6_t)(struct net *net, struct sk_buff *skb,
					     int thoff, const u8 protocol,
					     const struct in6_addr *saddr,
					     const struct in6_addr *daddr,
					     const __be16 sport, const __be16 dport,
					     const struct net_device *in,
					     const enum nf_tproxy_lookup_t lookup_type);

typedef struct sock *(*fluxrs_tw4_t)(struct net *net, struct sk_buff *skb,
				     __be32 laddr, __be16 lport, struct sock *sk);

typedef struct sock *(*fluxrs_tw6_t)(struct sk_buff *skb, int tproto, int thoff,
				     struct net *net, const struct in6_addr *laddr,
				     const __be16 lport, struct sock *sk);

typedef __be32 (*fluxrs_laddr4_t)(struct sk_buff *skb, __be32 user_laddr,
				  __be32 daddr);

typedef const struct in6_addr *(*fluxrs_laddr6_t)(struct sk_buff *skb,
						  const struct in6_addr *user_laddr,
						  const struct in6_addr *daddr);

extern fluxrs_get_sock_v4_t fluxrs_get_sock_v4;
extern fluxrs_get_sock_v6_t fluxrs_get_sock_v6;
extern fluxrs_tw4_t fluxrs_tw4;
extern fluxrs_tw6_t fluxrs_tw6;
extern fluxrs_laddr4_t fluxrs_laddr4;
extern fluxrs_laddr6_t fluxrs_laddr6;

int fluxrs_sym_init(void);
void fluxrs_sym_exit(void);
bool fluxrs_sym_ready(void);

int fluxrs_hook_register(void);
void fluxrs_hook_unregister(void);
void fluxrs_set_live(bool live);
void fluxrs_set_listeners(const struct fluxrs_listeners *l);
int fluxrs_set_uids(const struct fluxrs_uids *u);
void fluxrs_clear_uids(void);
void fluxrs_get_status(struct fluxrs_status *s);

int fluxrs_set_bypass(void __user *arg);
bool fluxrs_policy_direct(struct sk_buff *skb, u8 pf);
void fluxrs_bypass_exit(void);

int fluxrs_set_egress_map(void __user *arg);
int fluxrs_set_capture(const struct fluxrs_capture *c);
void fluxrs_egress_exit(void);

int fluxrs_ctl_register(void);
void fluxrs_ctl_unregister(void);
#endif /* FLUXRS_UAPI_ONLY */

#endif
