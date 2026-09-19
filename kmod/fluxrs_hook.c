/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * NF_INET_LOCAL_OUT classifier. Unselected floor is always:
 * live, skb->sk, sk_fullsock, sk_uid, binary search of the published
 * UID table, NF_ACCEPT. No L3 parse, no CIDR.
 *
 * Handoff is a compile-time stage (Makefile FLUXRS_STAGE), not an ioctl:
 *   0  classify only. Accidental insmod cannot steal (live=0 until fd).
 *   2  NF_STOLEN + worker kfree_skb. No tproxy, no deliver.
 *   3  worker: nf_tproxy lookup, sock_gen_put, kfree. No assign/deliver.
 *   4  skb_scrub_packet + assign_sock, then kfree. No ip_local_deliver.
 *   5  deliver without a local dst (falsified 2026-09-18, do not insmod).
 *   6  after scrub, attach loopback local dst, then deliver (product).
 *
 * Never call ip_local_deliver, netif_rx, or netif_receive_skb on the
 * LOCAL_OUT stack (2026-09-18 hang/reboot). Stages 2-4 must not deliver.
 */
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/atomic.h>
#include <linux/skbuff.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/sort.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <net/sock.h>
#include "fluxrs.h"

#ifndef FLUXRS_STAGE
#define FLUXRS_STAGE 6
#endif
#ifndef FLUXRS_ALLOW_STAGE_PROVE
#if FLUXRS_STAGE != 6
#error "product fluxrs.ko is FLUXRS_STAGE 6; set FLUXRS_ALLOW_STAGE_PROVE=1 only for a falsification build"
#endif
#endif

#define FLUXRS_OVERFLOWUID 65534

#if FLUXRS_STAGE >= 2
#include <linux/workqueue.h>
#include <linux/tcp.h>
#include <linux/netdevice.h>
#include <linux/err.h>
#include <net/dst.h>
#include <net/ip.h>
#include <net/ipv6.h>
#define FLUXRS_STEAL_QMAX 4096u
#endif

#if FLUXRS_STAGE >= 6
#include <net/route.h>
#include <net/ip6_route.h>
#endif

#if defined(FLUXRS_NOCFI) && FLUXRS_NOCFI
#define FLUXRS_CFI_WRAP __nocfi
#else
#define FLUXRS_CFI_WRAP
#endif

static atomic_t live = ATOMIC_INIT(0);
static atomic64_t selected_seen;
static atomic64_t stolen;
static atomic64_t miss_listener;
static atomic64_t miss_queue;
static atomic64_t miss_prepare;
static atomic64_t miss_dst;
static atomic64_t miss_uplink;
static atomic_t cap_wifi = ATOMIC_INIT(1);
static atomic_t cap_cell = ATOMIC_INIT(1);
static atomic_t capture_all = ATOMIC_INIT(1);

static u32 uid_sorted[FLUXRS_UID_SLOT_MAX];
static u32 uid_n;
static struct fluxrs_listeners listeners;
static bool listeners_set;

struct fluxrs_egress_live {
	u32 n;
	struct fluxrs_class_ent ent[FLUXRS_EGRESS_MAX];
};

static DEFINE_MUTEX(egress_mu);
static struct fluxrs_egress_live __rcu *egress_live;

#if FLUXRS_STAGE >= 2
static struct sk_buff_head steal_q;
static struct work_struct steal_work;
#endif

void fluxrs_set_live(bool on)
{
	atomic_set(&live, on ? 1 : 0);
	if (!on) {
		listeners_set = false;
		memset(&listeners, 0, sizeof(listeners));
		WRITE_ONCE(uid_n, 0);
#if FLUXRS_STAGE >= 2
		cancel_work_sync(&steal_work);
		skb_queue_purge(&steal_q);
#endif
	}
}

void fluxrs_set_listeners(const struct fluxrs_listeners *l)
{
	listeners = *l;
	listeners_set = l->v4_port != 0 || l->v6_port != 0;
}

void fluxrs_clear_uids(void)
{
	WRITE_ONCE(uid_n, 0);
}

static int cmp_uid(const void *a, const void *b)
{
	u32 va = *(const u32 *)a;
	u32 vb = *(const u32 *)b;

	if (va < vb)
		return -1;
	if (va > vb)
		return 1;
	return 0;
}

int fluxrs_set_uids(const struct fluxrs_uids *u)
{
	u32 *tmp;
	u32 n = 0;
	u32 i;

	if (u->count > ARRAY_SIZE(u->uids))
		return -EINVAL;
	tmp = kmalloc_array(FLUXRS_UID_SLOT_MAX, sizeof(*tmp), GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;
	for (i = 0; i < u->count; i++) {
		u32 uid = u->uids[i];

		if (uid == 0 || uid == FLUXRS_OVERFLOWUID)
			continue;
		tmp[n++] = uid;
	}
	if (n > 1)
		sort(tmp, n, sizeof(*tmp), cmp_uid, NULL);
	if (n > 1) {
		u32 o = 0;

		for (i = 1; i < n; i++) {
			if (tmp[i] != tmp[o])
				tmp[++o] = tmp[i];
		}
		n = o + 1;
	}
	WRITE_ONCE(uid_n, 0);
	if (n)
		memcpy(uid_sorted, tmp, n * sizeof(*tmp));
	WRITE_ONCE(uid_n, n);
	kfree(tmp);
	return 0;
}

void fluxrs_get_status(struct fluxrs_status *s)
{
	s->live = atomic_read(&live) ? 1 : 0;
#if FLUXRS_STAGE < 2
	s->steal_ready = 0;
#elif FLUXRS_STAGE == 2
	s->steal_ready = 1;
#else
	s->steal_ready = fluxrs_sym_ready() ? 1 : 0;
#endif
	s->selected_seen = atomic64_read(&selected_seen);
	s->stolen = atomic64_read(&stolen);
	s->miss_listener = atomic64_read(&miss_listener);
	s->miss_queue = atomic64_read(&miss_queue);
	s->miss_prepare = atomic64_read(&miss_prepare);
	s->miss_dst = atomic64_read(&miss_dst);
	s->miss_uplink = atomic64_read(&miss_uplink);
	s->capture_wifi = atomic_read(&cap_wifi) ? 1 : 0;
	s->capture_cellular = atomic_read(&cap_cell) ? 1 : 0;
	{
		const struct fluxrs_egress_live *map;

		rcu_read_lock();
		map = rcu_dereference(egress_live);
		s->egress_map_count = map ? map->n : 0;
		rcu_read_unlock();
	}
	s->pad0 = 0;
	(void)listeners_set;
}

static bool uid_selected(u32 uid)
{
	u32 lo = 0;
	u32 hi;

	if (uid == 0 || uid == FLUXRS_OVERFLOWUID)
		return false;
	hi = READ_ONCE(uid_n);
	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		u32 v = READ_ONCE(uid_sorted[mid]);

		if (v == uid)
			return true;
		if (v < uid)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

static int cmp_ifindex(const void *a, const void *b)
{
	u32 va = ((const struct fluxrs_class_ent *)a)->ifindex;
	u32 vb = ((const struct fluxrs_class_ent *)b)->ifindex;

	if (va < vb)
		return -1;
	if (va > vb)
		return 1;
	return 0;
}

static u8 egress_lookup(u32 ifindex)
{
	const struct fluxrs_egress_live *map;
	u32 lo = 0;
	u32 hi;
	u8 cls = FLUXRS_CLASS_OTHER;

	if (!ifindex)
		return FLUXRS_CLASS_OTHER;
	rcu_read_lock();
	map = rcu_dereference(egress_live);
	if (!map) {
		rcu_read_unlock();
		return FLUXRS_CLASS_OTHER;
	}
	hi = map->n;
	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		u32 v = map->ent[mid].ifindex;

		if (v == ifindex) {
			cls = map->ent[mid].cls;
			break;
		}
		if (v < ifindex)
			lo = mid + 1;
		else
			hi = mid;
	}
	rcu_read_unlock();
	return cls;
}

int fluxrs_set_capture(const struct fluxrs_capture *c)
{
	if ((c->wifi != 0 && c->wifi != 1) ||
	    (c->cellular != 0 && c->cellular != 1))
		return -EINVAL;
	atomic_set(&cap_wifi, c->wifi ? 1 : 0);
	atomic_set(&cap_cell, c->cellular ? 1 : 0);
	atomic_set(&capture_all, (c->wifi && c->cellular) ? 1 : 0);
	return 0;
}

int fluxrs_set_egress_map(void __user *arg)
{
	struct fluxrs_egress_map hdr;
	struct fluxrs_egress_live *next;
	struct fluxrs_egress_live *old;
	struct fluxrs_class_ent *ents;
	u32 i;

	if (copy_from_user(&hdr, arg, sizeof(hdr)))
		return -EFAULT;
	if (hdr.count > FLUXRS_EGRESS_MAX)
		return -EINVAL;
	next = kzalloc(sizeof(*next), GFP_KERNEL);
	if (!next)
		return -ENOMEM;
	if (hdr.count) {
		ents = kmalloc_array(hdr.count, sizeof(*ents), GFP_KERNEL);
		if (!ents) {
			kfree(next);
			return -ENOMEM;
		}
		if (copy_from_user(ents,
				   (char __user *)arg + sizeof(hdr),
				   hdr.count * sizeof(*ents))) {
			kfree(ents);
			kfree(next);
			return -EFAULT;
		}
		for (i = 0; i < hdr.count; i++) {
			if (ents[i].ifindex == 0 ||
			    ents[i].cls > FLUXRS_CLASS_DOWNSTREAM) {
				kfree(ents);
				kfree(next);
				return -EINVAL;
			}
		}
		if (hdr.count > 1)
			sort(ents, hdr.count, sizeof(*ents), cmp_ifindex,
			     NULL);
		for (i = 1; i < hdr.count; i++) {
			if (ents[i].ifindex == ents[i - 1].ifindex) {
				kfree(ents);
				kfree(next);
				return -EINVAL;
			}
		}
		next->n = hdr.count;
		memcpy(next->ent, ents, hdr.count * sizeof(*ents));
		kfree(ents);
	}
	mutex_lock(&egress_mu);
	old = rcu_dereference_protected(egress_live,
					lockdep_is_held(&egress_mu));
	rcu_assign_pointer(egress_live, next);
	mutex_unlock(&egress_mu);
	synchronize_rcu();
	kfree(old);
	return 0;
}

void fluxrs_egress_exit(void)
{
	struct fluxrs_egress_live *old;

	mutex_lock(&egress_mu);
	old = rcu_dereference_protected(egress_live,
					lockdep_is_held(&egress_mu));
	RCU_INIT_POINTER(egress_live, NULL);
	mutex_unlock(&egress_mu);
	synchronize_rcu();
	kfree(old);
	atomic_set(&cap_wifi, 1);
	atomic_set(&cap_cell, 1);
	atomic_set(&capture_all, 1);
}

/*
 * Keep in lockstep with crates/flux-core/src/cidr.rs FIXED_BYPASS_* plus
 * the ABI listener hosts and the live SET_LISTENERS addresses. User CIDR
 * and self-addr come from SET_BYPASS (fluxrs_policy_direct).
 */
static bool fluxrs_reserved_dest(struct sk_buff *skb, u8 pf)
{
	struct fluxrs_listeners l = listeners;

	if (pf == NFPROTO_IPV4) {
		u32 a = ntohl(ip_hdr(skb)->daddr);

		if (l.v4_port && ip_hdr(skb)->daddr == l.v4_addr)
			return true;
		if ((a & 0xff000000u) == 0x00000000u)
			return true;
		if ((a & 0xff000000u) == 0x0a000000u)
			return true;
		if ((a & 0xff000000u) == 0x7f000000u)
			return true;
		if ((a & 0xffff0000u) == 0xa9fe0000u)
			return true;
		if ((a & 0xfff00000u) == 0xac100000u)
			return true;
		if ((a & 0xffff0000u) == 0xc0a80000u)
			return true;
		if ((a & 0xf0000000u) == 0xe0000000u)
			return true;
		if (a == 0xffffffffu)
			return true;
		if (a == 0xc6336401u)
			return true;
		return false;
	}
	if (pf == NFPROTO_IPV6) {
		const struct in6_addr *d = &ipv6_hdr(skb)->daddr;
		u32 w0 = ntohl(d->s6_addr32[0]);
		u32 w1 = ntohl(d->s6_addr32[1]);
		u32 w2 = ntohl(d->s6_addr32[2]);
		u32 w3 = ntohl(d->s6_addr32[3]);

		if (l.v6_port && memcmp(d, &l.v6_addr, sizeof(*d)) == 0)
			return true;
		if (w0 == 0 && w1 == 0 && w2 == 0 && (w3 == 0 || w3 == 1))
			return true;
		if ((w0 & 0xfe000000u) == 0xfc000000u)
			return true;
		if ((w0 & 0xffc00000u) == 0xfe800000u)
			return true;
		if ((w0 & 0xff000000u) == 0xff000000u)
			return true;
		if (w0 == 0x20010db8u && w1 == 0x00000001u && w2 == 0 && w3 == 2)
			return true;
		return false;
	}
	return false;
}

#if FLUXRS_STAGE >= 2
static bool proto_stealable(u8 proto)
{
	return proto == IPPROTO_TCP || proto == IPPROTO_UDP;
}

static void fluxrs_drop(struct sk_buff *skb)
{
	kfree_skb(skb);
}

#if FLUXRS_STAGE >= 3
static const struct net_device *steal_in_dev(struct sk_buff *skb,
					     struct net *net)
{
	if (skb->dev)
		return skb->dev;
	if (skb_dst(skb) && skb_dst(skb)->dev)
		return skb_dst(skb)->dev;
	return net->loopback_dev;
}

static void FLUXRS_CFI_WRAP fluxrs_put_lookup(struct sock *sk)
{
	if (sk)
		sock_gen_put(sk);
}

static struct sock *FLUXRS_CFI_WRAP fluxrs_lookup_v4(struct sk_buff *skb,
						     struct net *net)
{
	const struct iphdr *iph = ip_hdr(skb);
	const struct net_device *in;
	struct fluxrs_listeners l;
	struct udphdr _hdr, *hp;
	struct sock *sk;
	__be32 laddr;
	__be16 lport;

	hp = skb_header_pointer(skb, ip_hdrlen(skb), sizeof(*hp), &_hdr);
	if (!hp)
		return NULL;
	l = listeners;
	if (!l.v4_port)
		return NULL;
	in = steal_in_dev(skb, net);
	if (!in)
		return NULL;
	sk = fluxrs_get_sock_v4(net, skb, iph->protocol, iph->saddr, iph->daddr,
				hp->source, hp->dest, in,
				NF_TPROXY_LOOKUP_ESTABLISHED);
	laddr = fluxrs_laddr4(skb, l.v4_addr, iph->daddr);
	lport = l.v4_port;
	if (sk && sk->sk_state == TCP_TIME_WAIT)
		sk = fluxrs_tw4(net, skb, laddr, lport, sk);
	else if (!sk)
		sk = fluxrs_get_sock_v4(net, skb, iph->protocol, iph->saddr,
					laddr, hp->source, lport, in,
					NF_TPROXY_LOOKUP_LISTENER);
	return sk;
}

static struct sock *FLUXRS_CFI_WRAP fluxrs_lookup_v6(struct sk_buff *skb,
						     struct net *net)
{
	const struct ipv6hdr *iph = ipv6_hdr(skb);
	const struct net_device *in;
	const struct in6_addr *laddr;
	struct fluxrs_listeners l;
	struct udphdr _hdr, *hp;
	struct sock *sk;
	__be16 lport;
	int thoff = 0;
	int tproto;

	tproto = ipv6_find_hdr(skb, &thoff, -1, NULL, NULL);
	if (tproto < 0)
		return NULL;
	hp = skb_header_pointer(skb, thoff, sizeof(*hp), &_hdr);
	if (!hp)
		return NULL;
	l = listeners;
	if (!l.v6_port)
		return NULL;
	in = steal_in_dev(skb, net);
	if (!in)
		return NULL;
	sk = fluxrs_get_sock_v6(net, skb, thoff, tproto, &iph->saddr,
				&iph->daddr, hp->source, hp->dest, in,
				NF_TPROXY_LOOKUP_ESTABLISHED);
	laddr = fluxrs_laddr6(skb, &l.v6_addr, &iph->daddr);
	lport = l.v6_port;
	if (sk && sk->sk_state == TCP_TIME_WAIT)
		sk = fluxrs_tw6(skb, tproto, thoff, net, &l.v6_addr, lport, sk);
	else if (!sk)
		sk = fluxrs_get_sock_v6(net, skb, thoff, tproto, &iph->saddr,
					laddr, hp->source, lport, in,
					NF_TPROXY_LOOKUP_LISTENER);
	return sk;
}
#endif /* stage >= 3 */

#if FLUXRS_STAGE >= 4
static bool fluxrs_prepare_rx(struct sk_buff *skb)
{
	if (skb_linearize(skb))
		return false;
	/*
	 * Superframes are split in fluxrs_steal_gso first. A leftover
	 * gso_size after linearize still makes skb_checksum_help hit
	 * skb_warn_bad_offload (§0.6.48), so reset stays.
	 */
	skb_gso_reset(skb);
	skb_scrub_packet(skb, false);
	if (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb))
		return false;
	skb->pkt_type = PACKET_HOST;
	return true;
}

#if FLUXRS_STAGE >= 5
/*
 * STAGE 5 called these with skb_dst == NULL after scrub and panicked
 * in ip6_protocol_deliver_rcu (0.6.39). STAGE 6 attaches a loopback
 * local dst first. This is not lo bounce: no netif_rx(lo), no iif-lo
 * rule. Second ip_rcv / dummy inject is rejected (0.6.40).
 */
static void fluxrs_deliver(struct sk_buff *skb, u8 family)
{
	if (!skb->dev)
		skb->dev = init_net.loopback_dev;
	local_bh_disable();
	if (family == NFPROTO_IPV4)
		ip_local_deliver(skb);
	else
		ip6_input(skb);
	local_bh_enable();
}
#endif

#if FLUXRS_STAGE >= 6
static bool fluxrs_attach_local_dst(struct sk_buff *skb, u8 family)
{
	struct net *net = skb->dev ? dev_net(skb->dev) : &init_net;
	struct net_device *dev = net->loopback_dev;
	struct dst_entry *dst;

	if (!dev)
		return false;
	skb->dev = dev;
	skb->skb_iif = dev->ifindex;

	if (family == NFPROTO_IPV4) {
		struct rtable *rt = ip_route_output(net, htonl(INADDR_LOOPBACK),
						    0, 0, 0);

		if (IS_ERR_OR_NULL(rt))
			return false;
		skb_dst_set(skb, &rt->dst);
		return true;
	}

	{
		struct flowi6 fl6 = {};

		fl6.daddr = in6addr_loopback;
		fl6.flowi6_oif = dev->ifindex;
		dst = ip6_route_output(net, NULL, &fl6);
		if (!dst || dst->error) {
			dst_release(dst);
			return false;
		}
		skb_dst_set(skb, dst);
		return true;
	}
}
#endif
#endif /* stage >= 4 */

#if FLUXRS_STAGE >= 4
static void FLUXRS_CFI_WRAP fluxrs_steal_one(struct sk_buff *skb);

/*
 * UDP_SEGMENT / TSO arrive as one TX superframe. linearize + gso_reset
 * made checksum_help succeed (§0.6.48) but delivered one jumbo UDP
 * datagram. TPROXY and QUIC need the original datagrams. Split in the
 * worker, then steal each segment. features=0 forces software segment.
 */
static void FLUXRS_CFI_WRAP fluxrs_steal_gso(struct sk_buff *orig)
{
	struct sk_buff *segs, *next;

	segs = skb_gso_segment(orig, 0);
	if (IS_ERR_OR_NULL(segs)) {
		atomic64_inc(&miss_prepare);
		fluxrs_drop(orig);
		return;
	}
	consume_skb(orig);
	while (segs) {
		next = segs->next;
		segs->next = NULL;
		if (unlikely(skb_is_gso(segs))) {
			atomic64_inc(&miss_prepare);
			fluxrs_drop(segs);
		} else {
			fluxrs_steal_one(segs);
		}
		segs = next;
	}
}
#endif

static void FLUXRS_CFI_WRAP fluxrs_steal_one(struct sk_buff *skb)
{
#if FLUXRS_STAGE >= 3
	struct net *net;
	struct sock *sk = NULL;
	u8 family;
#endif

	if (!atomic_read(&live)) {
		fluxrs_drop(skb);
		return;
	}
#if FLUXRS_STAGE >= 4
	if (skb_is_gso(skb)) {
		fluxrs_steal_gso(skb);
		return;
	}
#endif
#if FLUXRS_STAGE == 2
	atomic64_inc(&stolen);
	fluxrs_drop(skb);
	return;
#else
	if (!listeners_set || !fluxrs_sym_ready()) {
		atomic64_inc(&miss_listener);
		fluxrs_drop(skb);
		return;
	}
	net = skb->dev ? dev_net(skb->dev) : &init_net;
	switch (skb->protocol) {
	case htons(ETH_P_IP):
		family = NFPROTO_IPV4;
		rcu_read_lock();
		sk = fluxrs_lookup_v4(skb, net);
		rcu_read_unlock();
		break;
	case htons(ETH_P_IPV6):
		family = NFPROTO_IPV6;
		rcu_read_lock();
		sk = fluxrs_lookup_v6(skb, net);
		rcu_read_unlock();
		break;
	default:
		atomic64_inc(&miss_prepare);
		fluxrs_drop(skb);
		return;
	}
	if (!sk || !nf_tproxy_sk_is_transparent(sk)) {
		atomic64_inc(&miss_listener);
		fluxrs_drop(skb);
		return;
	}
#if FLUXRS_STAGE < 5
	(void)family;
#endif
#if FLUXRS_STAGE == 3
	fluxrs_put_lookup(sk);
	atomic64_inc(&stolen);
	fluxrs_drop(skb);
	return;
#endif
#if FLUXRS_STAGE >= 4
	if (!fluxrs_prepare_rx(skb)) {
		fluxrs_put_lookup(sk);
		atomic64_inc(&miss_prepare);
		fluxrs_drop(skb);
		return;
	}
#if FLUXRS_STAGE >= 6
	if (!fluxrs_attach_local_dst(skb, family)) {
		fluxrs_put_lookup(sk);
		atomic64_inc(&miss_dst);
		fluxrs_drop(skb);
		return;
	}
	/*
	 * TX TCP uses tcp_skb_cb in skb->cb; ip6_input_finish reads
	 * IP6CB(skb)->nhoff to dispatch. ip6_rcv_core would have set
	 * this; we skip it, so IPv6 TCP SYNs never reached tcp_v6_rcv
	 * (UDP IPv6 already had nhoff from ip6_xmit).
	 */
	if (family == NFPROTO_IPV4)
		memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
	if (family == NFPROTO_IPV6) {
		memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
		IP6CB(skb)->iif = skb->skb_iif;
		IP6CB(skb)->nhoff = offsetof(struct ipv6hdr, nexthdr);
		skb_set_transport_header(skb, sizeof(struct ipv6hdr));
	}
#endif
	nf_tproxy_assign_sock(skb, sk);
	atomic64_inc(&stolen);
#if FLUXRS_STAGE >= 5
	fluxrs_deliver(skb, family);
#else
	fluxrs_drop(skb);
#endif
#endif
#endif /* stage != 2 */
}

static void FLUXRS_CFI_WRAP fluxrs_steal_workfn(struct work_struct *work)
{
	struct sk_buff *skb;

	(void)work;
	while ((skb = skb_dequeue(&steal_q)))
		fluxrs_steal_one(skb);
}
#endif /* stage >= 2 */

static unsigned int fluxrs_local_out(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	struct sock *sk;
	u32 uid;
#if FLUXRS_STAGE >= 2
	u8 proto;
#endif

	(void)priv;
	if (!atomic_read(&live))
		return NF_ACCEPT;
	sk = skb->sk;
	if (!sk || !sk_fullsock(sk))
		return NF_ACCEPT;
	uid = __kuid_val(sk->sk_uid);
	if (uid == 0 || uid == FLUXRS_OVERFLOWUID)
		return NF_ACCEPT;
	if (!uid_selected(uid))
		return NF_ACCEPT;
	if (fluxrs_reserved_dest(skb, state->pf))
		return NF_ACCEPT;
	if (fluxrs_policy_direct(skb, state->pf))
		return NF_ACCEPT;
	if (!atomic_read(&capture_all)) {
		u8 cls = FLUXRS_CLASS_OTHER;

		if (state->out)
			cls = egress_lookup(state->out->ifindex);
		if (cls == FLUXRS_CLASS_WIFI && !atomic_read(&cap_wifi)) {
			atomic64_inc(&miss_uplink);
			return NF_ACCEPT;
		}
		if (cls == FLUXRS_CLASS_CELLULAR && !atomic_read(&cap_cell)) {
			atomic64_inc(&miss_uplink);
			return NF_ACCEPT;
		}
	}
	atomic64_inc(&selected_seen);
#if FLUXRS_STAGE < 2
	return NF_ACCEPT;
#else
	if (state->pf == NFPROTO_IPV4)
		proto = ip_hdr(skb)->protocol;
	else
		proto = ipv6_hdr(skb)->nexthdr;
	if (!proto_stealable(proto))
		return NF_ACCEPT;
#if FLUXRS_STAGE >= 3
	if (!listeners_set || !fluxrs_sym_ready())
		return NF_ACCEPT;
#endif
	if (skb_queue_len_lockless(&steal_q) >= FLUXRS_STEAL_QMAX) {
		atomic64_inc(&miss_queue);
		return NF_DROP;
	}
	skb_orphan(skb);
	skb_queue_tail(&steal_q, skb);
	schedule_work(&steal_work);
	return NF_STOLEN;
#endif
}

static struct nf_hook_ops fluxrs_ops[] = {
	{
		.hook = fluxrs_local_out,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_OUT,
		.priority = NF_IP_PRI_FILTER,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.hook = fluxrs_local_out,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_OUT,
		.priority = NF_IP6_PRI_FILTER,
	},
#endif
};

int fluxrs_hook_register(void)
{
#if FLUXRS_STAGE >= 2
	skb_queue_head_init(&steal_q);
	INIT_WORK(&steal_work, fluxrs_steal_workfn);
#endif
	return nf_register_net_hooks(&init_net, fluxrs_ops,
				     ARRAY_SIZE(fluxrs_ops));
}

void fluxrs_hook_unregister(void)
{
	nf_unregister_net_hooks(&init_net, fluxrs_ops, ARRAY_SIZE(fluxrs_ops));
#if FLUXRS_STAGE >= 2
	cancel_work_sync(&steal_work);
	skb_queue_purge(&steal_q);
#endif
	fluxrs_bypass_exit();
	fluxrs_egress_exit();
	pr_info("fluxrs: stage=%d seen=%llu stolen=%llu miss=%llu queue=%llu prepare=%llu dst=%llu uplink=%llu\n",
		FLUXRS_STAGE,
		(unsigned long long)atomic64_read(&selected_seen),
		(unsigned long long)atomic64_read(&stolen),
		(unsigned long long)atomic64_read(&miss_listener),
		(unsigned long long)atomic64_read(&miss_queue),
		(unsigned long long)atomic64_read(&miss_prepare),
		(unsigned long long)atomic64_read(&miss_dst),
		(unsigned long long)atomic64_read(&miss_uplink));
}
