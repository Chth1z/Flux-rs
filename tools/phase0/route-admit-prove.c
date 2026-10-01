// SPDX-License-Identifier: GPL-3.0-only
/*
 * Falsification probe for "the route is the admission".
 *
 * Question: can a selected UID's TCP/UDP reach a transparent listener with
 * its original L3/L4 headers using only kernel-native objects -- an
 * `ip rule uidrange + ipproto`, a `local default` route anchored on a
 * non-persistent TAP fd, loopback, and a BPF sk_lookup link -- with no
 * netfilter hook, no kernel module, no fwmark and no iptables?
 *
 *   route-admit-prove <probe-uid>   the falsification run
 *   route-admit-prove bench         what one extra rule costs a route lookup
 *
 * Blast radius (GOV-2.3). Creates, for the lifetime of this process only:
 *   - TAP netdevs `fluxpr0` / `fluxpr1` (no address, never carry a packet);
 *   - routes in tables 20270 / 20271 that die with those netdevs;
 *   - `ip rule` entries at pref 9100 matching ONE probe uid, tcp/udp only
 *     (`bench`: up to 1024 rules at pref 9101 for uids no process can hold);
 *   - transparent listeners on TEST-NET-2 / documentation addresses;
 *   - one sk_lookup link whose program is fenced to TEST-NET-3
 *     (203.0.113.0/24) and 2001:db8:ffff::/48, so it cannot select a socket
 *     for any real destination.
 * Sends packets only to those documentation prefixes, from the probe uid,
 * and every one of them is delivered locally. `bench` sends no packet at all:
 * it re-connects a UDP socket, which performs the route lookups and nothing
 * else.
 * Cleanup runs on exit, INT, TERM, HUP and ALRM. After SIGKILL the netdevs,
 * routes and link vanish with the fds; the rules stay but point at an empty
 * table, which is a no-op (that property is one of the things proven here).
 *
 * Does not touch netd rules, sysctls outside its own netdevs, iptables,
 * or the running fluxd. Prints no real address.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <linux/fib_rules.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef FRA_PROTOCOL
#define FRA_PROTOCOL 21
#endif
#ifndef FRA_IP_PROTO
#define FRA_IP_PROTO 22
#endif
#ifndef RTA_IP_PROTO
#define RTA_IP_PROTO 27
#endif
#ifndef IPV6_ORIGDSTADDR
#define IPV6_ORIGDSTADDR 74
#endif
#ifndef IPV6_RECVORIGDSTADDR
#define IPV6_RECVORIGDSTADDR IPV6_ORIGDSTADDR
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

#define ANCHOR_NAME "fluxpr0"
#define ANCHOR2_NAME "fluxpr1"
#define TABLE 20270u
#define TABLE2 20271u
#define RULE_PREF 9100u
#define BENCH_PREF 9101u
#define BENCH_UID_BASE 3000000u
#define BENCH_MAX 1024
#define OWNER_PROTO 0xf1 /* rtm_protocol / FRA_PROTOCOL identity */
#define LISTEN_PORT 61777

#define NSLOT 4 /* tcp4, udp4, tcp6, udp6 */
#define C_STEERED 0
#define C_MISS 4
#define C_ERR 8
#define NCOUNT 12

static int failures;
static int anchor_fd = -1;
static int rt_fd = -1;
static int link_fd = -1;
static int have_v6;
static uid_t probe_uid;
static int rules_added[2][2]; /* [family index][proto index] */
static int bench_rules;
static pid_t helper_pid;

#define PASS(...)                                                              \
	do {                                                                   \
		printf("PASS ");                                               \
		printf(__VA_ARGS__);                                           \
		printf("\n");                                                  \
	} while (0)
#define FAIL(...)                                                              \
	do {                                                                   \
		printf("FAIL ");                                               \
		printf(__VA_ARGS__);                                           \
		printf("\n");                                                  \
		failures++;                                                    \
	} while (0)
#define NOTE(...)                                                              \
	do {                                                                   \
		printf("NOTE ");                                               \
		printf(__VA_ARGS__);                                           \
		printf("\n");                                                  \
	} while (0)

/* ---------------------------------------------------------------- netlink */

struct nlreq {
	struct nlmsghdr nh;
	char body[1024];
};

static void nl_attr(struct nlmsghdr *nh, unsigned short type, const void *data,
		    size_t len)
{
	struct rtattr *rta =
		(struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));

	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(rta), data, len);
	nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

/* Sends one request and returns the kernel's errno (0 on ACK), or copies the
 * first non-error reply into `reply` when the request was a GET. */
static int nl_talk(struct nlmsghdr *nh, char *reply, size_t reply_cap,
		   size_t *reply_len)
{
	static unsigned int seq = 1;
	char buf[8192];
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	ssize_t n;

	nh->nlmsg_seq = ++seq;
	if (sendto(rt_fd, nh, nh->nlmsg_len, 0, (struct sockaddr *)&kernel,
		   sizeof(kernel)) < 0)
		return errno;
	for (;;) {
		struct nlmsghdr *r;

		n = recv(rt_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		for (r = (struct nlmsghdr *)buf; NLMSG_OK(r, (size_t)n);
		     r = NLMSG_NEXT(r, n)) {
			if (r->nlmsg_seq != seq)
				continue;
			if (r->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(r);

				return -e->error;
			}
			if (reply) {
				size_t len = r->nlmsg_len;

				if (len > reply_cap)
					len = reply_cap;
				memcpy(reply, r, len);
				if (reply_len)
					*reply_len = len;
				return 0;
			}
		}
	}
}

static int rule_op_at(int add, int family, uint8_t ipproto, uint32_t uid_lo,
		      uint32_t uid_hi, uint32_t pref)
{
	struct nlreq req;
	struct fib_rule_hdr *frh;
	struct fib_rule_uid_range range = { uid_lo, uid_hi };
	uint32_t table = TABLE;
	uint8_t owner = OWNER_PROTO;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*frh));
	req.nh.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
			     (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
	frh = NLMSG_DATA(&req.nh);
	frh->family = family;
	frh->action = FR_ACT_TO_TBL;
	frh->table = RT_TABLE_UNSPEC;
	nl_attr(&req.nh, FRA_PRIORITY, &pref, sizeof(pref));
	nl_attr(&req.nh, FRA_TABLE, &table, sizeof(table));
	nl_attr(&req.nh, FRA_UID_RANGE, &range, sizeof(range));
	nl_attr(&req.nh, FRA_IP_PROTO, &ipproto, sizeof(ipproto));
	nl_attr(&req.nh, FRA_PROTOCOL, &owner, sizeof(owner));
	return nl_talk(&req.nh, NULL, 0, NULL);
}

static int rule_op(int add, int family, uint8_t ipproto)
{
	return rule_op_at(add, family, ipproto, probe_uid, probe_uid,
			  RULE_PREF);
}

/* type RTN_LOCAL: `local <dst>/<len> dev <oif> src <prefsrc>`;
 * type RTN_THROW: `throw <dst>/<len>`. */
static int route_add(uint32_t table, int family, uint8_t type, const void *dst,
		     int dst_len, unsigned int oif, const void *prefsrc)
{
	struct nlreq req;
	struct rtmsg *rtm;
	size_t alen = family == AF_INET ? 4 : 16;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
	req.nh.nlmsg_type = RTM_NEWROUTE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
			     NLM_F_EXCL;
	rtm = NLMSG_DATA(&req.nh);
	rtm->rtm_family = family;
	rtm->rtm_dst_len = dst_len;
	rtm->rtm_table = RT_TABLE_UNSPEC;
	rtm->rtm_protocol = OWNER_PROTO;
	rtm->rtm_type = type;
	rtm->rtm_scope = type == RTN_LOCAL ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE;
	nl_attr(&req.nh, RTA_TABLE, &table, sizeof(table));
	if (dst_len)
		nl_attr(&req.nh, RTA_DST, dst, alen);
	if (oif)
		nl_attr(&req.nh, RTA_OIF, &oif, sizeof(oif));
	if (prefsrc)
		nl_attr(&req.nh, RTA_PREFSRC, prefsrc, alen);
	return nl_talk(&req.nh, NULL, 0, NULL);
}

static int route_del(uint32_t table, int family, uint8_t type, const void *dst,
		     int dst_len)
{
	struct nlreq req;
	struct rtmsg *rtm;
	size_t alen = family == AF_INET ? 4 : 16;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
	req.nh.nlmsg_type = RTM_DELROUTE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	rtm = NLMSG_DATA(&req.nh);
	rtm->rtm_family = family;
	rtm->rtm_dst_len = dst_len;
	rtm->rtm_table = RT_TABLE_UNSPEC;
	rtm->rtm_type = type;
	rtm->rtm_scope = RT_SCOPE_NOWHERE;
	nl_attr(&req.nh, RTA_TABLE, &table, sizeof(table));
	if (dst_len)
		nl_attr(&req.nh, RTA_DST, dst, alen);
	return nl_talk(&req.nh, NULL, 0, NULL);
}

struct route_answer {
	uint8_t type;
	unsigned int oif;
	uint32_t table;
	int has_src;
	uint8_t src[16];
};

/* Asks the kernel what an output flow would do: "ip route get <dst> uid <u>
 * ipproto <p> [oif <dev>]". The kernel fills in UDP when the protocol is
 * left out (v5.15 net/ipv4/route.c inet_rtm_getroute: `u8 ip_proto =
 * IPPROTO_UDP`), so "ask without a protocol" is not a neutral question. */
static int route_get(int family, const void *dst, uid_t uid, uint8_t ipproto,
		     unsigned int oif, struct route_answer *out)
{
	struct nlreq req;
	char reply[2048];
	size_t reply_len = 0;
	struct rtmsg *rtm;
	struct rtattr *rta;
	int rem, err;
	uint32_t u = uid;
	size_t alen = family == AF_INET ? 4 : 16;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
	req.nh.nlmsg_type = RTM_GETROUTE;
	req.nh.nlmsg_flags = NLM_F_REQUEST;
	rtm = NLMSG_DATA(&req.nh);
	rtm->rtm_family = family;
	rtm->rtm_dst_len = alen * 8;
	nl_attr(&req.nh, RTA_DST, dst, alen);
	nl_attr(&req.nh, RTA_UID, &u, sizeof(u));
	if (ipproto)
		nl_attr(&req.nh, RTA_IP_PROTO, &ipproto, sizeof(ipproto));
	if (oif)
		nl_attr(&req.nh, RTA_OIF, &oif, sizeof(oif));
	err = nl_talk(&req.nh, reply, sizeof(reply), &reply_len);
	if (err)
		return err;
	memset(out, 0, sizeof(*out));
	rtm = NLMSG_DATA((struct nlmsghdr *)reply);
	out->type = rtm->rtm_type;
	out->table = rtm->rtm_table;
	rem = (int)reply_len - (int)NLMSG_LENGTH(sizeof(*rtm));
	for (rta = RTM_RTA(rtm); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) {
		switch (rta->rta_type) {
		case RTA_OIF:
			memcpy(&out->oif, RTA_DATA(rta), sizeof(out->oif));
			break;
		case RTA_TABLE:
			memcpy(&out->table, RTA_DATA(rta), sizeof(out->table));
			break;
		case RTA_PREFSRC:
			out->has_src = 1;
			memcpy(out->src, RTA_DATA(rta), alen);
			break;
		}
	}
	return 0;
}

/* Counts, by dump: routes in table `match`, addresses on ifindex `match`,
 * or rules carrying our FRA_PROTOCOL. */
static int dump_count(int type, int family, unsigned int match)
{
	struct nlreq req;
	char buf[16384];
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	int count = 0, done = 0;
	static unsigned int seq = 0x40000000;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_type = type;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nh.nlmsg_seq = ++seq;
	if (type == RTM_GETROUTE) {
		struct rtmsg *rtm = NLMSG_DATA(&req.nh);

		req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
		rtm->rtm_family = family;
	} else if (type == RTM_GETRULE) {
		struct fib_rule_hdr *frh = NLMSG_DATA(&req.nh);

		req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*frh));
		frh->family = family;
	} else {
		struct ifaddrmsg *ifa = NLMSG_DATA(&req.nh);

		req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*ifa));
		ifa->ifa_family = family;
	}
	if (sendto(rt_fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&kernel,
		   sizeof(kernel)) < 0)
		return -1;
	while (!done) {
		ssize_t n = recv(rt_fd, buf, sizeof(buf), 0);
		struct nlmsghdr *r;

		if (n < 0)
			return -1;
		for (r = (struct nlmsghdr *)buf; NLMSG_OK(r, (size_t)n);
		     r = NLMSG_NEXT(r, n)) {
			struct rtattr *rta;
			int rem;

			if (r->nlmsg_seq != seq)
				continue;
			if (r->nlmsg_type == NLMSG_DONE ||
			    r->nlmsg_type == NLMSG_ERROR) {
				done = 1;
				break;
			}
			if (type == RTM_GETROUTE) {
				struct rtmsg *rtm = NLMSG_DATA(r);
				uint32_t table = rtm->rtm_table;

				rem = RTM_PAYLOAD(r);
				for (rta = RTM_RTA(rtm); RTA_OK(rta, rem);
				     rta = RTA_NEXT(rta, rem))
					if (rta->rta_type == RTA_TABLE)
						memcpy(&table, RTA_DATA(rta),
						       4);
				if (table == match)
					count++;
			} else if (type == RTM_GETRULE) {
				struct fib_rule_hdr *frh = NLMSG_DATA(r);

				rem = (int)r->nlmsg_len -
				      (int)NLMSG_LENGTH(sizeof(*frh));
				for (rta = (struct rtattr *)((char *)frh +
							     NLMSG_ALIGN(sizeof(
								     *frh)));
				     RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem))
					if (rta->rta_type == FRA_PROTOCOL &&
					    *(uint8_t *)RTA_DATA(rta) == match)
						count++;
			} else {
				struct ifaddrmsg *ifa = NLMSG_DATA(r);

				if (ifa->ifa_index == match)
					count++;
			}
		}
	}
	return count;
}

static int owned_rules(void)
{
	return dump_count(RTM_GETRULE, AF_INET, OWNER_PROTO) +
	       dump_count(RTM_GETRULE, AF_INET6, OWNER_PROTO);
}

/* ----------------------------------------------------------------- anchor */

/* A TAP with no address of either family, brought up. It exists so that
 * routes naming it disappear when the fd does. */
static int anchor_open(const char *name, unsigned int *ifindex)
{
	struct ifreq ifr;
	char path[128];
	int fd, ctl, sysctl_fd;

	fd = open("/dev/tun", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr)) {
		close(fd);
		return -1;
	}
	/* IN6_ADDR_GEN_MODE_NONE: no link-local address when it comes up, so
	 * the netdev stays invisible to getifaddrs(). */
	snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/addr_gen_mode",
		 name);
	sysctl_fd = open(path, O_WRONLY);
	if (sysctl_fd < 0 || write(sysctl_fd, "1", 1) != 1) {
		if (sysctl_fd >= 0)
			close(sysctl_fd);
		close(fd);
		return -1;
	}
	close(sysctl_fd);
	ctl = socket(AF_INET, SOCK_DGRAM, 0);
	ioctl(ctl, SIOCGIFFLAGS, &ifr);
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(ctl, SIOCSIFFLAGS, &ifr)) {
		close(ctl);
		close(fd);
		return -1;
	}
	close(ctl);
	*ifindex = if_nametoindex(name);
	return fd;
}

/* -------------------------------------------------------------------- bpf */

static long bpf(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int map_create(uint32_t type, uint32_t key, uint32_t value,
		      uint32_t max, const char *name)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = type;
	attr.key_size = key;
	attr.value_size = value;
	attr.max_entries = max;
	strncpy(attr.map_name, name, sizeof(attr.map_name) - 1);
	return (int)bpf(BPF_MAP_CREATE, &attr);
}

static int map_update(int fd, const void *key, const void *value)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = fd;
	attr.key = (uint64_t)(uintptr_t)key;
	attr.value = (uint64_t)(uintptr_t)value;
	attr.flags = BPF_ANY;
	return (int)bpf(BPF_MAP_UPDATE_ELEM, &attr);
}

static int map_lookup(int fd, const void *key, void *value)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = fd;
	attr.key = (uint64_t)(uintptr_t)key;
	attr.value = (uint64_t)(uintptr_t)value;
	return (int)bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

/* A label-resolving assembler, so no jump offset is counted by hand. */
#define MAX_INSN 256
#define MAX_LABEL 32
struct assembler {
	struct bpf_insn insn[MAX_INSN];
	int n;
	int label_at[MAX_LABEL];
	struct {
		int at;
		int label;
	} fix[MAX_INSN];
	int nfix;
};

static void emit(struct assembler *a, uint8_t code, uint8_t dst, uint8_t src,
		 int16_t off, int32_t imm)
{
	struct bpf_insn *i = &a->insn[a->n++];

	i->code = code;
	i->dst_reg = dst;
	i->src_reg = src;
	i->off = off;
	i->imm = imm;
}

static void place(struct assembler *a, int label)
{
	a->label_at[label] = a->n;
}

static void jump(struct assembler *a, uint8_t code, uint8_t dst, int32_t imm,
		 int label)
{
	a->fix[a->nfix].at = a->n;
	a->fix[a->nfix].label = label;
	a->nfix++;
	emit(a, code, dst, 0, 0, imm);
}

static void resolve(struct assembler *a)
{
	int i;

	for (i = 0; i < a->nfix; i++) {
		int at = a->fix[i].at;

		a->insn[at].off =
			(int16_t)(a->label_at[a->fix[i].label] - at - 1);
	}
}

#define R0 0
#define R1 1
#define R2 2
#define R3 3
#define R6 6
#define R7 7
#define R8 8
#define R9 9
#define FP 10

#define MOV_REG(d, s) emit(a, BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define MOV_IMM(d, v) emit(a, BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, v)
#define ADD_IMM(d, v) emit(a, BPF_ALU64 | BPF_ADD | BPF_K, d, 0, 0, v)
#define AND_IMM(d, v) emit(a, BPF_ALU64 | BPF_AND | BPF_K, d, 0, 0, v)
#define LD_W(d, s, o) emit(a, BPF_LDX | BPF_MEM | BPF_W, d, s, o, 0)
#define LD_DW(d, s, o) emit(a, BPF_LDX | BPF_MEM | BPF_DW, d, s, o, 0)
#define ST_W(d, o, s) emit(a, BPF_STX | BPF_MEM | BPF_W, d, s, o, 0)
#define ST_DW(d, o, s) emit(a, BPF_STX | BPF_MEM | BPF_DW, d, s, o, 0)
#define CALL(id) emit(a, BPF_JMP | BPF_CALL, 0, 0, 0, id)
#define EXIT() emit(a, BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
/* 32-bit compares: a 64-bit JMP sign-extends its immediate, so an address
 * word with the top bit set would never compare equal. */
#define JEQ(d, v, l) jump(a, BPF_JMP32 | BPF_JEQ | BPF_K, d, v, l)
#define JNE(d, v, l) jump(a, BPF_JMP32 | BPF_JNE | BPF_K, d, v, l)
/* Pointer-or-NULL tests must stay 64-bit. */
#define JNULL(d, l) jump(a, BPF_JMP | BPF_JEQ | BPF_K, d, 0, l)
#define JNONNULL(d, l) jump(a, BPF_JMP | BPF_JNE | BPF_K, d, 0, l)
#define JA(l) jump(a, BPF_JMP | BPF_JA, 0, 0, l)

static void ld_map(struct assembler *a, uint8_t dst, int fd)
{
	emit(a, BPF_LD | BPF_IMM | BPF_DW, dst, BPF_PSEUDO_MAP_FD, 0, fd);
	emit(a, 0, 0, 0, 0, 0);
}

/* counters[index_in_r1] += 1; clobbers r0-r5. */
static void count_r1(struct assembler *a, int counters, int skip)
{
	ST_W(FP, -24, R1);
	ld_map(a, R1, counters);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -24);
	CALL(BPF_FUNC_map_lookup_elem);
	JNULL(R0, skip);
	LD_DW(R1, R0, 0);
	ADD_IMM(R1, 1);
	ST_DW(R0, 0, R1);
	place(a, skip);
}

enum {
	L_V4,
	L_V6,
	L_V4_FROM_US,
	L_PROTO,
	L_SLOT,
	L_MISS,
	L_ERR,
	L_PASS,
	L_C0,
	L_C1,
	L_C2,
};

/*
 * The predicate, in words: a packet that reached local socket lookup, whose
 * destination is not an address of this device, and whose source is. Only a
 * `local` route for a foreign destination produces that. The fence on the
 * documentation prefixes exists for this probe only.
 */
static int build_program(struct assembler *a, int self4, int self6,
			 int listeners, int counters)
{
	int w;

	memset(a, 0, sizeof(*a));
	MOV_REG(R6, R1);
	LD_W(R1, R6, offsetof(struct bpf_sk_lookup, family));
	JEQ(R1, AF_INET, L_V4);
	JEQ(R1, AF_INET6, L_V6);
	JA(L_PASS);

	place(a, L_V4);
	LD_W(R8, R6, offsetof(struct bpf_sk_lookup, local_ip4));
	MOV_REG(R1, R8);
	AND_IMM(R1, 0x00ffffff);
	JNE(R1, 0x007100cb, L_PASS); /* fence: 203.0.113.0/24 */
	ST_W(FP, -4, R8);
	ld_map(a, R1, self4);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -4);
	CALL(BPF_FUNC_map_lookup_elem);
	JNONNULL(R0, L_PASS); /* destination is ours: not a diverted flow */
	LD_W(R8, R6, offsetof(struct bpf_sk_lookup, remote_ip4));
	MOV_REG(R1, R8);
	AND_IMM(R1, 0xff);
	JEQ(R1, 127, L_V4_FROM_US);
	ST_W(FP, -4, R8);
	ld_map(a, R1, self4);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -4);
	CALL(BPF_FUNC_map_lookup_elem);
	JNULL(R0, L_PASS); /* source is not this device */
	place(a, L_V4_FROM_US);
	MOV_IMM(R7, 0);
	JA(L_PROTO);

	place(a, L_V6);
	for (w = 0; w < 4; w++) {
		LD_W(R1, R6,
		     offsetof(struct bpf_sk_lookup, local_ip6) + 4 * w);
		ST_W(FP, -16 + 4 * w, R1);
	}
	LD_W(R1, FP, -16);
	JNE(R1, (int32_t)0xb80d0120, L_PASS); /* fence: 2001:db8:ffff::/48 */
	LD_W(R1, FP, -12);
	AND_IMM(R1, 0x0000ffff);
	JNE(R1, 0x0000ffff, L_PASS);
	ld_map(a, R1, self6);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -16);
	CALL(BPF_FUNC_map_lookup_elem);
	JNONNULL(R0, L_PASS);
	for (w = 0; w < 4; w++) {
		LD_W(R1, R6,
		     offsetof(struct bpf_sk_lookup, remote_ip6) + 4 * w);
		ST_W(FP, -16 + 4 * w, R1);
	}
	ld_map(a, R1, self6);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -16);
	CALL(BPF_FUNC_map_lookup_elem);
	JNULL(R0, L_PASS);
	MOV_IMM(R7, 2);

	place(a, L_PROTO);
	LD_W(R1, R6, offsetof(struct bpf_sk_lookup, protocol));
	JEQ(R1, IPPROTO_TCP, L_SLOT);
	JNE(R1, IPPROTO_UDP, L_PASS);
	ADD_IMM(R7, 1);

	place(a, L_SLOT);
	ST_W(FP, -20, R7);
	ld_map(a, R1, listeners);
	MOV_REG(R2, FP);
	ADD_IMM(R2, -20);
	CALL(BPF_FUNC_map_lookup_elem);
	JNULL(R0, L_MISS);
	MOV_REG(R8, R0);
	MOV_REG(R1, R6);
	MOV_REG(R2, R8);
	MOV_IMM(R3, 0);
	CALL(BPF_FUNC_sk_assign);
	MOV_REG(R9, R0);
	MOV_REG(R1, R8);
	CALL(BPF_FUNC_sk_release);
	JNE(R9, 0, L_ERR);
	MOV_REG(R1, R7);
	ADD_IMM(R1, C_STEERED);
	count_r1(a, counters, L_C0);
	JA(L_PASS);

	place(a, L_MISS);
	MOV_REG(R1, R7);
	ADD_IMM(R1, C_MISS);
	count_r1(a, counters, L_C1);
	JA(L_PASS);

	place(a, L_ERR);
	MOV_REG(R1, R7);
	ADD_IMM(R1, C_ERR);
	count_r1(a, counters, L_C2);

	place(a, L_PASS);
	MOV_IMM(R0, SK_PASS);
	EXIT();
	resolve(a);
	return a->n;
}

static int prog_load(struct assembler *a)
{
	static char log[65536];
	union bpf_attr attr;
	int fd;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_SK_LOOKUP;
	attr.expected_attach_type = BPF_SK_LOOKUP;
	attr.insn_cnt = a->n;
	attr.insns = (uint64_t)(uintptr_t)a->insn;
	attr.license = (uint64_t)(uintptr_t) "GPL";
	attr.log_buf = (uint64_t)(uintptr_t)log;
	attr.log_size = sizeof(log);
	attr.log_level = 1;
	strncpy(attr.prog_name, "flux_steer", sizeof(attr.prog_name) - 1);
	fd = (int)bpf(BPF_PROG_LOAD, &attr);
	if (fd < 0) {
		int saved = errno;
		size_t len = strlen(log);

		/* The tail names the rejected instruction. */
		printf("VERIFIER errno=%d\n%s\n", saved,
		       len > 3000 ? log + len - 3000 : log);
		errno = saved;
	}
	return fd;
}

static int link_create(int prog)
{
	union bpf_attr attr;
	int netns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	int fd;

	if (netns < 0)
		return -1;
	memset(&attr, 0, sizeof(attr));
	attr.link_create.prog_fd = prog;
	attr.link_create.target_fd = netns;
	attr.link_create.attach_type = BPF_SK_LOOKUP;
	fd = (int)bpf(BPF_LINK_CREATE, &attr);
	close(netns);
	return fd;
}

static uint64_t counter_sum(int counters, uint32_t index)
{
	long ncpu = sysconf(_SC_NPROCESSORS_CONF);
	uint64_t values[64] = { 0 }, sum = 0;
	long c;

	if (ncpu > 64 || map_lookup(counters, &index, values))
		return 0;
	for (c = 0; c < ncpu; c++)
		sum += values[c];
	return sum;
}

/* ------------------------------------------------------------- self addrs */

static int fill_self(int self4, int self6)
{
	struct nlreq req;
	char buf[16384];
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct ifaddrmsg *ifa;
	int n4 = 0, n6 = 0, done = 0;
	uint32_t one = 1;
	static unsigned int seq = 0x20000000;

	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(*ifa));
	req.nh.nlmsg_type = RTM_GETADDR;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nh.nlmsg_seq = ++seq;
	if (sendto(rt_fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&kernel,
		   sizeof(kernel)) < 0)
		return -1;
	while (!done) {
		ssize_t n = recv(rt_fd, buf, sizeof(buf), 0);
		struct nlmsghdr *r;

		if (n < 0)
			return -1;
		for (r = (struct nlmsghdr *)buf; NLMSG_OK(r, (size_t)n);
		     r = NLMSG_NEXT(r, n)) {
			struct rtattr *rta;
			int rem;

			if (r->nlmsg_seq != seq)
				continue;
			if (r->nlmsg_type == NLMSG_DONE ||
			    r->nlmsg_type == NLMSG_ERROR) {
				done = 1;
				break;
			}
			ifa = NLMSG_DATA(r);
			rem = IFA_PAYLOAD(r);
			for (rta = IFA_RTA(ifa); RTA_OK(rta, rem);
			     rta = RTA_NEXT(rta, rem)) {
				if (ifa->ifa_family == AF_INET &&
				    (rta->rta_type == IFA_LOCAL ||
				     rta->rta_type == IFA_BROADCAST)) {
					map_update(self4, RTA_DATA(rta), &one);
					n4++;
				}
				if (ifa->ifa_family == AF_INET6 &&
				    rta->rta_type == IFA_ADDRESS) {
					map_update(self6, RTA_DATA(rta), &one);
					n6++;
				}
			}
		}
	}
	NOTE("self-address maps: %d v4 entries, %d v6 entries", n4, n6);
	return 0;
}

/* -------------------------------------------------------------- listeners */

static int listener(int family, int type, const char *addr, int port)
{
	int fd = socket(family, type | SOCK_CLOEXEC, 0);
	int one = 1;

	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (family == AF_INET) {
		struct sockaddr_in a = { .sin_family = AF_INET,
					 .sin_port = htons(port) };

		inet_pton(AF_INET, addr, &a.sin_addr);
		if (setsockopt(fd, SOL_IP, IP_TRANSPARENT, &one, sizeof(one)))
			goto fail;
		if (type == SOCK_DGRAM &&
		    setsockopt(fd, SOL_IP, IP_RECVORIGDSTADDR, &one,
			       sizeof(one)))
			goto fail;
		if (bind(fd, (struct sockaddr *)&a, sizeof(a)))
			goto fail;
	} else {
		struct sockaddr_in6 a = { .sin6_family = AF_INET6,
					  .sin6_port = htons(port) };

		inet_pton(AF_INET6, addr, &a.sin6_addr);
		setsockopt(fd, SOL_IPV6, IPV6_V6ONLY, &one, sizeof(one));
		if (setsockopt(fd, SOL_IPV6, IPV6_TRANSPARENT, &one,
			       sizeof(one)))
			goto fail;
		if (type == SOCK_DGRAM &&
		    setsockopt(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, &one,
			       sizeof(one)))
			goto fail;
		if (bind(fd, (struct sockaddr *)&a, sizeof(a)))
			goto fail;
	}
	if (type == SOCK_STREAM && listen(fd, 16))
		goto fail;
	return fd;
fail:
	close(fd);
	return -1;
}

/* ---------------------------------------------------------------- cleanup */

static void cleanup(void)
{
	static int ran;
	int f, p, i;

	if (ran)
		return;
	ran = 1;
	if (helper_pid > 0)
		kill(helper_pid, SIGKILL);
	for (f = 0; f < 2; f++)
		for (p = 0; p < 2; p++)
			if (rules_added[f][p])
				rule_op(0, f ? AF_INET6 : AF_INET,
					p ? IPPROTO_UDP : IPPROTO_TCP);
	for (i = 0; i < bench_rules; i++)
		rule_op_at(0, AF_INET, IPPROTO_TCP, BENCH_UID_BASE + i,
			   BENCH_UID_BASE + i, BENCH_PREF);
	if (link_fd >= 0)
		close(link_fd);
	if (anchor_fd >= 0)
		close(anchor_fd);
}

static void on_signal(int sig)
{
	(void)sig;
	cleanup();
	_exit(3);
}

/* ---------------------------------------------------------------- helpers */

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void become_probe(void)
{
	gid_t inet = 3003;

	setgroups(1, &inet);
	if (setgid(probe_uid) || setuid(probe_uid))
		_exit(90);
}

static int wait_readable(int fd, int ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	return poll(&p, 1, ms) == 1;
}

static void set_timeouts(int fd, int seconds)
{
	struct timeval tv = { .tv_sec = seconds };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int same_addr(int family, const struct sockaddr_storage *ss,
		     const char *text, int port)
{
	if (family == AF_INET) {
		const struct sockaddr_in *a = (const void *)ss;
		struct in_addr want;

		inet_pton(AF_INET, text, &want);
		return a->sin_addr.s_addr == want.s_addr &&
		       ntohs(a->sin_port) == port;
	} else {
		const struct sockaddr_in6 *a = (const void *)ss;
		struct in6_addr want;

		inet_pton(AF_INET6, text, &want);
		return !memcmp(&a->sin6_addr, &want, 16) &&
		       ntohs(a->sin6_port) == port;
	}
}

static int addr_is(int family, const struct sockaddr_storage *ss,
		   const uint8_t *raw)
{
	if (family == AF_INET)
		return !memcmp(&((const struct sockaddr_in *)ss)->sin_addr, raw,
			       4);
	return !memcmp(&((const struct sockaddr_in6 *)ss)->sin6_addr, raw, 16);
}

static socklen_t make_dst(int family, const char *text, int port,
			  struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));
	if (family == AF_INET) {
		struct sockaddr_in *a = (void *)ss;

		a->sin_family = AF_INET;
		a->sin_port = htons(port);
		inet_pton(AF_INET, text, &a->sin_addr);
		return sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (void *)ss;

		a->sin6_family = AF_INET6;
		a->sin6_port = htons(port);
		inet_pton(AF_INET6, text, &a->sin6_addr);
		return sizeof(*a);
	}
}

static socklen_t make_src(int family, const uint8_t *raw, int port,
			  struct sockaddr_storage *ss)
{
	socklen_t len =
		make_dst(family, family == AF_INET ? "0.0.0.0" : "::", port, ss);

	if (family == AF_INET)
		memcpy(&((struct sockaddr_in *)ss)->sin_addr, raw, 4);
	else
		memcpy(&((struct sockaddr_in6 *)ss)->sin6_addr, raw, 16);
	return len;
}

static int timewait_buckets(void)
{
	FILE *f = fopen("/proc/net/sockstat", "r");
	char line[256];
	int tw = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *p = strstr(line, " tw ");

		if (!strncmp(line, "TCP:", 4) && p)
			tw = atoi(p + 4);
	}
	fclose(f);
	return tw;
}

/* ------------------------------------------------------------------ tests */

/* TCP: the probe uid connects to a documentation address; the transparent
 * listener must accept it with that address as its local name. `bulk`
 * megabytes are then pushed to see superframes cross loopback intact. */
static void test_tcp(int family, int lfd, const char *dst, int port,
		     const uint8_t *prefsrc, int bind_src, int bulk_mb)
{
	const char *tag = family == AF_INET ? "tcp4" : "tcp6";
	struct sockaddr_storage ss, name;
	socklen_t len = make_dst(family, dst, port, &ss), nlen;
	pid_t pid = fork();
	int st, cfd;
	char buf[65536];

	if (pid == 0) {
		int fd, rc;
		char reply[8] = { 0 };

		become_probe();
		fd = socket(family, SOCK_STREAM, 0);
		set_timeouts(fd, 4);
		if (bind_src) {
			struct sockaddr_storage b;
			socklen_t bl = make_src(family, prefsrc, 0, &b);

			if (bind(fd, (struct sockaddr *)&b, bl))
				_exit(40);
		}
		if (connect(fd, (struct sockaddr *)&ss, len))
			_exit(errno == ETIMEDOUT ? 41 : 42);
		nlen = sizeof(name);
		getsockname(fd, (struct sockaddr *)&name, &nlen);
		if (!addr_is(family, &name, prefsrc))
			_exit(43); /* local name is not the route's src */
		if (write(fd, "ping", 4) != 4)
			_exit(44);
		rc = read(fd, reply, 4);
		if (rc != 4 || memcmp(reply, "pong", 4))
			_exit(45);
		if (bulk_mb) {
			long left = (long)bulk_mb << 20;

			memset(buf, 0x5a, sizeof(buf));
			while (left > 0) {
				ssize_t w = write(fd, buf, sizeof(buf));

				if (w <= 0)
					_exit(46);
				left -= w;
			}
		}
		close(fd);
		_exit(0);
	}
	if (!wait_readable(lfd, 4000)) {
		FAIL("%s: listener saw no connection", tag);
		goto reap;
	}
	nlen = sizeof(name);
	cfd = accept(lfd, (struct sockaddr *)&name, &nlen);
	if (cfd < 0) {
		FAIL("%s: accept errno=%d", tag, errno);
		goto reap;
	}
	set_timeouts(cfd, 6);
	if (addr_is(family, &name, prefsrc))
		PASS("%s%s: peer is the route's preferred source", tag,
		     bind_src ? " (bound source)" : "");
	else
		FAIL("%s: peer address is not the preferred source", tag);
	nlen = sizeof(name);
	getsockname(cfd, (struct sockaddr *)&name, &nlen);
	if (same_addr(family, &name, dst, port))
		PASS("%s: accepted socket's local name is the original destination %s",
		     tag, dst);
	else
		FAIL("%s: original destination lost", tag);
	if (read(cfd, buf, 4) == 4 && !memcmp(buf, "ping", 4) &&
	    write(cfd, "pong", 4) == 4)
		PASS("%s: payload round trip", tag);
	else
		FAIL("%s: payload round trip errno=%d", tag, errno);
	if (bulk_mb) {
		long got = 0, reads = 0, biggest = 0;
		double t0 = now(), dt;

		for (;;) {
			ssize_t r = read(cfd, buf, sizeof(buf));

			if (r <= 0)
				break;
			got += r;
			reads++;
			if (r > biggest)
				biggest = r;
		}
		dt = now() - t0;
		if (got == (long)bulk_mb << 20)
			PASS("%s: %d MiB in %.3f s (%.0f MiB/s), %ld reads, largest %ld bytes",
			     tag, bulk_mb, dt, bulk_mb / dt, reads, biggest);
		else
			FAIL("%s: bulk got %ld of %ld bytes", tag, got,
			     (long)bulk_mb << 20);
	}
	close(cfd);
reap:
	waitpid(pid, &st, 0);
	if (!WIFEXITED(st) || WEXITSTATUS(st))
		FAIL("%s: client exit %d", tag,
		     WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

/* UDP: the datagram must arrive with its original destination in the
 * ORIGDSTADDR cmsg, and a reply sent from that address must reach the
 * client. `gso` sends one UDP_SEGMENT superframe that must arrive split. */
static void test_udp(int family, int lfd, const char *dst, int port,
		     const uint8_t *prefsrc, int gso)
{
	const char *tag = family == AF_INET ? "udp4" : "udp6";
	struct sockaddr_storage ss, from;
	socklen_t len = make_dst(family, dst, port, &ss);
	int pipefd[2];
	pid_t pid;
	int st, got = 0, origdst_ok = 0, src_ok = 0, sizes_ok = 1;
	char buf[2048], cbuf[256];

	if (pipe(pipefd))
		return;
	pid = fork();
	if (pid == 0) {
		int fd;
		char go, payload[1024];
		struct sockaddr_storage rs;
		socklen_t rl = sizeof(rs);

		close(pipefd[1]);
		become_probe();
		fd = socket(family, SOCK_DGRAM, 0);
		set_timeouts(fd, 4);
		memset(payload, 0x42, sizeof(payload));
		if (gso) {
			int seg = 256;

			if (setsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &seg,
				       sizeof(seg)))
				_exit(50);
			if (sendto(fd, payload, 1024, 0,
				   (struct sockaddr *)&ss, len) != 1024)
				_exit(51);
			_exit(0);
		}
		if (sendto(fd, "query", 5, 0, (struct sockaddr *)&ss, len) != 5)
			_exit(52);
		if (read(pipefd[0], &go, 1) != 1)
			_exit(53);
		if (recvfrom(fd, payload, sizeof(payload), 0,
			     (struct sockaddr *)&rs, &rl) != 5)
			_exit(54);
		if (!same_addr(family, &rs, dst, port))
			_exit(55); /* reply did not come from the original dst */
		_exit(0);
	}
	close(pipefd[0]);
	while (wait_readable(lfd, got ? 300 : 4000)) {
		struct iovec iov = { buf, sizeof(buf) };
		struct msghdr msg = { .msg_name = &from,
				      .msg_namelen = sizeof(from),
				      .msg_iov = &iov,
				      .msg_iovlen = 1,
				      .msg_control = cbuf,
				      .msg_controllen = sizeof(cbuf) };
		struct cmsghdr *c;
		ssize_t r = recvmsg(lfd, &msg, 0);

		if (r < 0)
			break;
		got++;
		if (gso && r != 256)
			sizes_ok = 0;
		for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
			struct sockaddr_storage od;

			if (!((c->cmsg_level == SOL_IP &&
			       c->cmsg_type == IP_ORIGDSTADDR) ||
			      (c->cmsg_level == SOL_IPV6 &&
			       c->cmsg_type == IPV6_ORIGDSTADDR)))
				continue;
			memset(&od, 0, sizeof(od));
			memcpy(&od, CMSG_DATA(c),
			       family == AF_INET ? sizeof(struct sockaddr_in) :
						   sizeof(struct sockaddr_in6));
			origdst_ok = same_addr(family, &od, dst, port);
		}
		src_ok = addr_is(family, &from, prefsrc);
		if (!gso) {
			/* Reply the way a TPROXY engine does: from a
			 * transparent socket bound to the original dst. */
			int rfd = socket(family, SOCK_DGRAM, 0);
			int one = 1;

			setsockopt(rfd, SOL_SOCKET, SO_REUSEADDR, &one,
				   sizeof(one));
			if (family == AF_INET)
				setsockopt(rfd, SOL_IP, IP_TRANSPARENT, &one,
					   sizeof(one));
			else
				setsockopt(rfd, SOL_IPV6, IPV6_TRANSPARENT,
					   &one, sizeof(one));
			if (bind(rfd, (struct sockaddr *)&ss, len) ||
			    sendto(rfd, "reply", 5, 0,
				   (struct sockaddr *)&from,
				   msg.msg_namelen) != 5)
				FAIL("%s: write-back errno=%d", tag, errno);
			close(rfd);
			break;
		}
	}
	(void)!write(pipefd[1], "g", 1);
	close(pipefd[1]);
	if (gso) {
		if (got == 4 && sizes_ok)
			PASS("%s: one UDP_SEGMENT superframe arrived as four 256-byte datagrams",
			     tag);
		else
			FAIL("%s: UDP_SEGMENT arrived as %d datagrams (sizes_ok=%d)",
			     tag, got, sizes_ok);
	} else {
		if (got && origdst_ok)
			PASS("%s: ORIGDSTADDR cmsg carries the original destination %s",
			     tag, dst);
		else
			FAIL("%s: got=%d origdst_ok=%d", tag, got, origdst_ok);
		if (got && src_ok)
			PASS("%s: source is the route's preferred source", tag);
		else if (got)
			FAIL("%s: unexpected source address", tag);
	}
	waitpid(pid, &st, 0);
	if (!WIFEXITED(st) || WEXITSTATUS(st))
		FAIL("%s: client exit %d", tag,
		     WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	else if (!gso)
		PASS("%s: reply from the original destination reached the client",
		     tag);
}

/*
 * TIME_WAIT recycling. The server side closes first, so its socket for
 * (original destination <- client:port) sits in TIME_WAIT. A second SYN from
 * the same client port then finds that timewait socket, and the kernel calls
 * the listener lookup again (v5.15 net/ipv4/tcp_ipv4.c TCP_TW_SYN). That
 * lookup runs sk_lookup, so the connection must simply work, with no
 * equivalent of nf_tproxy_handle_time_wait in our hands.
 */
static void test_time_wait(int lfd, const uint8_t *prefsrc)
{
	struct sockaddr_storage ss;
	socklen_t len = make_dst(AF_INET, "203.0.113.13", 8080, &ss);
	int cport = 40000 + (getpid() % 20000);
	int tw_before = timewait_buckets(), round;

	for (round = 1; round <= 2; round++) {
		pid_t pid = fork();
		int st, cfd;
		char buf[8];

		if (pid == 0) {
			struct sockaddr_storage b;
			socklen_t bl = make_src(AF_INET, prefsrc, cport, &b);
			int fd, one = 1;

			/* The socket's uid is fixed when it is created. */
			become_probe();
			fd = socket(AF_INET, SOCK_STREAM, 0);
			set_timeouts(fd, 4);
			setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one,
				   sizeof(one));
			if (bind(fd, (struct sockaddr *)&b, bl))
				_exit(70);
			if (connect(fd, (struct sockaddr *)&ss, len))
				_exit(71);
			if (write(fd, "ping", 4) != 4 ||
			    read(fd, buf, 4) != 4)
				_exit(72);
			/* Wait for the server's FIN so the server is the
			 * active closer and keeps the TIME_WAIT bucket. */
			if (read(fd, buf, 1) != 0)
				_exit(73);
			close(fd);
			_exit(0);
		}
		if (!wait_readable(lfd, 4000)) {
			FAIL("time-wait round %d: no connection", round);
			waitpid(pid, &st, 0);
			return;
		}
		cfd = accept(lfd, NULL, NULL);
		set_timeouts(cfd, 4);
		if (read(cfd, buf, 4) != 4 || write(cfd, "pong", 4) != 4)
			FAIL("time-wait round %d: payload", round);
		close(cfd);
		waitpid(pid, &st, 0);
		if (!WIFEXITED(st) || WEXITSTATUS(st)) {
			FAIL("time-wait round %d: client exit %d", round,
			     WIFEXITED(st) ? WEXITSTATUS(st) : -1);
			return;
		}
		if (round == 1) {
			usleep(100000);
			NOTE("time-wait buckets on the device: %d before, %d after round 1",
			     tw_before, timewait_buckets());
		}
	}
	PASS("a second SYN on the same 4-tuple recycled the TIME_WAIT socket through sk_lookup");
}

/*
 * The engine is another process. Its listener is taken with pidfd_getfd and
 * put into the SOCKMAP; replacing a slot is the generation switch. When that
 * process dies the kernel must empty the slot by itself, and a new SYN must
 * be refused rather than accepted by anything else.
 */
static void test_foreign_listener(int listeners, int counters, int own_tcp4,
				  const uint8_t *prefsrc)
{
	int to_parent[2], st, pidfd, dup_fd, child_fd = -1;
	struct sockaddr_storage ss;
	socklen_t len = make_dst(AF_INET, "203.0.113.12", 80, &ss);
	uint32_t slot = 0;
	uint64_t value, miss_before;
	pid_t client;

	(void)prefsrc;
	if (pipe(to_parent))
		return;
	helper_pid = fork();
	if (helper_pid == 0) {
		int lfd = listener(AF_INET, SOCK_STREAM, "198.51.100.7",
				   LISTEN_PORT + 1);

		close(to_parent[0]);
		if (lfd < 0 || write(to_parent[1], &lfd, sizeof(lfd)) < 0)
			_exit(80);
		for (;;) {
			int cfd = accept(lfd, NULL, NULL);

			if (cfd < 0)
				_exit(81);
			(void)!write(cfd, "chld", 4);
			close(cfd);
		}
	}
	close(to_parent[1]);
	if (read(to_parent[0], &child_fd, sizeof(child_fd)) !=
	    sizeof(child_fd)) {
		FAIL("foreign listener: helper did not report its fd");
		goto out;
	}
	pidfd = (int)syscall(__NR_pidfd_open, helper_pid, 0);
	dup_fd = pidfd < 0 ? -1 :
			     (int)syscall(__NR_pidfd_getfd, pidfd, child_fd, 0);
	if (dup_fd < 0) {
		FAIL("pidfd_getfd errno=%d", errno);
		goto out;
	}
	PASS("pidfd_getfd took the other process's listener");
	value = (uint64_t)dup_fd;
	if (map_update(listeners, &slot, &value)) {
		FAIL("SOCKMAP replace errno=%d", errno);
		goto out;
	}
	/* Our copy of the fd must not keep the socket alive. */
	close(dup_fd);
	close(pidfd);

	client = fork();
	if (client == 0) {
		int fd;
		char buf[8];

		become_probe();
		fd = socket(AF_INET, SOCK_STREAM, 0);
		set_timeouts(fd, 4);
		if (connect(fd, (struct sockaddr *)&ss, len))
			_exit(82);
		if (read(fd, buf, 4) != 4 || memcmp(buf, "chld", 4))
			_exit(83);
		_exit(0);
	}
	waitpid(client, &st, 0);
	if (WIFEXITED(st) && !WEXITSTATUS(st))
		PASS("one SOCKMAP update moved new connections to the other process");
	else
		FAIL("foreign listener: client exit %d",
		     WIFEXITED(st) ? WEXITSTATUS(st) : -1);

	kill(helper_pid, SIGKILL);
	waitpid(helper_pid, &st, 0);
	helper_pid = 0;
	if (map_lookup(listeners, &slot, &value) && errno == ENOENT)
		PASS("the slot emptied itself when that process was killed");
	else
		FAIL("slot still populated after the owner died (errno=%d)",
		     errno);
	/*
	 * No listener. The kernel cannot answer with a reset: a reset would
	 * have to be sourced from the foreign destination, and without a
	 * transparent socket the reply route lookup refuses that source
	 * (v5.15 net/ipv4/tcp_ipv4.c tcp_v4_send_reset, no
	 * IP_REPLY_ARG_NOSRCCHECK when sk is NULL). So the SYN is dropped and
	 * the client times out. Flux must therefore withdraw the route when
	 * the engine goes away; leaving it in place is a black hole, not a
	 * refusal.
	 */
	miss_before = counter_sum(counters, C_MISS + 0);
	client = fork();
	if (client == 0) {
		struct timeval tv = { .tv_sec = 1, .tv_usec = 500000 };
		int fd;

		become_probe();
		fd = socket(AF_INET, SOCK_STREAM, 0);
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		if (!connect(fd, (struct sockaddr *)&ss, len))
			_exit(85);
		_exit(errno == ECONNREFUSED ? 84 : 0);
	}
	waitpid(client, &st, 0);
	if (WIFEXITED(st) && !WEXITSTATUS(st) &&
	    counter_sum(counters, C_MISS + 0) > miss_before)
		PASS("with no listener the SYN is dropped (not refused) and counted as a miss");
	else
		FAIL("no-listener case: client exit %d (84 = refused, 85 = connected)",
		     WIFEXITED(st) ? WEXITSTATUS(st) : -1);
out:
	if (helper_pid > 0) {
		kill(helper_pid, SIGKILL);
		waitpid(helper_pid, &st, 0);
		helper_pid = 0;
	}
	close(to_parent[0]);
	value = (uint64_t)own_tcp4;
	map_update(listeners, &slot, &value);
}

/* SIGKILL is the case that matters: nothing runs, the kernel cleans up. */
static void test_sigkill_holder(const uint8_t *prefsrc4)
{
	int ready[2], st, routes;
	unsigned int ifindex = 0;
	char byte;

	if (pipe(ready))
		return;
	helper_pid = fork();
	if (helper_pid == 0) {
		unsigned int idx;
		int fd = anchor_open(ANCHOR2_NAME, &idx);

		close(ready[0]);
		if (fd < 0 || write(ready[1], "r", 1) != 1)
			_exit(86);
		pause();
		_exit(0);
	}
	close(ready[1]);
	if (read(ready[0], &byte, 1) != 1) {
		FAIL("holder did not create its anchor");
		goto out;
	}
	ifindex = if_nametoindex(ANCHOR2_NAME);
	if (route_add(TABLE2, AF_INET, RTN_LOCAL, NULL, 0, ifindex, prefsrc4)) {
		FAIL("route on the holder's anchor errno=%d", errno);
		goto out;
	}
	routes = dump_count(RTM_GETROUTE, AF_INET, TABLE2);
	kill(helper_pid, SIGKILL);
	waitpid(helper_pid, &st, 0);
	helper_pid = 0;
	usleep(200000);
	if (routes == 1 && if_nametoindex(ANCHOR2_NAME) == 0 &&
	    dump_count(RTM_GETROUTE, AF_INET, TABLE2) == 0)
		PASS("SIGKILL of the holder removed its netdev and its route");
	else
		FAIL("after SIGKILL: routes before=%d after=%d netdev=%u",
		     routes, dump_count(RTM_GETROUTE, AF_INET, TABLE2),
		     if_nametoindex(ANCHOR2_NAME));
out:
	if (helper_pid > 0) {
		kill(helper_pid, SIGKILL);
		waitpid(helper_pid, &st, 0);
		helper_pid = 0;
	}
	close(ready[0]);
}

/* Plain loopback TCP, as the reference for the bulk figure above. */
static void reference_loopback(int bulk_mb)
{
	struct sockaddr_in a = { .sin_family = AF_INET,
				 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(a);
	int lfd = socket(AF_INET, SOCK_STREAM, 0), cfd, st;
	long got = 0, reads = 0, biggest = 0;
	char buf[65536];
	double t0, dt;
	pid_t pid;

	bind(lfd, (struct sockaddr *)&a, sizeof(a));
	listen(lfd, 1);
	getsockname(lfd, (struct sockaddr *)&a, &len);
	pid = fork();
	if (pid == 0) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		long left = (long)bulk_mb << 20;

		become_probe();
		if (connect(fd, (struct sockaddr *)&a, sizeof(a)))
			_exit(60);
		memset(buf, 0x5a, sizeof(buf));
		while (left > 0) {
			ssize_t w = write(fd, buf, sizeof(buf));

			if (w <= 0)
				_exit(61);
			left -= w;
		}
		_exit(0);
	}
	cfd = accept(lfd, NULL, NULL);
	t0 = now();
	for (;;) {
		ssize_t r = read(cfd, buf, sizeof(buf));

		if (r <= 0)
			break;
		got += r;
		reads++;
		if (r > biggest)
			biggest = r;
	}
	dt = now() - t0;
	NOTE("reference 127.0.0.1: %ld MiB in %.3f s (%.0f MiB/s), %ld reads, largest %ld bytes",
	     got >> 20, dt, bulk_mb / dt, reads, biggest);
	close(cfd);
	close(lfd);
	waitpid(pid, &st, 0);
}

static void expect_route(const char *what, int family, const void *dst,
			 uid_t uid, uint8_t proto, unsigned int oif,
			 int want_local)
{
	struct route_answer ans;
	int err = route_get(family, dst, uid, proto, oif, &ans);
	int is_local = !err && ans.type == RTN_LOCAL;

	if (err && want_local) {
		FAIL("%s: route get errno=%d", what, err);
		return;
	}
	if (is_local == want_local)
		PASS("%s: %s", what,
		     want_local ? "resolves to local delivery" :
		     err ? "untouched (kernel answers unreachable, as without Flux)" :
			   "untouched (kernel answers Android's own route)");
	else
		FAIL("%s: type=%u table=%u, wanted %s", what, ans.type,
		     ans.table, want_local ? "local" : "Android's route");
}

/* ------------------------------------------------------------------ bench */

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return (x > y) - (x < y);
}

/*
 * What one more `ip rule` costs every route lookup that walks past it.
 * Runs as uid 0, which no bench rule matches: this is the price an
 * unselected flow pays. connect() on a UDP socket performs the output route
 * lookups (two: one to pick the source, one with it) and sends nothing.
 *
 * The raw syscall, not Bionic's connect(): Bionic routes connect() through
 * libnetd_client, which asks netd over a unix socket to mark the socket, and
 * that round trip (about 190 us here) would be the whole measurement.
 */
static int raw_connect(int fd, const void *addr, socklen_t len)
{
	return (int)syscall(__NR_connect, fd, addr, len);
}

static int bench(void)
{
	static const int steps[] = { 0, 16, 64, 256, BENCH_MAX };
	struct sockaddr_in dst = { .sin_family = AF_INET,
				   .sin_port = htons(9) };
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	double base = 0;
	size_t s;

	inet_pton(AF_INET, "203.0.113.9", &dst.sin_addr);
	printf("########## rule-walk cost (uid 0, UDP connect = 2 output route lookups, no packet)\n");
	for (s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
		double run[5];
		int r, i, fd;

		while (bench_rules < steps[s]) {
			int err = rule_op_at(1, AF_INET, IPPROTO_TCP,
					     BENCH_UID_BASE + bench_rules,
					     BENCH_UID_BASE + bench_rules,
					     BENCH_PREF);

			if (err) {
				FAIL("bench rule %d errno=%d", bench_rules,
				     err);
				return 1;
			}
			bench_rules++;
		}
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		for (r = 0; r < 5; r++) {
			const int count = 100000;
			double t0;

			for (i = 0; i < 2000; i++) {
				raw_connect(fd, &dst, sizeof(dst));
				raw_connect(fd, &unspec, sizeof(unspec));
			}
			t0 = now();
			for (i = 0; i < count; i++) {
				if (raw_connect(fd, &dst, sizeof(dst))) {
					FAIL("bench connect errno=%d", errno);
					return 1;
				}
				raw_connect(fd, &unspec, sizeof(unspec));
			}
			run[r] = (now() - t0) * 1e9 / count;
		}
		close(fd);
		qsort(run, 5, sizeof(run[0]), cmp_double);
		if (steps[s] == 0)
			base = run[2];
		printf("rules=%4d  median %.0f ns/connect  (min %.0f max %.0f)",
		       steps[s], run[2], run[0], run[4]);
		if (steps[s])
			printf("  => %.1f ns per rule per lookup",
			       (run[2] - base) / (2.0 * steps[s]));
		printf("\n");
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct sockaddr_nl local = { .nl_family = AF_NETLINK };
	struct in_addr dst4, throw4, throw_net;
	struct in6_addr dst6;
	struct route_answer base4, base6;
	struct assembler a;
	unsigned int anchor_ifindex = 0;
	int self4, self6, listeners, counters, prog, lfd[NSLOT], i, err;
	char name[IFNAMSIZ];
	uint32_t one = 1;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc != 2 || geteuid() != 0) {
		fprintf(stderr, "usage (root): %s <probe-uid> | bench\n",
			argv[0]);
		return 2;
	}
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGALRM, on_signal);
	signal(SIGPIPE, SIG_IGN);
	atexit(cleanup);
	alarm(120);

	rt_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (rt_fd < 0 || bind(rt_fd, (struct sockaddr *)&local, sizeof(local))) {
		perror("netlink");
		return 1;
	}
	if (!strcmp(argv[1], "bench")) {
		err = bench();
		cleanup();
		printf("rules of ours left behind: %d\n", owned_rules());
		return err;
	}
	probe_uid = (uid_t)atoi(argv[1]);

	inet_pton(AF_INET, "203.0.113.9", &dst4);
	inet_pton(AF_INET, "203.0.113.200", &throw4);
	inet_pton(AF_INET, "203.0.113.128", &throw_net);
	inet_pton(AF_INET6, "2001:db8:ffff::9", &dst6);

	printf("########## 1. ask the kernel what this uid would do today\n");
	/* ICMP, because that is the one protocol Flux never claims: the same
	 * question keeps its meaning after the rules below exist. */
	err = route_get(AF_INET, &dst4, probe_uid, IPPROTO_ICMP, 0, &base4);
	if (err || !base4.has_src) {
		FAIL("no IPv4 route for the probe uid (errno=%d); nothing to divert",
		     err);
		return 1;
	}
	if_indextoname(base4.oif, name);
	PASS("ipv4: uid %u egresses %s with a preferred source", probe_uid,
	     name);
	err = route_get(AF_INET6, &dst6, probe_uid, IPPROTO_ICMPV6, 0, &base6);
	have_v6 = !err && base6.has_src;
	if (have_v6) {
		if_indextoname(base6.oif, name);
		PASS("ipv6: uid %u egresses %s with a preferred source",
		     probe_uid, name);
	} else {
		NOTE("ipv6: no route for this uid (errno=%d); IPv6 half skipped",
		     err);
	}

	printf("########## 2. the anchor: a TAP that exists only while its fd does\n");
	anchor_fd = anchor_open(ANCHOR_NAME, &anchor_ifindex);
	if (anchor_fd < 0) {
		FAIL("anchor errno=%d", errno);
		return 1;
	}
	PASS("anchor %s is up, ifindex %u", ANCHOR_NAME, anchor_ifindex);
	usleep(300000); /* give addrconf the chance it must not take */
	i = dump_count(RTM_GETADDR, AF_UNSPEC, anchor_ifindex);
	if (i == 0)
		PASS("anchor holds no address of either family");
	else
		FAIL("anchor has %d addresses", i);

	printf("########## 3. routes: local default anchored on the TAP, plus a throw\n");
	err = route_add(TABLE, AF_INET, RTN_LOCAL, NULL, 0, anchor_ifindex,
			base4.src);
	if (err)
		FAIL("ipv4 local default errno=%d", err);
	else
		PASS("ipv4: local default dev %s src <preferred> table %u",
		     ANCHOR_NAME, TABLE);
	err = route_add(TABLE, AF_INET, RTN_THROW, &throw_net, 25, 0, NULL);
	if (err)
		FAIL("ipv4 throw errno=%d", err);
	else
		PASS("ipv4: throw 203.0.113.128/25 (stands for a bypass prefix)");
	if (have_v6) {
		err = route_add(TABLE, AF_INET6, RTN_LOCAL, NULL, 0,
				anchor_ifindex, base6.src);
		if (err) {
			FAIL("ipv6 local default errno=%d", err);
			have_v6 = 0;
		} else {
			PASS("ipv6: local default dev %s src <preferred> table %u",
			     ANCHOR_NAME, TABLE);
		}
	}

	printf("########## 4. rules: uidrange + ipproto, nothing else\n");
	for (i = 0; i < 4; i++) {
		int family = i < 2 ? AF_INET : AF_INET6;
		uint8_t proto = i % 2 ? IPPROTO_UDP : IPPROTO_TCP;

		if (family == AF_INET6 && !have_v6)
			continue;
		err = rule_op(1, family, proto);
		if (err) {
			FAIL("rule family=%d proto=%u errno=%d", family, proto,
			     err);
			continue;
		}
		rules_added[i / 2][i % 2] = 1;
	}
	PASS("rules installed at pref %u for uid %u; the kernel lists %d carrying our protocol tag",
	     RULE_PREF, probe_uid, owned_rules());

	printf("########## 5. what the kernel now answers\n");
	expect_route("probe uid, tcp", AF_INET, &dst4, probe_uid, IPPROTO_TCP,
		     0, 1);
	expect_route("probe uid, udp", AF_INET, &dst4, probe_uid, IPPROTO_UDP,
		     0, 1);
	expect_route("probe uid, icmp (the question from step 1, still answerable)",
		     AF_INET, &dst4, probe_uid, IPPROTO_ICMP, 0, 0);
	expect_route("probe uid, protocol left out (the kernel substitutes UDP)",
		     AF_INET, &dst4, probe_uid, 0, 0, 1);
	expect_route("probe uid, tcp, destination under the throw", AF_INET,
		     &throw4, probe_uid, IPPROTO_TCP, 0, 0);
	expect_route("another uid, tcp", AF_INET, &dst4, probe_uid + 1,
		     IPPROTO_TCP, 0, 0);
	expect_route("uid 0, tcp (the engine)", AF_INET, &dst4, 0, IPPROTO_TCP,
		     0, 0);
	expect_route("probe uid, tcp, socket bound to the uplink device",
		     AF_INET, &dst4, probe_uid, IPPROTO_TCP, base4.oif, 0);
	if (have_v6) {
		expect_route("ipv6 probe uid, tcp", AF_INET6, &dst6, probe_uid,
			     IPPROTO_TCP, 0, 1);
		expect_route("ipv6 probe uid, icmpv6", AF_INET6, &dst6,
			     probe_uid, IPPROTO_ICMPV6, 0, 0);
		expect_route("ipv6 another uid, tcp", AF_INET6, &dst6,
			     probe_uid + 1, IPPROTO_TCP, 0, 0);
	}

	printf("########## 6. sk_lookup: maps, verifier, netns link\n");
	self4 = map_create(BPF_MAP_TYPE_HASH, 4, 4, 512, "flux_self4");
	self6 = map_create(BPF_MAP_TYPE_HASH, 16, 4, 512, "flux_self6");
	listeners = map_create(BPF_MAP_TYPE_SOCKMAP, 4, 8, NSLOT, "flux_listen");
	counters =
		map_create(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, NCOUNT, "flux_count");
	if (self4 < 0 || self6 < 0 || listeners < 0 || counters < 0) {
		FAIL("map create errno=%d (self4=%d self6=%d listeners=%d counters=%d)",
		     errno, self4, self6, listeners, counters);
		return 1;
	}
	PASS("maps created: two HASH, one SOCKMAP, one PERCPU_ARRAY");
	fill_self(self4, self6);
	{
		struct in6_addr lo6 = IN6ADDR_LOOPBACK_INIT;

		map_update(self6, &lo6, &one);
	}
	i = build_program(&a, self4, self6, listeners, counters);
	prog = prog_load(&a);
	if (prog < 0) {
		FAIL("BPF_PROG_LOAD sk_lookup errno=%d", errno);
		return 1;
	}
	PASS("verifier accepted the %d-instruction sk_lookup program", i);

	lfd[0] = listener(AF_INET, SOCK_STREAM, "198.51.100.7", LISTEN_PORT);
	lfd[1] = listener(AF_INET, SOCK_DGRAM, "198.51.100.7", LISTEN_PORT);
	lfd[2] = listener(AF_INET6, SOCK_STREAM, "2001:db8:0:7::2",
			  LISTEN_PORT);
	lfd[3] = listener(AF_INET6, SOCK_DGRAM, "2001:db8:0:7::2", LISTEN_PORT);
	for (i = 0; i < NSLOT; i++) {
		uint32_t key = i;
		uint64_t value;

		if (lfd[i] < 0) {
			FAIL("listener %d errno=%d", i, errno);
			continue;
		}
		value = (uint64_t)lfd[i];
		if (map_update(listeners, &key, &value))
			FAIL("SOCKMAP insert slot %d errno=%d", i, errno);
	}
	PASS("four transparent listeners are in the SOCKMAP");

	link_fd = link_create(prog);
	if (link_fd < 0) {
		FAIL("BPF_LINK_CREATE sk_lookup errno=%d", errno);
		return 1;
	}
	PASS("sk_lookup link attached to the network namespace");

	printf("########## 7. traffic from the probe uid\n");
	test_tcp(AF_INET, lfd[0], "203.0.113.9", 80, base4.src, 0, 256);
	test_tcp(AF_INET, lfd[0], "203.0.113.10", 443, base4.src, 1, 0);
	test_udp(AF_INET, lfd[1], "203.0.113.9", 53, base4.src, 0);
	test_udp(AF_INET, lfd[1], "203.0.113.11", 4433, base4.src, 1);
	if (have_v6) {
		test_tcp(AF_INET6, lfd[2], "2001:db8:ffff::9", 80, base6.src, 0,
			 0);
		test_udp(AF_INET6, lfd[3], "2001:db8:ffff::9", 53, base6.src,
			 0);
		test_udp(AF_INET6, lfd[3], "2001:db8:ffff::11", 4433, base6.src,
			 1);
	}
	reference_loopback(256);

	printf("########## 8. edges the kernel has to handle by itself\n");
	test_time_wait(lfd[0], base4.src);
	test_foreign_listener(listeners, counters, lfd[0], base4.src);

	printf("########## 9. counters (per-CPU, summed)\n");
	{
		static const char *const names[NCOUNT] = {
			"steered tcp4", "steered udp4", "steered tcp6",
			"steered udp6", "miss tcp4",	"miss udp4",
			"miss tcp6",	"miss udp6",	"error tcp4",
			"error udp4",	"error tcp6",	"error udp6",
		};

		for (i = 0; i < NCOUNT; i++) {
			uint64_t sum = counter_sum(counters, i);

			if (sum)
				NOTE("%s: %llu", names[i],
				     (unsigned long long)sum);
		}
	}

	printf("########## 10. close the anchor: the routes must die with it\n");
	close(anchor_fd);
	anchor_fd = -1;
	usleep(200000);
	if (if_nametoindex(ANCHOR_NAME) == 0)
		PASS("netdev %s is gone", ANCHOR_NAME);
	else
		FAIL("netdev %s survived its fd", ANCHOR_NAME);
	i = dump_count(RTM_GETROUTE, AF_INET, TABLE) +
	    dump_count(RTM_GETROUTE, AF_INET6, TABLE);
	/* The throw names no device, so it stays. It is inert by itself. */
	NOTE("routes left in table %u: %d (the device-less throw)", TABLE, i);
	expect_route("probe uid, tcp, rules still present but table emptied",
		     AF_INET, &dst4, probe_uid, IPPROTO_TCP, 0, 0);
	if (have_v6)
		expect_route("ipv6 probe uid, tcp, after the anchor closed",
			     AF_INET6, &dst6, probe_uid, IPPROTO_TCP, 0, 0);
	test_sigkill_holder(base4.src);

	printf("########## 11. leave nothing behind\n");
	route_del(TABLE, AF_INET, RTN_THROW, &throw_net, 25);
	cleanup();
	i = dump_count(RTM_GETROUTE, AF_INET, TABLE) +
	    dump_count(RTM_GETROUTE, AF_INET6, TABLE) + owned_rules();
	if (i == 0)
		PASS("no rule and no route of ours remains");
	else
		FAIL("%d objects of ours remain", i);

	printf("########## done: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
