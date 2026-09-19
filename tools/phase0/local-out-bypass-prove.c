#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define FLUXRS_IOCTL_MAGIC 'F'

struct fluxrs_listeners {
	uint32_t v4_addr;
	uint16_t v4_port;
	uint16_t pad0;
	struct in6_addr v6_addr;
	uint16_t v6_port;
	uint16_t pad1;
};

struct fluxrs_uids {
	uint32_t count;
	uint32_t uids[1024];
};

struct fluxrs_status {
	uint32_t live;
	uint32_t steal_ready;
	uint64_t selected_seen;
	uint64_t stolen;
	uint64_t miss_listener;
	uint64_t miss_queue;
	uint64_t miss_prepare;
	uint64_t miss_dst;
	uint64_t miss_uplink;
	uint32_t capture_wifi;
	uint32_t capture_cellular;
	uint32_t egress_map_count;
	uint32_t pad0;
};

struct fluxrs_bypass {
	uint32_t cidr_mode;
	uint32_t v4_count;
	uint32_t v6_count;
	uint32_t self4_count;
	uint32_t self6_count;
};

struct fluxrs_pfx4 {
	uint32_t addr;
	uint8_t prefixlen;
	uint8_t tag;
	uint8_t pad[2];
};

#define FLUXRS_SET_LISTENERS \
	_IOW(FLUXRS_IOCTL_MAGIC, 1, struct fluxrs_listeners)
#define FLUXRS_SET_UIDS _IOW(FLUXRS_IOCTL_MAGIC, 2, struct fluxrs_uids)
#define FLUXRS_GET_STATUS _IOR(FLUXRS_IOCTL_MAGIC, 4, struct fluxrs_status)
#define FLUXRS_SET_BYPASS \
	_IOW(FLUXRS_IOCTL_MAGIC, 5, struct fluxrs_bypass)

#define FLUXRS_CIDR_BLACKLIST 0u
#define FLUXRS_CIDR_WHITELIST 1u
#define FLUXRS_BYPASS_POLICY 2u

static const char payload[] = "fluxrs-by";

static int send_as_uid(const char *ip, uint16_t port, uid_t uid)
{
	pid_t pid = fork();
	int st, fd, rc;
	struct sockaddr_in a;

	if (pid < 0)
		return -errno;
	if (pid == 0) {
		if (uid != 0 && setuid(uid) != 0)
			_exit(4);
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			_exit(5);
		memset(&a, 0, sizeof(a));
		a.sin_family = AF_INET;
		a.sin_port = htons(port);
		if (inet_pton(AF_INET, ip, &a.sin_addr) != 1)
			_exit(6);
		rc = sendto(fd, payload, sizeof(payload) - 1, 0,
			    (struct sockaddr *)&a, sizeof(a));
		_exit(rc < 0 ? 7 : 0);
	}
	if (waitpid(pid, &st, 0) < 0)
		return -errno;
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return -EPERM;
	return 0;
}

static int get_seen(int ctl, uint64_t *seen)
{
	struct fluxrs_status st;

	memset(&st, 0, sizeof(st));
	if (ioctl(ctl, FLUXRS_GET_STATUS, &st) != 0)
		return -errno;
	*seen = st.selected_seen;
	return 0;
}

static int set_bypass(int ctl, uint32_t mode, const char *v4_cidr)
{
	struct fluxrs_bypass hdr;
	struct fluxrs_pfx4 pfx;
	uint8_t buf[sizeof(hdr) + sizeof(pfx)];

	memset(&hdr, 0, sizeof(hdr));
	memset(&pfx, 0, sizeof(pfx));
	hdr.cidr_mode = mode;
	if (v4_cidr) {
		char addr[32];
		unsigned plen = 0;
		char *slash;

		if (strlen(v4_cidr) >= sizeof(addr))
			return -EINVAL;
		strcpy(addr, v4_cidr);
		slash = strchr(addr, '/');
		if (!slash)
			return -EINVAL;
		*slash = 0;
		plen = (unsigned)atoi(slash + 1);
		if (plen > 32)
			return -EINVAL;
		if (inet_pton(AF_INET, addr, &pfx.addr) != 1)
			return -EINVAL;
		pfx.prefixlen = (uint8_t)plen;
		pfx.tag = FLUXRS_BYPASS_POLICY;
		hdr.v4_count = 1;
	}
	memcpy(buf, &hdr, sizeof(hdr));
	if (hdr.v4_count)
		memcpy(buf + sizeof(hdr), &pfx, sizeof(pfx));
	if (ioctl(ctl, FLUXRS_SET_BYPASS, buf) != 0)
		return -errno;
	return 0;
}

static int expect_delta(int ctl, uid_t uid, const char *ip, uint16_t port,
			int want_steal, const char *tag)
{
	uint64_t before, after;

	if (get_seen(ctl, &before) != 0) {
		fprintf(stderr, "%s get_status errno=%d\n", tag, errno);
		return 1;
	}
	if (send_as_uid(ip, port, uid) != 0) {
		fprintf(stderr, "%s send errno\n", tag);
		return 1;
	}
	usleep(50000);
	if (get_seen(ctl, &after) != 0) {
		fprintf(stderr, "%s get_status2 errno=%d\n", tag, errno);
		return 1;
	}
	printf("%s seen %llu -> %llu want_steal=%d\n", tag,
	       (unsigned long long)before, (unsigned long long)after,
	       want_steal);
	if (want_steal) {
		if (after <= before) {
			fprintf(stderr, "%s expected steal\n", tag);
			return 1;
		}
	} else if (after != before) {
		fprintf(stderr, "%s expected bypass\n", tag);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct fluxrs_listeners lis;
	struct fluxrs_uids uids;
	uid_t uid;
	uint16_t dport;
	const char *dest;
	int ctl;

	if (argc != 4) {
		fprintf(stderr, "usage: %s <uid> <v4_dest> <dport>\n", argv[0]);
		return 2;
	}
	uid = (uid_t)atoi(argv[1]);
	dest = argv[2];
	dport = (uint16_t)atoi(argv[3]);
	if (uid == 0 || dport == 0)
		return 2;

	ctl = open("/dev/fluxrs", O_RDONLY);
	if (ctl < 0) {
		fprintf(stderr, "open /dev/fluxrs errno=%d\n", errno);
		return 1;
	}

	memset(&lis, 0, sizeof(lis));
	inet_pton(AF_INET, "198.51.100.1", &lis.v4_addr);
	lis.v4_port = htons(61235);
	if (ioctl(ctl, FLUXRS_SET_LISTENERS, &lis) != 0) {
		fprintf(stderr, "SET_LISTENERS errno=%d\n", errno);
		return 1;
	}

	memset(&uids, 0, sizeof(uids));
	uids.count = 1;
	uids.uids[0] = (uint32_t)uid;
	if (ioctl(ctl, FLUXRS_SET_UIDS, &uids) != 0) {
		fprintf(stderr, "SET_UIDS errno=%d\n", errno);
		return 1;
	}

	if (set_bypass(ctl, FLUXRS_CIDR_BLACKLIST, NULL) != 0) {
		fprintf(stderr, "SET_BYPASS empty errno=%d\n", errno);
		return 1;
	}
	if (expect_delta(ctl, uid, dest, dport, 1, "empty_blacklist") != 0)
		return 1;

	if (set_bypass(ctl, FLUXRS_CIDR_BLACKLIST, "203.0.113.0/24") != 0) {
		fprintf(stderr, "SET_BYPASS policy errno=%d\n", errno);
		return 1;
	}
	if (expect_delta(ctl, uid, dest, dport, 0, "blacklist_hit") != 0)
		return 1;

	if (set_bypass(ctl, FLUXRS_CIDR_WHITELIST, "8.8.8.8/32") != 0) {
		fprintf(stderr, "SET_BYPASS white miss errno=%d\n", errno);
		return 1;
	}
	if (expect_delta(ctl, uid, dest, dport, 0, "whitelist_miss") != 0)
		return 1;

	if (set_bypass(ctl, FLUXRS_CIDR_WHITELIST, "203.0.113.0/24") != 0) {
		fprintf(stderr, "SET_BYPASS white hit errno=%d\n", errno);
		return 1;
	}
	if (expect_delta(ctl, uid, dest, dport, 1, "whitelist_hit") != 0)
		return 1;

	printf("BYPASS_OK\n");
	return 0;
}
