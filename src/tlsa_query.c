/*
 * tlsa_query.c: one blocking TLSA lookup through the system resolver.
 *
 * C because struct __res_state has bit-fields and the ns_* parsers are
 * macros, neither of which Zig can translate.  Called only from offload
 * worker threads; every call has its own resolver state.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/nameser.h>
#include <netdb.h>
#include <resolv.h>
#include <string.h>

#include "tlsa_query.h"

#define	TLSA_RRTYPE	52
#define	ANSWER_MAX	(16 * 1024)

/* Two tries, two seconds for the first, so a dead resolver costs seconds. */
#define	QUERY_TIMEOUT_SEC	2
#define	QUERY_TRIES		2

int
brfs_tlsa_query(const char *qname, const struct sockaddr_in *server,
    unsigned char *out, size_t outlen, unsigned int *ttl)
{
	struct __res_state state;
	unsigned char answer[ANSWER_MAX];
	ns_msg msg;
	ns_rr rr;
	size_t used = 0, rdlen;
	int count = 0, i, len, herr;

	*ttl = 0;
	memset(&state, 0, sizeof(state));
	if (res_ninit(&state) != 0)
		return (BRFS_TLSA_UNAVAILABLE);
	state.retrans = QUERY_TIMEOUT_SEC;
	state.retry = QUERY_TRIES;
	if (server != NULL) {
		state.nsaddr_list[0] = *server;
		state.nscount = 1;
	}

	len = res_nquery(&state, qname, ns_c_in, TLSA_RRTYPE, answer,
	    sizeof(answer));
	herr = state.res_h_errno;
	res_ndestroy(&state);

	if (len < 0) {
		if (herr == HOST_NOT_FOUND || herr == NO_DATA)
			return (0);
		return (BRFS_TLSA_UNAVAILABLE);
	}
	if ((size_t)len > sizeof(answer) || ns_initparse(answer, len, &msg) != 0)
		return (BRFS_TLSA_UNAVAILABLE);

	for (i = 0; i < ns_msg_count(msg, ns_s_an); i++) {
		if (ns_parserr(&msg, ns_s_an, i, &rr) != 0)
			return (BRFS_TLSA_UNAVAILABLE);
		if (ns_rr_type(rr) != TLSA_RRTYPE)
			continue;
		rdlen = ns_rr_rdlen(rr);
		if (count == BRFS_TLSA_MAX || used + 2 + rdlen > outlen)
			return (BRFS_TLSA_UNAVAILABLE);
		out[used++] = (unsigned char)(rdlen >> 8);
		out[used++] = (unsigned char)(rdlen & 0xff);
		memcpy(out + used, ns_rr_rdata(rr), rdlen);
		used += rdlen;
		if (count == 0 || ns_rr_ttl(rr) < *ttl)
			*ttl = ns_rr_ttl(rr);
		count++;
	}
	return (count);
}
