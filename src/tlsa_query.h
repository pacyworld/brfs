#ifndef BRFS_TLSA_QUERY_H
#define BRFS_TLSA_QUERY_H

#include <stddef.h>

struct sockaddr_in;

#define	BRFS_TLSA_MAX		64	/* records per answer */
#define	BRFS_TLSA_UNAVAILABLE	(-1)	/* no usable answer from DNS */

/*
 * Look up the TLSA records of `qname`.  Returns the number of records, 0
 * when the name publishes none, or BRFS_TLSA_UNAVAILABLE.  Each record is
 * written to `out` as a big-endian u16 length and that many RDATA bytes;
 * `ttl` receives the lowest TTL.  `server` replaces the configured
 * nameservers when not NULL (tests).
 */
int	brfs_tlsa_query(const char *qname, const struct sockaddr_in *server,
	    unsigned char *out, size_t outlen, unsigned int *ttl);

#endif
