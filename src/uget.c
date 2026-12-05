/* Really stupid get-file-over-http program/function
 *
 * Copyright (c) 2021-2023  Joachim Wiberg <troglobit@gmail.com>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.a
 */

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/socket.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Device descriptions are a few kilobytes, give up on replies above this */
#define MAX_REPLY_SIZE (1024 * 1024)

/* Time to wait for a device to accept the connection, in milliseconds */
#define CONNECT_TIMEOUT 2000

/* Time allowed for reading the reply of a device, in milliseconds */
#define REPLY_TIMEOUT 3000

/* Decoder state for a body sent with Transfer-Encoding: chunked */
struct chunk {
	enum { CHUNK_OFF, CHUNK_SIZE, CHUNK_DATA, CHUNK_LAST, CHUNK_BAD } state;
	char   line[32];	/* Line with the size of the chunk, in hex */
	size_t pos;
	size_t left;		/* Data left of the chunk */
};

/*
 * Split http://host[:port][/path] into its parts.  The URL is left as it
 * is, the caller may want to print it.  Other schemes, userinfo and IPv6
 * addresses are refused, they cannot be fetched from here.
 */
static int split(char *url, char *host, size_t len, uint16_t *port, char **location)
{
	unsigned long num = 80;
	char *ptr;
	size_t hlen;

	if (!url || strncasecmp(url, "http://", 7))
		return -1;
	url += 7;

	/* The host ends at the port, at the path, or with the URL */
	hlen = strcspn(url, ":/?#");
	if (!hlen || hlen >= len || memchr(url, '@', hlen))
		return -1;
	memcpy(host, url, hlen);
	host[hlen] = 0;

	ptr = &url[hlen];
	if (*ptr == ':') {
		if (!isdigit((unsigned char)ptr[1]))
			return -1;

		num = strtoul(&ptr[1], &ptr, 10);
		if (num < 1 || num > 65535)
			return -1;
	}

	/* Nothing but the path may follow, not even a query on its own */
	if (*ptr && *ptr != '/')
		return -1;
	*port = num;

	/* The request line adds the leading slash, also for an empty path */
	if (*ptr == '/')
		ptr++;
	*location = ptr;

	return 0;
}

static int nslookup(char *server, uint16_t port, struct addrinfo **result)
{
	struct addrinfo hints;
	char service[10];
	int rc;

	snprintf(service, sizeof(service), "%d", port);

	memset(&hints, 0, sizeof(struct addrinfo));
	hints.ai_family   = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags    = 0;
	hints.ai_protocol = 0;

	rc = getaddrinfo(server, service, &hints, result);
	if (rc) {
		warnx("Failed looking up %s:%s: %s", server, service, gai_strerror(rc));
		return -1;
	}

	return 0;
}

static int get(int sd, struct addrinfo *ai, char *host, uint16_t port, char *location)
{
	struct pollfd pfd;
	ssize_t num;
	char buf[1024];
	int len;

	len = snprintf(buf, sizeof(buf), "GET /%s HTTP/1.1\r\n"
		       "Host: %s:%d\r\n"
		       "Cache-Control: no-cache\r\n"
		       "Connection: close\r\n"
		       "Pragma: no-cache\r\n"
		       "Accept: text/xml, application/xml\r\n"
		       "User-Agent: ssdp-scan/1.0 UPnP/1.0\r\n"
		       "\r\n",
		       location, host, port);
	if (len < 0 || (size_t)len >= sizeof(buf)) {
		warnx("URL too long, skipping HTTP GET to %s:%d", host, port);
		close(sd);
		return -1;
	}

	num = sendto(sd, buf, len, MSG_NOSIGNAL, ai->ai_addr, ai->ai_addrlen);
	if (num < 0) {
		warn("Failed sending HTTP GET /%s to %s:%d", location, host, port);
		close(sd);
		return -1;
	}

	pfd.fd = sd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 1000) < 0) {
		warn("Server %s", host);
		close(sd);
		return -1;
	}

	return sd;
}

/* connect() that gives up after CONNECT_TIMEOUT or when a signal arrives */
static int try_connect(int sd, struct sockaddr *addr, socklen_t len)
{
	struct pollfd pfd;
	socklen_t elen;
	int flags, rc, err = 0;

	flags = fcntl(sd, F_GETFL);
	if (flags < 0 || fcntl(sd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;

	rc = connect(sd, addr, len);
	if (rc < 0 && errno == EINPROGRESS) {
		pfd.fd = sd;
		pfd.events = POLLOUT;
		rc = poll(&pfd, 1, CONNECT_TIMEOUT);
		if (rc > 0) {
			elen = sizeof(err);
			rc = getsockopt(sd, SOL_SOCKET, SO_ERROR, &err, &elen);
			if (!rc && err) {
				errno = err;
				rc = -1;
			}
		} else if (!rc) {
			errno = ETIMEDOUT;
			rc = -1;
		}
	}
	if (rc < 0)
		return -1;

	return fcntl(sd, F_SETFL, flags);
}

static int hello(struct addrinfo *ai, uint16_t port, char *location)
{
	struct sockaddr_in *sin;
	struct addrinfo *rp;
	char host[20];
	int sd, intr;

	for (rp = ai; rp != NULL; rp = rp->ai_next) {
		struct timeval timeout = { 0, 200000 };
#ifdef SO_NOSIGPIPE
		int on = 1;
#endif

		sd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
		if (sd == -1)
			continue;

		/* Attempt to adjust recv timeout */
		if (setsockopt(sd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
			warn("Failed setting recv() timeout");

#ifdef SO_NOSIGPIPE
		/* For systems without MSG_NOSIGNAL */
		if (setsockopt(sd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) < 0)
			warn("Failed setting SO_NOSIGPIPE");
#endif

		if (try_connect(sd, rp->ai_addr, rp->ai_addrlen) != -1)
			break;	/* Success */
		intr = errno == EINTR;

		sin = (struct sockaddr_in *)rp->ai_addr;
		inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host));
		warn("Failed connecting to %s:%d", host, ntohs(sin->sin_port));

		close(sd);
		if (intr)
			return -1;	/* Interrupted, do not try the next address */
	}

	if (rp == NULL)
		return -1;

	sin = (struct sockaddr_in *)rp->ai_addr;
	inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host));

	return get(sd, rp, host, port, location);
}

/* Does the header have a Transfer-Encoding field that lists chunked? */
static int is_chunked(char *head)
{
	char *ptr = head;

	while ((ptr = strstr(ptr, "\r\n"))) {
		ptr += 2;
		if (strncasecmp(ptr, "Transfer-Encoding:", 18))
			continue;

		for (ptr += 18; *ptr && *ptr != '\r'; ptr++) {
			if (!strncasecmp(ptr, "chunked", 7))
				return 1;
		}
	}

	return 0;
}

/*
 * Decode a part of a chunked body.  Each chunk is a line with its size
 * in hex, that many bytes of data, and CR LF.  Size zero ends the body.
 */
static void dechunk(struct chunk *c, char *buf, size_t len, FILE *fp)
{
	size_t num;
	char *end;
	char ch;

	while (len > 0 && (c->state == CHUNK_SIZE || c->state == CHUNK_DATA)) {
		if (c->state == CHUNK_DATA) {
			num = len < c->left ? len : c->left;
			fwrite(buf, 1, num, fp);
			buf += num;
			len -= num;

			c->left -= num;
			if (!c->left)
				c->state = CHUNK_SIZE;
			continue;
		}

		ch = *buf++;
		len--;
		if (!c->pos) {
			/* The CR LF that ends the data of the previous chunk */
			if (ch == '\r' || ch == '\n')
				continue;
			if (!isxdigit((unsigned char)ch)) {
				c->state = CHUNK_BAD;
				continue;
			}
		}
		if (ch != '\n') {
			if (c->pos < sizeof(c->line) - 1)
				c->line[c->pos++] = ch;
			continue;
		}

		/* A size that overflows or fills the line cannot be used */
		c->line[c->pos] = 0;
		c->pos   = 0;
		errno    = 0;
		c->left  = strtoul(c->line, &end, 16);
		if (errno || end == &c->line[sizeof(c->line) - 1])
			c->state = CHUNK_BAD;
		else
			c->state = c->left ? CHUNK_DATA : CHUNK_LAST;
	}
}

/* Milliseconds on a clock that is not affected when the time is set */
static long long now(void)
{
	struct timespec ts;

	/* Without such a clock no reply is late */
	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

FILE *uget(char *url)
{
	struct addrinfo *ai;
	struct chunk chunk;
	long long start;
	ssize_t num;
	size_t len = 0, hlen = 0;
	uint16_t port = 80;
	FILE *fp;
	char *location;
	char *ptr;
	char server[256];
	char head[4096];
	char buf[256];
	int header = 1, code = 0, late = 0;
	int sd;

	if (split(url, server, sizeof(server), &port, &location))
		return NULL;

	if (nslookup(server, port, &ai))
		return NULL;

	sd = hello(ai, port, location);
	freeaddrinfo(ai);
	if (-1 == sd)
		return NULL;

	fp = tmpfile();
	if (!fp) {
		warn("Failed creating temporary file");
		close(sd);
		return NULL;
	}

	start = now();
	memset(&chunk, 0, sizeof(chunk));
	while (!ferror(fp) && (num = recv(sd, buf, sizeof(buf) - 1, 0)) > 0) {
		len += num;
		if (len > MAX_REPLY_SIZE)
			break;

		/* A device may go on sending for ever, a little at a time */
		if (now() - start > REPLY_TIMEOUT) {
			late = 1;
			break;
		}

		buf[num] = 0;
		ptr = buf;
		if (header) {
			/* The header may be long and arrive in parts */
			if (hlen + num >= sizeof(head))
				break;
			memcpy(&head[hlen], buf, num + 1);
			hlen += num;

			ptr = strstr(head, "\r\n\r\n");
			if (!ptr)
				continue;

			if (sscanf(head, "HTTP/%*u.%*u %3d", &code) != 1 || code != 200)
				break;

			ptr[2] = 0;
			if (is_chunked(head))
				chunk.state = CHUNK_SIZE;

			/* The body starts with what came after the header */
			ptr += 4;
			num  = &head[hlen] - ptr;
			header = 0;
		}

		if (chunk.state == CHUNK_OFF) {
			fputs(ptr, fp);
			continue;
		}

		dechunk(&chunk, ptr, num, fp);
		if (chunk.state == CHUNK_LAST || chunk.state == CHUNK_BAD)
			break;
	}

	if (len > MAX_REPLY_SIZE) {
		warnx("Reply from %s:%d is too large, skipping", server, port);
		close(sd);
		fclose(fp);
		return NULL;
	}

	if (late) {
		warnx("Reply from %s:%d takes too long, skipping", server, port);
		close(sd);
		fclose(fp);
		return NULL;
	}

	if (header || chunk.state == CHUNK_BAD) {
		if (header && code > 0)
			warnx("HTTP status %d from %s:%d, skipping", code, server, port);
		else
			warnx("No valid HTTP reply from %s:%d, skipping", server, port);
		close(sd);
		fclose(fp);
		return NULL;
	}

	if (fflush(fp) || ferror(fp)) {
		warn("Failed writing temporary file");
		close(sd);
		fclose(fp);
		return NULL;
	}

	shutdown(sd, SHUT_RDWR);
	close(sd);

	rewind(fp);
	return fp;
}

#ifndef _CACHEDIR
static int usage(void)
{
	printf("Usage: uget URL\n");
	return 0;
}

int main(int argc, char *argv[])
{
	FILE *fp;
	char buf[256];

	if (argc < 2)
		return usage();

	fp = uget(argv[1]);
	if (!fp)
		errx(1, "Failed fetching %s", argv[1]);

	while (fgets(buf, sizeof(buf), fp))
		fputs(buf, stdout);
	fclose(fp);

	return 0;
}
#endif
