/* What the measurements of run.py need:
 *   load echo PORT                          answers each UDP packet
 *   load ping ADDRESS PORT SECONDS          times an answer each millisecond
 *   load send ADDRESS PORT SECONDS FLOWS SIZE   sends UDP packets as fast as it can */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static int compare(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

static int open_to(const char *address, int port)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = inet_addr(address) };
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0 || connect(s, (void *)&to, sizeof to))
		die("connect");
	return s;
}

int main(int n, char **v)
{
	struct sched_param first = { .sched_priority = 50 };
	char b[65536] = { 0 };
	if (n == 3 && !strcmp(v[1], "echo")) {
		sched_setscheduler(0, SCHED_FIFO, &first);
		struct sockaddr_in from, me = { .sin_family = AF_INET, .sin_port = htons(atoi(v[2])) };
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		if (bind(s, (void *)&me, sizeof me))
			die("bind");
		for (;;) {
			socklen_t l = sizeof from;
			ssize_t got = recvfrom(s, b, sizeof b, 0, (void *)&from, &l);
			if (got > 0)
				sendto(s, b, got, 0, (void *)&from, l);
		}
	}
	if (n == 5 && !strcmp(v[1], "ping")) {
		sched_setscheduler(0, SCHED_FIFO, &first);
		int s = open_to(v[2], atoi(v[3])), count = atoi(v[4]) * 1000, got = 0;
		double *t = calloc(count, sizeof *t);
		for (int i = 0; i < count; i++) {
			double sent = now();
			struct pollfd p = { .fd = s, .events = POLLIN };
			memcpy(b, &i, sizeof i);
			send(s, b, 64, 0);
			while (poll(&p, 1, 200) > 0) {
				int which;
				if (recv(s, &which, sizeof which, 0) > 0 && which == i) {
					t[got++] = now() - sent;
					break;
				}
			}
			double left = sent + 1000 - now();
			if (left > 0)
				usleep(left);
		}
		qsort(t, got, sizeof *t, compare);
		if (!got)
			return 1;
		printf("{\"p50\": %.0f, \"p99\": %.0f, \"p999\": %.0f, \"lost\": %.2f}\n", t[got / 2], t[(int)(got * .99)], t[(int)(got * .999)], 100.0 * (count - got) / count);
		return 0;
	}
	if (n == 7 && !strcmp(v[1], "send")) {
		int flows = atoi(v[5]), size = atoi(v[6]), many = 64, *s = calloc(flows, sizeof *s);
		for (int i = 0; i < flows; i++) {
			s[i] = open_to(v[2], atoi(v[3]));
			if (setsockopt(s[i], IPPROTO_UDP, UDP_SEGMENT, &size, sizeof size))
				die("UDP_SEGMENT");
		}
		for (double end = now() + atoi(v[4]) * 1e6; now() < end;)
			for (int i = 0; i < flows; i++)
				if (send(s[i], b, size * many, 0) < 0 && errno != ENOBUFS && errno != ECONNREFUSED)
					die("send");
		return 0;
	}
	fputs("see the top of load.c\n", stderr);
	return 2;
}
