/* Lets Suricata take large packets from the kernel in one piece.
 *
 * The kernel joins the packets of a connection into pieces of up to 64 KB.
 * Suricata can read those, but does not tell the kernel, which then cuts them
 * into 1500 bytes again and hands over each one. That takes far more time than
 * the inspection itself. This library is loaded with Suricata and tells the
 * kernel when a queue is opened. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <stdint.h>
#include <stdio.h>

struct nfq_q_handle;
int nfq_set_queue_flags(struct nfq_q_handle *, uint32_t mask, uint32_t flags);

int nfq_set_mode(struct nfq_q_handle *queue, uint8_t mode, uint32_t range)
{
	int (*next)(struct nfq_q_handle *, uint8_t, uint32_t);

	*(void **)&next = dlsym(RTLD_NEXT, "nfq_set_mode");
	if (nfq_set_queue_flags(queue, NFQA_CFG_F_GSO, NFQA_CFG_F_GSO) < 0)
		fputs("The kernel cuts large packets, so inspection is slow\n", stderr);
	return next(queue, mode, range);
}
