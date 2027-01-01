// SPDX-License-Identifier: GPL-2.0
// Two network cards with a cable between them, stamp0 and stamp1. Each has a
// clock of its own that runs wrong, and stamps packets with it, as a card with
// PTP support does. For tests of PTP with time stamps in hardware, because
// neither veth nor the cards of QEMU can do it.
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/module.h>
#include <linux/net_tstamp.h>
#include <linux/netdevice.h>
#include <linux/ptp_clock_kernel.h>
#include <linux/rtnetlink.h>
#include <linux/timecounter.h>
#include <linux/timekeeping.h>

#define SHIFT 28
#define MULT (1 << SHIFT)

struct card {
	struct net_device *dev, *other;
	struct ptp_clock *ptp;
	struct ptp_clock_info info;
	struct cyclecounter cycles;
	struct timecounter time;
	struct kernel_hwtstamp_config config;
	spinlock_t lock;
	u32 mult;
};

static struct net_device *cards[2];

static u64 raw(const struct cyclecounter *c)
{
	return ktime_get_raw_ns();
}

static u64 now(struct card *c)
{
	unsigned long flags;
	u64 t;

	spin_lock_irqsave(&c->lock, flags);
	t = timecounter_read(&c->time);
	spin_unlock_irqrestore(&c->lock, flags);
	return t;
}

static int adjfine(struct ptp_clock_info *info, long ppm)
{
	struct card *c = container_of(info, struct card, info);
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	timecounter_read(&c->time);
	c->cycles.mult = adjust_by_scaled_ppm(c->mult, ppm);
	spin_unlock_irqrestore(&c->lock, flags);
	return 0;
}

static int adjtime(struct ptp_clock_info *info, s64 delta)
{
	struct card *c = container_of(info, struct card, info);
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	timecounter_adjtime(&c->time, delta);
	spin_unlock_irqrestore(&c->lock, flags);
	return 0;
}

static int gettime(struct ptp_clock_info *info, struct timespec64 *ts)
{
	*ts = ns_to_timespec64(now(container_of(info, struct card, info)));
	return 0;
}

static int settime(struct ptp_clock_info *info, const struct timespec64 *ts)
{
	struct card *c = container_of(info, struct card, info);
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	timecounter_init(&c->time, &c->cycles, timespec64_to_ns(ts));
	spin_unlock_irqrestore(&c->lock, flags);
	return 0;
}

// The time has to be read before the counter wraps.
static long work(struct ptp_clock_info *info)
{
	now(container_of(info, struct card, info));
	return HZ;
}

static netdev_tx_t xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct card *c = netdev_priv(dev), *o = netdev_priv(c->other);
	struct skb_shared_hwtstamps t = {};
	struct sk_buff *sent;

	skb_tx_timestamp(skb);
	if ((skb_shinfo(skb)->tx_flags & SKBTX_HW_TSTAMP) && c->config.tx_type == HWTSTAMP_TX_ON) {
		skb_shinfo(skb)->tx_flags |= SKBTX_IN_PROGRESS;
		t.hwtstamp = ns_to_ktime(now(c));
		skb_tstamp_tx(skb, &t);
	}
	// The sender still reads its time from the packet, so the other side gets a copy.
	sent = skb_copy(skb, GFP_ATOMIC);
	consume_skb(skb);
	if (!sent || __dev_forward_skb(c->other, sent))
		return NETDEV_TX_OK;
	if (o->config.rx_filter != HWTSTAMP_FILTER_NONE)
		skb_hwtstamps(sent)->hwtstamp = ns_to_ktime(now(o));
	netif_rx(sent);
	return NETDEV_TX_OK;
}

static int hwtstamp_get(struct net_device *dev, struct kernel_hwtstamp_config *k)
{
	*k = ((struct card *)netdev_priv(dev))->config;
	return 0;
}

static int hwtstamp_set(struct net_device *dev, struct kernel_hwtstamp_config *k, struct netlink_ext_ack *ack)
{
	if (k->rx_filter != HWTSTAMP_FILTER_NONE)
		k->rx_filter = HWTSTAMP_FILTER_ALL;
	((struct card *)netdev_priv(dev))->config = *k;
	return 0;
}

static int ts_info(struct net_device *dev, struct kernel_ethtool_ts_info *i)
{
	i->so_timestamping = SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE |
			     SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_RAW_HARDWARE;
	i->phc_index = ptp_clock_index(((struct card *)netdev_priv(dev))->ptp);
	i->tx_types = BIT(HWTSTAMP_TX_OFF) | BIT(HWTSTAMP_TX_ON);
	i->rx_filters = BIT(HWTSTAMP_FILTER_NONE) | BIT(HWTSTAMP_FILTER_ALL);
	return 0;
}

static const struct net_device_ops ops = {
	.ndo_start_xmit = xmit,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_hwtstamp_get = hwtstamp_get,
	.ndo_hwtstamp_set = hwtstamp_set,
};

static const struct ethtool_ops tools = { .get_link = ethtool_op_get_link, .get_ts_info = ts_info };

static void leave(void)
{
	for (int n = 0; n < 2; n++) {
		struct card *c;

		if (!cards[n])
			continue;
		c = netdev_priv(cards[n]);
		if (cards[n]->reg_state == NETREG_REGISTERED)
			unregister_netdev(cards[n]);
		if (!IS_ERR_OR_NULL(c->ptp))
			ptp_clock_unregister(c->ptp);
	}
	for (int n = 0; n < 2; n++)
		if (cards[n])
			free_netdev(cards[n]);
}

static int __init enter(void)
{
	int err = -ENOMEM;

	for (int n = 0; n < 2; n++) {
		cards[n] = alloc_etherdev(sizeof(struct card));
		if (!cards[n])
			goto failed;
	}
	for (int n = 0; n < 2; n++) {
		struct net_device *dev = cards[n];
		struct card *c = netdev_priv(dev);

		c->dev = dev;
		c->other = cards[!n];
		spin_lock_init(&c->lock);
		// Wrong by 20 and minus 30 millionths, and by the years since 1970.
		c->mult = adjust_by_scaled_ppm(MULT, (n ? -30 : 20) * 65536L);
		c->cycles = (struct cyclecounter){ .read = raw, .mask = CYCLECOUNTER_MASK(64), .mult = c->mult, .shift = SHIFT };
		timecounter_init(&c->time, &c->cycles, 1000000000ULL * 3600 * n);
		c->info = (struct ptp_clock_info){ .owner = THIS_MODULE, .name = "test card", .max_adj = 100000000, .adjfine = adjfine,
			.adjtime = adjtime, .gettime64 = gettime, .settime64 = settime, .do_aux_work = work };
		c->ptp = ptp_clock_register(&c->info, NULL);
		if (IS_ERR_OR_NULL(c->ptp))
			goto failed;
		ptp_schedule_worker(c->ptp, HZ);
		snprintf(dev->name, IFNAMSIZ, "stamp%d", n);
		dev->netdev_ops = &ops;
		dev->ethtool_ops = &tools;
		dev->priv_flags &= ~IFF_TX_SKB_SHARING;
		dev->features |= NETIF_F_HIGHDMA;
		eth_hw_addr_random(dev);
		err = register_netdev(dev);
		if (err)
			goto failed;
	}
	return 0;
failed:
	leave();
	return err;
}

module_init(enter);
module_exit(leave);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Two connected network cards with PTP clocks, for tests");
