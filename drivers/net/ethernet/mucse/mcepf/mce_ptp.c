// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#include <linux/netdevice.h>
#include <linux/ptp_classify.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/clk.h>

#include "mce.h"
#include "mce_n20/mce_hw_n20.h"
#include "mce_ptp.h"
#include "mce_txrx_lib.h"

//#define DEBUG_PTP_TX_TIMESTAMP

static int mce_ptp_adjfine(struct ptp_clock_info *ptp, long scaled_ppm)
{
	struct mce_pf *pf =
		container_of(ptp, struct mce_pf, ptp_clock_ops);
	struct mce_hw *hw = &pf->hw;
	unsigned long flags;

	spin_lock_irqsave(&pf->ptp_lock, flags);
	hw->ops->ptp_adjfine(hw, scaled_ppm);
	spin_unlock_irqrestore(&pf->ptp_lock, flags);

	return 0;
}

static int mce_ptp_adjtime(struct ptp_clock_info *ptp, s64 delta)
{
	struct mce_pf *pf =
		container_of(ptp, struct mce_pf, ptp_clock_ops);
	struct mce_hw *hw = &pf->hw;
	unsigned long flags;
	u32 sec, nsec;
	u32 quotient, reminder;
	int neg_adj = 0;

	if (delta < 0) {
		neg_adj = 1;
		delta = -delta;
	}

	if (delta == 0)
		return 0;

	quotient = div_u64_rem(delta, 1000000000ULL, &reminder);
	sec = quotient;
	nsec = reminder;

	spin_lock_irqsave(&pf->ptp_lock, flags);
	hw->ops->ptp_adjust_systime(hw, sec, nsec, neg_adj);
	spin_unlock_irqrestore(&pf->ptp_lock, flags);

	return 0;
}

static int mce_ptp_gettime(struct ptp_clock_info *ptp, struct timespec64 *ts)
{
	struct mce_pf *pf =
		container_of(ptp, struct mce_pf, ptp_clock_ops);
	struct mce_hw *hw = &pf->hw;
	unsigned long flags;
	u64 ns = 0;

	spin_lock_irqsave(&pf->ptp_lock, flags);
	hw->ops->ptp_get_systime(hw, &ns);
	spin_unlock_irqrestore(&pf->ptp_lock, flags);
	*ts = ns_to_timespec64(ns);

	return 0;
}

static int mce_ptp_settime(struct ptp_clock_info *ptp,
			   const struct timespec64 *ts)
{
	struct mce_pf *pf =
		container_of(ptp, struct mce_pf, ptp_clock_ops);
	struct mce_hw *hw = &pf->hw;
	unsigned long flags;

	spin_lock_irqsave(&pf->ptp_lock, flags);
	hw->ops->ptp_init_systime(hw, ts->tv_sec, ts->tv_nsec);
	spin_unlock_irqrestore(&pf->ptp_lock, flags);

	return 0;
}

static int mce_ptp_feature_enable(struct ptp_clock_info *ptp,
				  struct ptp_clock_request *rq, int on)
{
	/*TODO add support for enable the option 1588 feature PPS Auxiliary */
	return -EOPNOTSUPP;
}

int mce_ptp_get_ts_config(struct mce_pf *pf, struct ifreq *ifr)
{
	struct hwtstamp_config *config = &pf->tstamp_config;

	return copy_to_user(ifr->ifr_data, config, sizeof(*config)) ? -EFAULT :
								      0;
}

int mce_ptp_set_ts_config(struct mce_pf *pf, struct ifreq *ifr)
{
	struct mce_hw *hw = &pf->hw;
	struct hwtstamp_config config;

	if (!(pf->flags2 & MCE_FLAG2_PTP_ENABLED)) {
		dev_err(&pf->pdev->dev, "No support for HW time stamping\n");
		pf->ptp_tx_en = 0;
		pf->ptp_tx_en = 0;

		return -EOPNOTSUPP;
	}

	if (copy_from_user(&config, ifr->ifr_data, sizeof(config)))
		return -EFAULT;

	dev_info(&pf->pdev->dev,
		 "%s config flags:0x%x, tx_type:0x%x, rx_filter:0x%x\n",
		    __func__, config.flags, config.tx_type, config.rx_filter);
	/* reserved for future extensions */
	if (config.flags)
		return -EINVAL;

	if (config.tx_type != HWTSTAMP_TX_OFF &&
	    config.tx_type != HWTSTAMP_TX_ON)
		return -ERANGE;

	if (hw->ops->ptp_set_ts_config(hw, &config))
		return -ERANGE;

	pf->ptp_rx_en = ((config.rx_filter == HWTSTAMP_FILTER_NONE) ? 0 : 1);
	pf->ptp_tx_en = config.tx_type == HWTSTAMP_TX_ON;

	dev_info(&pf->pdev->dev,
		 "ptp config rx filter 0x%.2x tx_type 0x%.2x rx_en[%d] tx_en[%d]\n",
		config.rx_filter, config.tx_type, pf->ptp_rx_en, pf->ptp_tx_en);
	memcpy(&pf->tstamp_config, &config, sizeof(config));

	return copy_to_user(ifr->ifr_data, &config, sizeof(config)) ? -EFAULT : 0;
}

// maybe use axi_mhz ?
#define FRQU_NOW (500000000)
/* structure describing a PTP hardware clock */
// initernal ops for ptp
static struct ptp_clock_info mce_ptp_clock_ops = {
	.owner = THIS_MODULE,
	.name = "mce_ptp",
	.max_adj = FRQU_NOW,
	.n_alarm = 0,
	.n_ext_ts = 0,
	.n_per_out = 0,
	/* will be overwritten in stmmac_ptp_register */
	.n_pins = 0,
	/* should be 0 if not set */
	.adjfine = mce_ptp_adjfine,
	.adjtime = mce_ptp_adjtime,

	.gettime64 = mce_ptp_gettime,
	.settime64 = mce_ptp_settime,
	.enable = mce_ptp_feature_enable,
};

/* register it */
/* it is only belong to pf, since we can support 1 hardware ptp each pf */
int mce_ptp_register(struct mce_pf *pf)
{
	struct mce_hw *hw = &pf->hw;

	pf->ptp_tx_en = 0;
	pf->ptp_rx_en = 0;

	pf->ptp_clock_ops = mce_ptp_clock_ops;
	hw->clk_ptp_rate = FRQU_NOW;

	spin_lock_init(&pf->ptp_lock);
	pf->flags2 |= MCE_FLAG2_PTP_ENABLED;
	if (!pf->pdev)
		pr_debug("pdev dev is null\n");

	pf->ptp_clock = ptp_clock_register(&pf->ptp_clock_ops, &pf->pdev->dev);
	if (!pf->ptp_clock)
		pci_err(pf->pdev, "ptp clock register failed\n");

	if (IS_ERR(pf->ptp_clock)) {
		pci_err(pf->pdev, "ptp_clock_register failed\n");
		pf->ptp_clock = NULL;
	} else {
		pci_info(pf->pdev, "registered PTP clock\n");
	}
	pf_logd(LOG_PTP_WORK, "%s ptp register, clk rate:%lld\n", __func__,
		pf->clk_ptp_rate);
	return 0;
}

void mce_ptp_unregister(struct mce_pf *pf)
{
	/*1. stop the ptp module*/
	if (pf->ptp_clock) {
		ptp_clock_unregister(pf->ptp_clock);
		pf->ptp_clock = NULL;
		pr_debug("Removed PTP HW clock successfully on %s\n",
			 "mce_ptp");
	}
}

void mce_tx_hwtstamp_work(struct work_struct *work)
{
	struct mce_pf *pf =
		container_of(work, struct mce_pf, tx_hwtstamp_work);
	struct mce_hw *hw = &pf->hw;

	/* 1. read port belone timestatmp status reg */
	/* 2. status enabled read nsec and sec reg*/
	/* 3. */
	u64 nanosec = 0, sec = 0;

	if (!pf->ptp_tx_skb) {
		clear_bit_unlock(MCE_PTP_TX_IN_PROGRESS, pf->state);
		return;
	}

	pf_logd(LOG_PTP_WORK, "%s state:%d\n", __func__,
		hw->ops->ptp_tx_state(hw));

	if (hw->ops->ptp_tx_state(hw)) {
		struct sk_buff *skb = pf->ptp_tx_skb;
		struct skb_shared_hwtstamps shhwtstamps;
		u64 txstmp = 0;
		/* read and add nsec, sec turn to nsec*/
		hw->ops->ptp_tx_stamp(hw, &sec, &nanosec);
		/* when we read the timestamp finish need to notice the hardware
		 * that the timestamp need to update via set tx_hwts_clear-reg
		 * from high to low
		 */
		//printk("get tx time %llx %llx\n", sec, nanosec);
		txstmp = nanosec & PTP_HWTX_TIME_VALUE_MASK;
		txstmp += (sec & PTP_HWTX_TIME_VALUE_MASK) * 1000000000ULL;

		/* Clear the global tx_hwtstamp_skb pointer and force writes
		 * prior to notifying the stack of a Tx timestamp.
		 */
		memset(&shhwtstamps, 0, sizeof(shhwtstamps));
		shhwtstamps.hwtstamp = ns_to_ktime(txstmp);
		pf->ptp_tx_skb = NULL;
		/* force write prior to skb_tstamp_tx
		 * because the xmit will re used the point to store ptp skb
		 */
		wmb();

		skb_tstamp_tx(skb, &shhwtstamps);
		dev_consume_skb_any(skb);
		clear_bit_unlock(MCE_PTP_TX_IN_PROGRESS, pf->state);
	} else if (time_after(jiffies,
			      pf->tx_hwtstamp_start +
				      pf->tx_timeout_factor * HZ)) {
		/* this function will mark the skb drop*/
		if (pf->ptp_tx_skb)
			dev_kfree_skb_any(pf->ptp_tx_skb);
		pf->ptp_tx_skb = NULL;
		pf->tx_hwtstamp_timeouts++;
		clear_bit_unlock(MCE_PTP_TX_IN_PROGRESS, pf->state);
		dev_warn(&pf->pdev->dev, "clearing Tx timestamp hang\n");
	} else {
		/* reschedule to check later */
		schedule_work(&pf->tx_hwtstamp_work);
	}
}

static void __maybe_unused print_desc(u8 *buf, int len)
{
	int i;

	pr_info("desc is %d:\n", len);

	for (i = 0; i < len; i = i + 4) {
		pr_info("%02x %02x %02x %02x\n", *(buf + i), *(buf + 1 + i),
			*(buf + 2 + i), *(buf + 3 + i));
	}
}

/* get rx hwstamps */
void mce_ptp_get_rx_hwstamp(struct mce_pf *pf, struct mce_rx_desc_up *desc,
			    struct sk_buff *skb)
{
	u64 ns = 0;
	u64 tsvalueh = 0, tsvaluel = 0;
	struct skb_shared_hwtstamps *hwtstamps = NULL;

	if (!skb || !pf->ptp_rx_en) {
		dev_warn(&pf->pdev->dev,
			 "hwstamp skb is null or rx_en iszero %u\n",
			   pf->ptp_rx_en);
		return;
	}

	//if (!desc->timestamp_l)
//		return;
	if (likely(!(desc->cmd & cpu_to_le32(MCE_RXD_STAT_PTP))))
		return;
	hwtstamps = skb_hwtstamps(skb);
	/* because of rx hwstamp store before the mac head
	 * skb->head and skb->data is point to same location when call alloc_skb
	 * so we must move 16 bytes the skb->data to the mac head location
	 * but for the head point if we need move the skb->head need to be diss
	 */
	/* low8bytes is null high8bytes is timestamp
	 * high32bit is seconds low32bits is nanoseconds
	 */
	tsvalueh = le32_to_cpu(desc->timestamp_h_vlan_tag2);
	tsvaluel = le32_to_cpu(desc->timestamp_l);
	//printk("get rx %llx %llx\n", tsvalueh, tsvaluel);
	/*
	 * if ((tsvaluel == 0) || (tsvaluel == 0)) {
	 * print_desc((u8 *)desc, sizeof(*desc));
	 * print_desc((u8 *)skb->data, le16_to_cpu(desc->data_len));
	 * printk("--\n");
	 * }
	 */

	ns = tsvaluel & MCE_RX_NSEC_MASK;
	ns += ((tsvalueh & MCE_RX_SEC_MASK) * 1000000000ULL);

	hwtstamps->hwtstamp = ns_to_ktime(ns);
	pf_logd(LOG_PTP_WORK, "%s ns:%lld\n", __func__, ns);
}
