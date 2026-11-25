// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#include "mce.h"
#include "mce_lib.h"
#include "mce_devlink.h"
#include "mce_eswitch.h"
#include "./mucse_auxiliary/mce_idc.h"
#include "mce_fwchnl.h"

#define MCE_PORT_OPT_DESC_LEN	50
enum mce_version_type {
	MCE_VERSION_FIXED,
	MCE_VERSION_RUNNING,
	MCE_VERSION_STORED,
};

/* context for devlink info version reporting */
struct mce_info_ctx {
	char buf[128];
	struct mce_orom_info pending_orom;
	struct mce_nvm_info pending_nvm;
	struct mce_netlist_info pending_netlist;
	struct mce_hw_dev_caps dev_caps;
};

#define fixed(key, getter) { MCE_VERSION_FIXED, key, getter, NULL }
#define running(key, getter) { MCE_VERSION_RUNNING, key, getter, NULL }
#define stored(key, getter, fallback) \
	{ MCE_VERSION_STORED, key, getter, fallback }

/* The combined() macro inserts both the running entry as well as a stored
 * entry. The running entry will always report the version from the active
 * handler. The stored entry will first try the pending handler, and fallback
 * to the active handler if the pending function does not report a version.
 * The pending handler should check the status of a pending update for the
 * relevant flash component. It should only fill in the buffer in the case
 * where a valid pending version is available. This ensures that the related
 * stored and running versions remain in sync, and that stored versions are
 * correctly reported as expected.
 */
#define combined(key, active, pending) \
	(running(key, active), stored(key, pending, active))

static void mce_info_fw_version(struct mce_pf *pf, struct mce_info_ctx *ctx)
{
	snprintf(ctx->buf, sizeof(ctx->buf), "%u.%u.%u.%u",
		 pf->hw.fw_version >> 24, (pf->hw.fw_version >> 16) & 0xff,
		 (pf->hw.fw_version >> 8) & 0xff,
		 (pf->hw.fw_version >> 0) & 0xff);
}

static void mce_info_pxe_version(struct mce_pf *pf, struct mce_info_ctx *ctx)
{
	unsigned int pxe_version = pf->hw.fw_stat.pxe_version;

	snprintf(ctx->buf, sizeof(ctx->buf), "%u.%u.%u.%u", (pxe_version >> 24),
		 (pxe_version >> 16) & 0xff, (pxe_version >> 8) & 0xff,
		 (pxe_version >> 0) & 0xff);
}

static const struct mce_devlink_version {
	enum mce_version_type type;
	const char *key;
	void (*getter)(struct mce_pf *pf, struct mce_info_ctx *ctx);
	void (*fallback)(struct mce_pf *pf, struct mce_info_ctx *ctx);
} mce_devlink_versions[] = {
	running(DEVLINK_INFO_VERSION_GENERIC_FW, mce_info_fw_version),
	running("pxe", mce_info_pxe_version),
};

static void mce_info_get_dsn(struct mce_pf *pf, struct mce_info_ctx *ctx)
{
	u8 dsn[8];

	/* Copy the DSN into an array in Big Endian format */
	put_unaligned_be64(pci_get_dsn(pf->pdev), dsn);

	snprintf(ctx->buf, sizeof(ctx->buf), "%8phD", dsn);
}

/**
 * mce_devlink_info_get - .info_get devlink handler
 * @devlink: devlink instance structure
 * @req: the devlink info request
 * @extack: extended netdev ack structure
 *
 * Callback for the devlink .info_get operation. Reports information about the
 * device.
 *
 * Return: zero on success or an error code on failure.
 */
static int mce_devlink_info_get(struct devlink *devlink,
				struct devlink_info_req *req,
				  struct netlink_ext_ack *extack)
{
	struct mce_pf *pf = devlink_priv(devlink);
	struct mce_info_ctx *ctx;
	u32 i;
	int err;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	mce_info_get_dsn(pf, ctx);

	err = devlink_info_serial_number_put(req, ctx->buf);
	if (err) {
		NL_SET_ERR_MSG_MOD(extack, "Unable to set serial number");
		goto out_free_ctx;
	}

	for (i = 0; i < ARRAY_SIZE(mce_devlink_versions); i++) {
		enum mce_version_type type = mce_devlink_versions[i].type;
		const char *key = mce_devlink_versions[i].key;

		memset(ctx->buf, 0, sizeof(ctx->buf));

		mce_devlink_versions[i].getter(pf, ctx);
		/* If the default getter doesn't report a version, use the
		 * fallback function. This is primarily useful in the case of
		 * "stored" versions that want to report the same value as the
		 * running version in the normal case of no pending update.
		 */
		if (ctx->buf[0] == '\0' && mce_devlink_versions[i].fallback)
			mce_devlink_versions[i].fallback(pf, ctx);

		/* Do not report missing versions */
		if (ctx->buf[0] == '\0')
			continue;

		switch (type) {
		case MCE_VERSION_FIXED:
			err =
			    devlink_info_version_fixed_put(req, key, ctx->buf);
			if (err) {
				NL_SET_ERR_MSG_MOD(extack,
						   "Unable to set fixed version");
				goto out_free_ctx;
			}
			break;
		case MCE_VERSION_RUNNING:
			err =
			    devlink_info_version_running_put(req, key,
							     ctx->buf);
			if (err) {
				NL_SET_ERR_MSG_MOD(extack,
						   "Unable to set running version");
				goto out_free_ctx;
			}
			break;
		case MCE_VERSION_STORED:
			err =
			    devlink_info_version_stored_put(req, key, ctx->buf);
			if (err) {
				NL_SET_ERR_MSG_MOD(extack,
						   "Unable to set stored version");
				goto out_free_ctx;
			}
			break;
		}
	}
 out_free_ctx:
	kfree(ctx);
	return err;
}

static const struct devlink_ops mce_devlink_ops = {
	.eswitch_mode_get = mce_eswitch_mode_get,
	.eswitch_mode_set = mce_eswitch_mode_set,
	.info_get = mce_devlink_info_get,
};

static void mce_devlink_free(void *devlink_ptr)
{
	devlink_free((struct devlink *)devlink_ptr);
}

/**
 * mce_allocate_pf - Allocate devlink and return PF structure pointer
 * @dev: the device to allocate for
 *
 * Allocate a devlink instance for this device and return the private area as
 * the PF structure. The devlink memory is kept track of through devres by
 * adding an action to remove it when unwinding.
 */
struct mce_pf *mce_allocate_pf(struct device *dev)
{
	struct devlink *devlink;

	devlink = devlink_alloc(&mce_devlink_ops, sizeof(struct mce_pf));
	if (!devlink)
		return NULL;

	/* Add an action to teardown the devlink when unwinding the driver */
	if (devm_add_action(dev, mce_devlink_free, devlink)) {
		devlink_free(devlink);
		return NULL;
	}

	return (struct mce_pf *)devlink_priv(devlink);
}

/**
 * mce_devlink_register - Register devlink interface for this PF
 * @pf: the PF to register the devlink for.
 *
 * Register the devlink instance associated with this physical function.
 *
 * Return: zero on success or an error code on failure.
 */
void mce_devlink_register(struct mce_pf *pf)
{
	struct devlink *devlink = priv_to_devlink(pf);

//#ifdef HAVE_DEVLINK_SET_FEATURES
//	devlink_set_features(devlink, DEVLINK_F_RELOAD);
//#endif /* HAVE_DEVLINK_SET_FEATURES */
	devlink_register(devlink, mce_pf_to_dev(pf));

	devlink_reload_enable(devlink);
}

/**
 * mce_devlink_unregister - Unregister devlink resources for this PF.
 * @pf: the PF structure to cleanup
 *
 * Releases resources used by devlink and cleans up associated memory.
 */
void mce_devlink_unregister(struct mce_pf *pf)
{
	struct devlink *devlink = priv_to_devlink(pf);

	devlink_reload_disable(devlink);

	devlink_unregister(devlink);
}

static void __maybe_unused
mce_devlink_set_switch_id(struct mce_pf *pf, struct netdev_phys_item_id *ppid)
{
	struct pci_dev *pdev = pf->pdev;
	u64 id;

	id = pci_get_dsn(pdev);

	ppid->id_len = sizeof(id);
	put_unaligned_be64(id, &ppid->id);
}

/**
 * mce_devlink_create_vf_port - Create a devlink port for this VF
 * @vf: the VF to create a port for
 *
 * Create and register a devlink_port for this VF.
 *
 * Return: zero on success or an error code on failure.
 */
int mce_devlink_create_vf_port(struct mce_pf *pf, int vfid)
{
	struct devlink_port_attrs attrs = {};
	struct devlink_port *devlink_port;
	struct mce_vf *vf = mce_pf_to_vf(pf);
	struct vf_info *vfinfo = &vf->vfinfo[vfid];
	struct devlink *devlink;
	struct mce_vsi *vsi;
	struct device *dev;
	int err;

	dev = mce_pf_to_dev(pf);
	devlink_port = &vfinfo->devlink_port;

	vsi = mce_get_vf_vsi(pf, vfid);
	if (!vsi)
		return -EINVAL;

	attrs.flavour = DEVLINK_PORT_FLAVOUR_PCI_VF;
	attrs.pci_vf.pf = pf->hw.bus.func;
	attrs.pci_vf.vf = vfid;

	devlink_port_attrs_set(devlink_port, &attrs);
	devlink = priv_to_devlink(pf);

	err = devlink_port_register(devlink, devlink_port, vsi->idx);
	if (err) {
		dev_err(mce_pf_to_dev(pf),
			"Failed to create devlink port for VF %d", vfid);
		return err;
	}

	return 0;
}

/**
 * mce_devlink_destroy_vf_port - Destroy the devlink_port for this VF
 * @vf: the VF to cleanup
 *
 * Unregisters the devlink_port structure associated with this VF.
 */
void mce_devlink_destroy_vf_port(struct mce_pf *pf, int vfid)
{
	struct devlink_port *devlink_port;
	struct mce_vf *vf = mce_pf_to_vf(pf);
	struct vf_info *vfinfo = &vf->vfinfo[vfid];

	devlink_port = &vfinfo->devlink_port;

	devlink_port_type_clear(devlink_port);
	devlink_port_unregister(devlink_port);
}

static int mce_test_validate(struct devlink *devlink, u32 id,
			     union devlink_param_value val,
			     struct netlink_ext_ack *extack)
{
	struct mce_pf *pf __maybe_unused = devlink_priv(devlink);
	char *value = val.vstr;
	int err = -EINVAL;

	if (!strcmp(value, "t1"))
		return 0;
	else if (!strcmp(value, "t0"))
		return 0;

	return err;
}

/*
 * devlink dev param show
 */
static int mce_test_get(struct devlink *devlink, u32 id,
			struct devlink_param_gset_ctx *ctx)
{
	struct mce_pf *pf = devlink_priv(devlink);

	if (test_bit(MCE_FLAG_DEVLINK_TEST, pf->flags))
		strscpy(ctx->val.vstr, "t1", sizeof(ctx->val.vstr));
	else
		strscpy(ctx->val.vstr, "t0", sizeof(ctx->val.vstr));
	return 0;
}

static int mce_test_set(struct devlink *devlink, u32 id,
			struct devlink_param_gset_ctx *ctx)
{
	struct mce_pf *pf = devlink_priv(devlink);

	if (!strcmp(ctx->val.vstr, "t1"))
		set_bit(MCE_FLAG_DEVLINK_TEST, pf->flags);
	else
		clear_bit(MCE_FLAG_DEVLINK_TEST, pf->flags);

	return 0;
}

static int mce_get_vf_max_ring(struct devlink *devlink, u32 id,
			       struct devlink_param_gset_ctx *ctx)
{
	struct mce_pf *pf = devlink_priv(devlink);
	struct mce_hw *hw = &pf->hw;

	ctx->val.vu32 = hw->vf_max_ring;
	return 0;
}

static int mce_set_vf_max_ring(struct devlink *devlink, u32 id,
			       struct devlink_param_gset_ctx *ctx)
{
	struct mce_pf *pf = devlink_priv(devlink);
	struct mce_hw *hw = &pf->hw;
	u32 vf_max_ring = ctx->val.vu32;
	int err;

	err = mce_mbx_set_vf_max_queue_cnt(hw, vf_max_ring);
	if (!err)
		hw->vf.ops->init_vf_pcie_totalvfs(hw, hw->vf_max_ring);
	return err;
}

static int mce_vf_max_ring_validate(struct devlink *devlink, u32 id,
				    union devlink_param_value val,
				    struct netlink_ext_ack *extack)
{
	struct mce_pf *pf = devlink_priv(devlink);
	struct mce_hw *hw = &pf->hw;
	u32 vf_max_ring = val.vu32;

	if (test_bit(MCE_FLAG_SRIOV_ENA, pf->flags)) {
		NL_SET_ERR_MSG_MOD(extack,
				   "need turn off sriov before modify vf max support rings!\n");
		return -EPERM;
	}

	if (vf_max_ring == hw->vf_max_ring) {
		NL_SET_ERR_MSG_MOD(extack,
				   "params error or new max ring equal to the previous, do nothing.");
		return -EINVAL;
	}

	if (!(vf_max_ring == 4 || vf_max_ring == 8 || vf_max_ring == 16 ||
	      vf_max_ring == 32 || vf_max_ring == 64)) {
		NL_SET_ERR_MSG_MOD(extack,
				   "new max ring must be 4/8/16/32/64.");
		return -EINVAL;
	}

	return 0;
}

/*
 * devlink dev param show
 */
static const struct devlink_param mce_devlink_params[] = {
	DEVLINK_PARAM_DRIVER(MCE_DEVLINK_PARAM_ID_FLOW_STEERING_MODE, "test",
			     DEVLINK_PARAM_TYPE_STRING,
			     BIT(DEVLINK_PARAM_CMODE_RUNTIME), mce_test_get,
			     mce_test_set, mce_test_validate),
	DEVLINK_PARAM_DRIVER(MCE_DEVLINK_PARAM_ID_VF_MAX_RING, "vf_max_ring",
			     DEVLINK_PARAM_TYPE_U32,
			     BIT(DEVLINK_PARAM_CMODE_PERMANENT),
			     mce_get_vf_max_ring, mce_set_vf_max_ring,
			     mce_vf_max_ring_validate),
};

int mce_devlink_register_params(struct mce_pf *pf)
{

	struct devlink *devlink = priv_to_devlink(pf);

	return devlink_params_register(devlink, mce_devlink_params,
				       ARRAY_SIZE(mce_devlink_params));
	return 0;
}

void mce_devlink_unregister_params(struct mce_pf *pf)
{
	devlink_params_unregister(priv_to_devlink(pf), mce_devlink_params,
				  ARRAY_SIZE(mce_devlink_params));
}
