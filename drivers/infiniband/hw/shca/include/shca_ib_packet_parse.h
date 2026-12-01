/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_ib_packet_parse.h
 * @author   zhuguangchuan
 * @date     2023.11.22
 * @brief    解析IB packet
 * @note     创建文件
 */
#ifndef __SHCA_IB_PACKET_PARSE_H__
#define __SHCA_IB_PACKET_PARSE_H__

#include "shca_ib_mad_types.h"
#include "shca_mad_parse_main.h"

union lrh_pktlen {
	struct {
		uint16_t pktlen:11;
		uint16_t reserved2:5;
	};
	uint16_t pktlen_bigendian;
};

struct __packed lrh_packet_header {
	uint8_t LVer:4;
	uint8_t VL:4;

	uint8_t LNH:2;
	uint8_t reserved:2;
	uint8_t SL:4;

	uint16_t DLID;

	union lrh_pktlen pktlen_reserv;

	uint16_t SLID;
};

union bth_destqp_F_B {
	struct {
		uint32_t destqp:24;
		uint32_t reserved:6;
		uint32_t B_R:1;
		uint32_t F_R:1;
	};
	uint32_t destqp_F_B_bigendian;
};

union bth_PSN_A {
	struct {
		uint32_t PSN:24;
		uint32_t reserved2:7;
		uint32_t A:1;
	};
	uint32_t PSN_A_bigendian;
};

struct __packed bth_packet_header {
	uint8_t opcode_l:5;
	uint8_t opcode_h:3;

	uint8_t TVer:4;
	uint8_t padcnt:2;
	uint8_t M:1;
	uint8_t SE:1;

	uint16_t P_KEY;

	union bth_destqp_F_B destqp_F_B;

	union bth_PSN_A PSN_A;
};

union grh_first_dword {
	struct {
		uint32_t FlowLabel:20;
		uint32_t TClass:8;
		uint32_t IPVer:4;
	};
	uint32_t grh_first_bigendian;
};

struct __packed grh_packet_header {
	union grh_first_dword first_dword;

	uint16_t PayLen:16;
	uint8_t NxtHdr:8;
	uint8_t HopLmt:8;
	uint8_t SGID[16];
	uint8_t DGID[16];
};

union deth_packet_srcqp {
	struct {
		uint32_t srcqp:24;
		uint32_t reserved:8;
	};
	uint32_t srcqp_bigendian;
};

struct __packed deth_packet_header {
	uint32_t Q_Key;
	union deth_packet_srcqp srcqp_reserv;
};

struct __packed immDt_packet_header {
	uint32_t immDt_Data;
};

struct __packed invariant_crc {
	uint32_t icrc;
};

struct __packed variant_crc {
	uint16_t vcrc;
};

struct __packed link_packet_crc {
	uint16_t lpcrc;
};

static inline int ib_deth_packet_analyse(void *raw_packet, char *out_result, int outlen)
{
	int len = 0;
	struct deth_packet_header *dph = raw_packet;
	union deth_packet_srcqp srcqp_reserv;

	len += snprintf(out_result + len, outlen - len, "\n=========DETH packet=============\n");
	len += snprintf(out_result + len, outlen - len, "Q_Key....................0x%08x\n",
								SHCA_BE_32_TO_HOST(dph->Q_Key));
	srcqp_reserv.srcqp_bigendian = SHCA_BE_32_TO_HOST(dph->srcqp_reserv.srcqp_bigendian);
	len += snprintf(out_result + len, outlen - len, "Reserved.................0x%02x\n", srcqp_reserv.reserved);
	len += snprintf(out_result + len, outlen - len, "SrcQP....................0x%06x\n", srcqp_reserv.srcqp);

	return len;
}

static inline int ib_ImmDt_packet_analyse(void *raw_packet, char *out_result, int outlen)
{
	int len = 0;
	struct immDt_packet_header *imdt = raw_packet;

	len += snprintf(out_result + len, outlen - len, "\n=========ImmDt packet=============\n");
	len += snprintf(out_result + len, outlen - len, "immDt_Data...............0x%08x\n",
					SHCA_BE_32_TO_HOST(imdt->immDt_Data));

	return len;
}

char *opcode_h_str[] = {
	"(Error)",
	"(unreliable Connection)",
	"(reliable Datagram)",
	"(unreliable Datagram)",
	"(CNP)",
	"(XRC)",
	"(Error)",
	"(Error)"
};

static inline int ib_bth_packet_analyse(void *raw_packet, char *out_result, int outlen)
{
	int len = 0;
	struct bth_packet_header *bth = raw_packet;
	void *next_data =  (void *)(bth + 1);
	struct deth_packet_header *deth = NULL;
	struct immDt_packet_header *immDt = NULL;
	uint8_t *payld = NULL;

	union bth_destqp_F_B tmp_bth_destqp_F_B;
	union bth_PSN_A tmp_bth_PSN_A;
	(void)payld;
	len += snprintf(out_result + len, outlen - len, "=========BTH packet=============\n");
	len += snprintf(out_result + len, outlen - len, "opcode_l_5...............0x%02x\n", bth->opcode_l);
	len += snprintf(out_result + len, outlen - len, "opcode_h_3...............0x%x%s\n", bth->opcode_h,
						opcode_h_str[bth->opcode_h]);
	len += snprintf(out_result + len, outlen - len, "Solicited Event..........0x%x\n", bth->SE);
	len += snprintf(out_result + len, outlen - len, "MigReq...................0x%x\n", bth->M);
	len += snprintf(out_result + len, outlen - len, "Pad Count................0x%x\n", bth->padcnt);
	len += snprintf(out_result + len, outlen - len, "Transport Header Version.0x%x\n", bth->TVer);
	len += snprintf(out_result + len, outlen - len, "Partition Key............0x%04x\n",
						SHCA_BE_16_TO_HOST(bth->P_KEY));
	tmp_bth_destqp_F_B.destqp_F_B_bigendian = SHCA_BE_32_TO_HOST(bth->destqp_F_B.destqp_F_B_bigendian);
	len += snprintf(out_result + len, outlen - len, "F/Res1...................0x%x\n", tmp_bth_destqp_F_B.F_R);
	len += snprintf(out_result + len, outlen - len, "B/Res1...................0x%x\n", tmp_bth_destqp_F_B.B_R);
	len += snprintf(out_result + len, outlen - len, "Reserved.................0x%x\n", tmp_bth_destqp_F_B.reserved);
	if (tmp_bth_destqp_F_B.destqp == 0 || tmp_bth_destqp_F_B.destqp == 1) {
		len += snprintf(out_result + len, outlen - len, "DestQP...................0x%06x (MAD)\n",
						tmp_bth_destqp_F_B.destqp);
	} else
		len += snprintf(out_result + len, outlen - len, "DestQP...................0x%06x\n", tmp_bth_destqp_F_B.destqp);
	tmp_bth_PSN_A.PSN_A_bigendian = SHCA_BE_32_TO_HOST(bth->PSN_A.PSN_A_bigendian);
	len += snprintf(out_result + len, outlen - len, "Acknowledge Request......0x%x\n", tmp_bth_PSN_A.A);
	len += snprintf(out_result + len, outlen - len, "Reserved.................0x%x\n", tmp_bth_PSN_A.reserved2);
	len += snprintf(out_result + len, outlen - len, "Packet Sequence Number...0x%06x\n", tmp_bth_PSN_A.PSN);

	switch (bth->opcode_h) {
	case 0x01:
		break;
	case 0x02:
		break;
	case 0x03:
		switch (bth->opcode_l) {
		case 0x04:
		    deth = next_data;
		    len += ib_deth_packet_analyse(next_data, out_result + len, outlen - len);
		    next_data = (uint8_t *)(deth + 1);
		    payld = next_data;
			if (tmp_bth_destqp_F_B.destqp == 0 || tmp_bth_destqp_F_B.destqp == 1)
				len += shca_mad_parse(next_data, out_result + len, outlen - len);

			break;
		case 0x05:
		    deth = next_data;
		    len += ib_deth_packet_analyse(next_data, out_result + len, outlen - len);
		    next_data = (uint8_t *)(deth + 1);
		    immDt = next_data;
		    len += ib_ImmDt_packet_analyse(next_data, out_result + len, outlen - len);
		    next_data = (uint8_t *)(immDt + 1);
		    payld = next_data;
			if (tmp_bth_destqp_F_B.destqp == 0 || tmp_bth_destqp_F_B.destqp == 1)
				len += shca_mad_parse(next_data, out_result + len, outlen - len);
			break;
		default:
			break;
		}
		break;
	case 0x04:
		break;
	case 0x05:
		break;
	default:
		break;
	}
	return len;
}

static inline int ib_grh_packet_analyse(void *raw_packet, char *out_result, int outlen)
{
	int len = 0;
	struct grh_packet_header *grh = raw_packet;
	union grh_first_dword first_dword;
	uint16_t PayLen_bigendian;
	(void)PayLen_bigendian;
	(void)first_dword;
	len += snprintf(out_result + len, outlen - len, "=========GRH packet=============\n");

	first_dword.grh_first_bigendian = SHCA_BE_32_TO_HOST(grh->first_dword.grh_first_bigendian);
	len += snprintf(out_result + len, outlen - len, "IPVer.....................0x%x\n", grh->first_dword.IPVer);
	len += snprintf(out_result + len, outlen - len, "Traffic Class.............0x%02x\n", grh->first_dword.TClass);
	len += snprintf(out_result + len, outlen - len, "FlowLabel.................0x%05x\n", grh->first_dword.FlowLabel);

	PayLen_bigendian = SHCA_BE_16_TO_HOST(grh->PayLen);
	len += snprintf(out_result + len, outlen - len, "Payload length............0x%04x\n", grh->PayLen);
	len += snprintf(out_result + len, outlen - len, "Next Header...............0x%02x\n", grh->NxtHdr);
	len += snprintf(out_result + len, outlen - len, "Hop Limit.................0x%02x\n", grh->HopLmt);
	len += snprintf(out_result + len, outlen - len, "Source GID................0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x-0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
					grh->SGID[0], grh->SGID[1], grh->SGID[2], grh->SGID[3],
					grh->SGID[4], grh->SGID[5], grh->SGID[6], grh->SGID[7],
					grh->SGID[8], grh->SGID[9], grh->SGID[10], grh->SGID[11],
					grh->SGID[12], grh->SGID[13], grh->SGID[14], grh->SGID[15]);
	len += snprintf(out_result + len, outlen - len, "Destination GID...........0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x-0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
					grh->DGID[0], grh->DGID[1], grh->DGID[2], grh->DGID[3],
					grh->DGID[4], grh->DGID[5], grh->DGID[6], grh->DGID[7],
					grh->DGID[8], grh->DGID[9], grh->DGID[10], grh->DGID[11],
					grh->DGID[12], grh->DGID[13], grh->DGID[14], grh->DGID[15]);

	return len;
}

char *LNH_str[] = {
	"(Raw RWH ethertype)",
	"(Raw IPV6)",
	"(IBA BTH)",
	"(IBA GRH)"
};

static inline int shca_ib_packet_analyse(void *raw_packet, char *out_result, int outlen)
{
	int len = 0;
	struct lrh_packet_header *lrh = raw_packet;
	struct grh_packet_header *grh;
	struct invariant_crc *icrc;
	struct variant_crc *vcrc;
	union lrh_pktlen tmp_lrh_pktlen;
	void *next_data =  (void *)(lrh + 1);

	len += snprintf(out_result + len, outlen - len, "=========LRH packet=============\n");
	len += snprintf(out_result + len, outlen - len, "VL.......................0x%x\n", lrh->VL);
	len += snprintf(out_result + len, outlen - len, "LVer.....................0x%x\n", lrh->LVer);
	len += snprintf(out_result + len, outlen - len, "SL.......................0x%x\n", lrh->SL);
	len += snprintf(out_result + len, outlen - len, "Reserved.................0x%x\n", lrh->reserved);
	len += snprintf(out_result + len, outlen - len, "Link Next Header.........0x%x%s\n", lrh->LNH, LNH_str[lrh->LNH]);
	len += snprintf(out_result + len, outlen - len, "Destination Local ID.....0x%04x\n",
												SHCA_BE_16_TO_HOST(lrh->DLID));

	tmp_lrh_pktlen.pktlen_bigendian = SHCA_BE_16_TO_HOST(lrh->pktlen_reserv.pktlen_bigendian);
	len += snprintf(out_result + len, outlen - len, "Reserved.................0x%02x\n", tmp_lrh_pktlen.reserved2);
	len += snprintf(out_result + len, outlen - len, "PktLen...................0x%05x\n", tmp_lrh_pktlen.pktlen);
	len += snprintf(out_result + len, outlen - len, "Source Local ID..........0x%04x\n",
												SHCA_BE_16_TO_HOST(lrh->SLID));

	switch (lrh->LNH) {
	case 0x00:
		break;
	case 0x01:
		break;
	case 0x02:
	    len += ib_bth_packet_analyse(next_data, out_result + len, outlen - len);
	    icrc = next_data = raw_packet + tmp_lrh_pktlen.pktlen * 4 - sizeof(*icrc);
	    len += snprintf(out_result + len, outlen - len, "invariant_crc.............0x%x\n",
						SHCA_BE_32_TO_HOST(icrc->icrc));
		break;
	case 0x03:
	    grh = next_data;
	    len += ib_grh_packet_analyse(next_data, out_result + len, outlen - len);
	    next_data = (uint8_t *)(grh + 1);
	    len += ib_bth_packet_analyse(next_data, out_result + len, outlen - len);
	    icrc = next_data = raw_packet + tmp_lrh_pktlen.pktlen * 4 - sizeof(*icrc);
	    len += snprintf(out_result + len, outlen - len, "invariant_crc.............0x%x\n",
						SHCA_BE_32_TO_HOST(icrc->icrc));
		break;
	default:
		break;
	}
	next_data = raw_packet + tmp_lrh_pktlen.pktlen * 4;
	vcrc = next_data;
	len += snprintf(out_result + len, outlen - len, "\nvariant_crc.............0x%x\n",
					SHCA_BE_16_TO_HOST(vcrc->vcrc));

	return len;
}
#endif
