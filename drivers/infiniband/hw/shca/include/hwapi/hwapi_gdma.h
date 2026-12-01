/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_gdma.h
 * @author hcy
 * @date   2023.06.05
 * @brief
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_GDMA_H__
#define __HWAPI_GDMA_H__

union GDma0CommonDmacIdreg {

	U64 val;
	struct {
		U64 dmacId                                   : 32;
		U64 rsvdDmacIdreg                            : 32;
	} reg;
};

union GDma0CommonDmacCompverreg {

	U64 val;
	struct {
		U64 dmacCompver                              : 32;
		U64 rsvdDmacCompverreg                       : 32;
	} reg;
};

union GDma0CommonDmacCfgreg {

	U64 val;
	struct {
		U64 dmacEn                                   : 1;
		U64 intEn                                    : 1;
		U64 rsvdDmacCfgreg                           : 62;
	} reg;
};

union GDma0CommonDmacChenreg {

	U64 val;
	struct {
		U64 ch1En                                    : 1;
		U64 ch2En                                    : 1;
		U64 ch3En                                    : 1;
		U64 ch4En                                    : 1;
		U64 ch5En                                    : 1;
		U64 ch6En                                    : 1;
		U64 ch7En                                    : 1;
		U64 ch8En                                    : 1;
		U64 ch1EnWe                                  : 1;
		U64 ch2EnWe                                  : 1;
		U64 ch3EnWe                                  : 1;
		U64 ch4EnWe                                  : 1;
		U64 ch5EnWe                                  : 1;
		U64 ch6EnWe                                  : 1;
		U64 ch7EnWe                                  : 1;
		U64 ch8EnWe                                  : 1;
		U64 ch1Susp                                  : 1;
		U64 ch2Susp                                  : 1;
		U64 ch3Susp                                  : 1;
		U64 ch4Susp                                  : 1;
		U64 ch5Susp                                  : 1;
		U64 ch6Susp                                  : 1;
		U64 ch7Susp                                  : 1;
		U64 ch8Susp                                  : 1;
		U64 ch1SuspWe                                : 1;
		U64 ch2SuspWe                                : 1;
		U64 ch3SuspWe                                : 1;
		U64 ch4SuspWe                                : 1;
		U64 ch5SuspWe                                : 1;
		U64 ch6SuspWe                                : 1;
		U64 ch7SuspWe                                : 1;
		U64 ch8SuspWe                                : 1;
		U64 ch1Abort                                 : 1;
		U64 ch2Abort                                 : 1;
		U64 ch3Abort                                 : 1;
		U64 ch4Abort                                 : 1;
		U64 ch5Abort                                 : 1;
		U64 ch6Abort                                 : 1;
		U64 ch7Abort                                 : 1;
		U64 ch8Abort                                 : 1;
		U64 ch1AbortWe                               : 1;
		U64 ch2AbortWe                               : 1;
		U64 ch3AbortWe                               : 1;
		U64 ch4AbortWe                               : 1;
		U64 ch5AbortWe                               : 1;
		U64 ch6AbortWe                               : 1;
		U64 ch7AbortWe                               : 1;
		U64 ch8AbortWe                               : 1;
		U64 rsvdDmacChenreg                          : 16;
	} reg;
};

union GDma0CommonDmacIntstatusreg {

	U64 val;
	struct {
		U64 ch1Intstat                               : 1;
		U64 ch2Intstat                               : 1;
		U64 ch3Intstat                               : 1;
		U64 ch4Intstat                               : 1;
		U64 ch5Intstat                               : 1;
		U64 ch6Intstat                               : 1;
		U64 ch7Intstat                               : 1;
		U64 ch8Intstat                               : 1;
		U64 rsvdDmacIntstatusreg                     : 8;
		U64 commonregIntstat                         : 1;
		U64 rsvdDmacIntstatusreg63to17               : 47;
	} reg;
};

union GDma0CommonDmacCommonregIntclearreg {

	U64 val;
	struct {
		U64 clearSlvifCommonregDecErrIntstat         : 1;
		U64 clearSlvifCommonregWr2roErrIntstat       : 1;
		U64 clearSlvifCommonregRd2woErrIntstat       : 1;
		U64 clearSlvifCommonregWronholdErrIntstat    : 1;
		U64 rsvdDmacCommonregIntclearreg6to4         : 3;
		U64 clearSlvifCommonregWrparityErrIntstat    : 1;
		U64 clearSlvifUndefinedregDecErrIntstat      : 1;
		U64 clearMxif1Rch0EccprotCorrerrIntstat      : 1;
		U64 clearMxif1Rch0EccprotUncorrerrIntstat    : 1;
		U64 clearMxif1Rch1EccprotCorrerrIntstat      : 1;
		U64 clearMxif1Rch1EccprotUncorrerrIntstat    : 1;
		U64 clearMxif1BchEccprotCorrerrIntstat       : 1;
		U64 clearMxif1BchEccprotUncorrerrIntstat     : 1;
		U64 clearMxif2Rch0EccprotCorrerrIntstat      : 1;
		U64 clearMxif2Rch0EccprotUncorrerrIntstat    : 1;
		U64 clearMxif2Rch1EccprotCorrerrIntstat      : 1;
		U64 clearMxif2Rch1EccprotUncorrerrIntstat    : 1;
		U64 clearMxif2BchEccprotCorrerrIntstat       : 1;
		U64 clearMxif2BchEccprotUncorrerrIntstat     : 1;
		U64 rsvdDmacCommonregIntclearreg63to21       : 43;
	} reg;
};

union GDma0CommonDmacCommonregIntstatusEnablereg {

	U64 val;
	struct {
		U64 enableSlvifCommonregDecErrIntstat        : 1;
		U64 enableSlvifCommonregWr2roErrIntstat      : 1;
		U64 enableSlvifCommonregRd2woErrIntstat      : 1;
		U64 enableSlvifCommonregWronholdErrIntstat   : 1;
		U64 rsvdDmacCommonregIntstatusEnablereg6to4  : 3;
		U64 enableSlvifCommonregWrparityErrIntstat   : 1;
		U64 enableSlvifUndefinedregDecErrIntstat     : 1;
		U64 enableMxif1Rch0EccprotCorrerrIntstat     : 1;
		U64 enableMxif1Rch0EccprotUncorrerrIntstat   : 1;
		U64 enableMxif1Rch1EccprotCorrerrIntstat     : 1;
		U64 enableMxif1Rch1EccprotUncorrerrIntstat   : 1;
		U64 enableMxif1BchEccprotCorrerrIntstat      : 1;
		U64 enableMxif1BchEccprotUncorrerrIntstat    : 1;
		U64 enableMxif2Rch0EccprotCorrerrIntstat     : 1;
		U64 enableMxif2Rch0EccprotUncorrerrIntstat   : 1;
		U64 enableMxif2Rch1EccprotCorrerrIntstat     : 1;
		U64 enableMxif2Rch1EccprotUncorrerrIntstat   : 1;
		U64 enableMxif2BchEccprotCorrerrIntstat      : 1;
		U64 enableMxif2BchEccprotUncorrerrIntstat    : 1;
		U64 rsvdDmacCommonregIntstatusEnablereg63to21 : 43;
	} reg;
};

union GDma0CommonDmacCommonregIntsignalEnablereg {

	U64 val;
	struct {
		U64 enableSlvifCommonregDecErrIntsignal      : 1;
		U64 enableSlvifCommonregWr2roErrIntsignal    : 1;
		U64 enableSlvifCommonregRd2woErrIntsignal    : 1;
		U64 enableSlvifCommonregWronholdErrIntsignal : 1;
		U64 rsvdDmacCommonregIntsignalEnablereg6to4  : 3;
		U64 enableSlvifCommonregWrparityErrIntsignal : 1;
		U64 enableSlvifUndefinedregDecErrIntsignal   : 1;
		U64 enableMxif1Rch0EccprotCorrerrIntsignal   : 1;
		U64 enableMxif1Rch0EccprotUncorrerrIntsignal : 1;
		U64 enableMxif1Rch1EccprotCorrerrIntsignal   : 1;
		U64 enableMxif1Rch1EccprotUncorrerrIntsignal : 1;
		U64 enableMxif1BchEccprotCorrerrIntsignal    : 1;
		U64 enableMxif1BchEccprotUncorrerrIntsignal  : 1;
		U64 enableMxif2Rch0EccprotCorrerrIntsignal   : 1;
		U64 enableMxif2Rch0EccprotUncorrerrIntsignal : 1;
		U64 enableMxif2Rch1EccprotCorrerrIntsignal   : 1;
		U64 enableMxif2Rch1EccprotUncorrerrIntsignal : 1;
		U64 enableMxif2BchEccprotCorrerrIntsignal    : 1;
		U64 enableMxif2BchEccprotUncorrerrIntsignal  : 1;
		U64 rsvdDmacCommonregIntsignalEnablereg63to21 : 43;
	} reg;
};

union GDma0CommonDmacCommonregIntstatusreg {

	U64 val;
	struct {
		U64 slvifCommonregDecErrIntstat              : 1;
		U64 slvifCommonregWr2roErrIntstat            : 1;
		U64 slvifCommonregRd2woErrIntstat            : 1;
		U64 slvifCommonregWronholdErrIntstat         : 1;
		U64 rsvdDmacCommonregIntstatusreg6to4        : 3;
		U64 slvifCommonregWrparityErrIntstat         : 1;
		U64 slvifUndefinedregDecErrIntstat           : 1;
		U64 mxif1Rch0EccprotCorrerrIntstat           : 1;
		U64 mxif1Rch0EccprotUncorrerrIntstat         : 1;
		U64 mxif1Rch1EccprotCorrerrIntstat           : 1;
		U64 mxif1Rch1EccprotUncorrerrIntstat         : 1;
		U64 mxif1BchEccprotCorrerrIntstat            : 1;
		U64 mxif1BchEccprotUncorrerrIntstat          : 1;
		U64 mxif2Rch0EccprotCorrerrIntstat           : 1;
		U64 mxif2Rch0EccprotUncorrerrIntstat         : 1;
		U64 mxif2Rch1EccprotCorrerrIntstat           : 1;
		U64 mxif2Rch1EccprotUncorrerrIntstat         : 1;
		U64 mxif2BchEccprotCorrerrIntstat            : 1;
		U64 mxif2BchEccprotUncorrerrIntstat          : 1;
		U64 rsvdDmacCommonregIntstatusreg63to21      : 43;
	} reg;
};

union GDma0CommonDmacResetreg {

	U64 val;
	struct {
		U64 dmacRst                                  : 1;
		U64 rsvdDmacResetreg1to63                    : 63;
	} reg;
};

union GDma0CommonDmacLowpowerCfgreg {

	U64 val;
	struct {
		U64 gblCslpEn                                : 1;
		U64 chnlCslpEn                               : 1;
		U64 sbiuCslpEn                               : 1;
		U64 mxifCslpEn                               : 1;
		U64 rsvdDmacLowpowerCfgreg31to4              : 28;
		U64 glchLpdly                                : 8;
		U64 sbiuLpdly                                : 8;
		U64 mxifLpdly                                : 8;
		U64 rsvdDmacLowpowerCfgreg63to56             : 8;
	} reg;
};

struct GDma0Common {
	union GDma0CommonDmacIdreg                       dmacIdreg;
	union GDma0CommonDmacCompverreg                  dmacCompverreg;
	union GDma0CommonDmacCfgreg                      dmacCfgreg;
	union GDma0CommonDmacChenreg                     dmacChenreg;
	U64                                          reserved0[2];
	union GDma0CommonDmacIntstatusreg                dmacIntstatusreg;
	union GDma0CommonDmacCommonregIntclearreg        dmacCommonregIntclearreg;
	union GDma0CommonDmacCommonregIntstatusEnablereg dmacCommonregIntstatusEnablereg;
	union GDma0CommonDmacCommonregIntsignalEnablereg dmacCommonregIntsignalEnablereg;
	union GDma0CommonDmacCommonregIntstatusreg       dmacCommonregIntstatusreg;
	union GDma0CommonDmacResetreg                    dmacResetreg;
	union GDma0CommonDmacLowpowerCfgreg              dmacLowpowerCfgreg;
};

union GDma0ChannelSar {

	U64 val;
	struct {
		U64 sar                                      : 64;
	} reg;
};

union GDma0ChannelDar {

	U64 val;
	struct {
		U64 dar                                      : 64;
	} reg;
};

union GDma0ChannelBlockTs {

	U64 val;
	struct {
		U64 blockTs                                  : 22;
		U64 rsvdDmacChxBlockTsreg63to22              : 42;
	} reg;
};

union GDma0ChannelCtl {

	U64 val;
	struct {
		U64 sms                                      : 1;
		U64 rsvdDmacChxCtl1                          : 1;
		U64 dms                                      : 1;
		U64 rsvdDmacChxCtl3                          : 1;
		U64 sinc                                     : 1;
		U64 rsvdDmacChxCtl5                          : 1;
		U64 dinc                                     : 1;
		U64 rsvdDmacChxCtl7                          : 1;
		U64 srcTrWidth                               : 3;
		U64 dstTrWidth                               : 3;
		U64 srcMsize                                 : 4;
		U64 dstMsize                                 : 4;
		U64 arCache                                  : 4;
		U64 awCache                                  : 4;
		U64 nonpostedLastwriteEn                     : 1;
		U64 rsvdDmacChxCtl31                         : 1;
		U64 arProt                                   : 3;
		U64 awProt                                   : 3;
		U64 arlenEn                                  : 1;
		U64 arlen                                    : 8;
		U64 awlenEn                                  : 1;
		U64 awlen                                    : 8;
		U64 srcStatEn                                : 1;
		U64 dstStatEn                                : 1;
		U64 iocBlktfr                                : 1;
		U64 rsvdDmacChxCtl59to61                     : 3;
		U64 shadowregOrLliLast                       : 1;
		U64 shadowregOrLliValid                      : 1;
	} reg;
};

union GDma0ChannelCfg {

	U64 val;
	struct {
		U64 srcMultblkType                           : 2;
		U64 dstMultblkType                           : 2;
		U64 rsvdDmacChxCfg4to17                      : 14;
		U64 rdUid                                    : 4;
		U64 rsvdDmacChxCfg22to24                     : 3;
		U64 wrUid                                    : 4;
		U64 rsvdDmacChxCfg29to31                     : 3;
		U64 ttFc                                     : 3;
		U64 hsSelSrc                                 : 1;
		U64 hsSelDst                                 : 1;
		U64 srcHwhsPol                               : 1;
		U64 dstHwhsPol                               : 1;
		U64 srcPer                                   : 3;
		U64 rsvdDmacChxCfg4239                       : 1;
		U64 rsvdDmacChxCfg43                         : 1;
		U64 dstPer                                   : 3;
		U64 rsvdDmacChxCfg4744                       : 1;
		U64 rsvdDmacChxCfg48                         : 1;
		U64 chPrior                                  : 3;
		U64 lockCh                                   : 1;
		U64 lockChL                                  : 2;
		U64 srcOsrLmt                                : 4;
		U64 dstOsrLmt                                : 4;
		U64 rsvdDmacChxCfg63                         : 1;
	} reg;
};

union GDma0ChannelLlp {

	U64 val;
	struct {
		U64 lms                                      : 1;
		U64 rsvdDmacChxLlp1to5                       : 5;
		U64 loc                                      : 58;
	} reg;
};

union GDma0ChannelStatusreg {

	U64 val;
	struct {
		U64 cmpltdBlkTfrSize                         : 22;
		U64 rsvdDmacChxStatusreg22to31               : 10;
		U64 dataLeftInFifo                           : 15;
		U64 rsvdDmacChxStatusreg47to63               : 17;
	} reg;
};

union GDma0ChannelSwhssrcreg {

	U64 val;
	struct {
		U64 swhsReqSrc                               : 1;
		U64 swhsReqSrcWe                             : 1;
		U64 swhsSglreqSrc                            : 1;
		U64 swhsSglreqSrcWe                          : 1;
		U64 swhsLstSrc                               : 1;
		U64 swhsLstSrcWe                             : 1;
		U64 rsvdDmacChxSwhssrcreg6to63               : 58;
	} reg;
};

union GDma0ChannelSwhsdstreg {

	U64 val;
	struct {
		U64 swhsReqDst                               : 1;
		U64 swhsReqDstWe                             : 1;
		U64 swhsSglreqDst                            : 1;
		U64 swhsSglreqDstWe                          : 1;
		U64 swhsLstDst                               : 1;
		U64 swhsLstDstWe                             : 1;
		U64 rsvdDmacChxSwhsdstreg6to63               : 58;
	} reg;
};

union GDma0ChannelBlkTfrResumereqreg {

	U64 val;
	struct {
		U64 blkTfrResumereq                          : 1;
		U64 rsvdDmacChxBlkTfrResumereqreg1to63       : 63;
	} reg;
};

union GDma0ChannelAxiIdreg {

	U64 val;
	struct {
		U64 axiReadIdSuffix                          : 2;
		U64 rsvdDmacChxAxiIdregIdwL2ncm1to31         : 14;
		U64 axiWriteIdSuffix                         : 2;
		U64 rsvdDmacChxAxiIdregIdwL2ncm32to63        : 14;
		U64 rsvdDmacChxAxiIdreg32to63                : 32;
	} reg;
};

union GDma0ChannelAxiQosreg {

	U64 val;
	struct {
		U64 axiAwqos                                 : 4;
		U64 axiArqos                                 : 4;
		U64 rsvdDmacChxAxiQosreg8to63                : 56;
	} reg;
};

union GDma0ChannelSstat {

	U64 val;
	struct {
		U64 sstat                                    : 32;
		U64 rsvdDmacChxSstat32to63                   : 32;
	} reg;
};

union GDma0ChannelDstat {

	U64 val;
	struct {
		U64 dstat                                    : 32;
		U64 rsvdDmacChxDstat32to63                   : 32;
	} reg;
};

union GDma0ChannelSstatar {

	U64 val;
	struct {
		U64 sstatar                                  : 64;
	} reg;
};

union GDma0ChannelDstatar {

	U64 val;
	struct {
		U64 dstatar                                  : 64;
	} reg;
};

union GDma0ChannelIntstatusEnablereg {

	U64 val;
	struct {
		U64 enableBlockTfrDoneIntstat                : 1;
		U64 enableDmaTfrDoneIntstat                  : 1;
		U64 rsvdDmacChxIntstatusEnablereg2           : 1;
		U64 enableSrcTranscompIntstat                : 1;
		U64 enableDstTranscompIntstat                : 1;
		U64 enableSrcDecErrIntstat                   : 1;
		U64 enableDstDecErrIntstat                   : 1;
		U64 enableSrcSlvErrIntstat                   : 1;
		U64 enableDstSlvErrIntstat                   : 1;
		U64 enableLliRdDecErrIntstat                 : 1;
		U64 enableLliWrDecErrIntstat                 : 1;
		U64 enableLliRdSlvErrIntstat                 : 1;
		U64 enableLliWrSlvErrIntstat                 : 1;
		U64 enableShadowregOrLliInvalidErrIntstat    : 1;
		U64 enableSlvifMultiblktypeErrIntstat        : 1;
		U64 rsvdDmacChxIntstatusEnablereg15          : 1;
		U64 enableSlvifDecErrIntstat                 : 1;
		U64 enableSlvifWr2roErrIntstat               : 1;
		U64 enableSlvifRd2rwoErrIntstat              : 1;
		U64 enableSlvifWronchenErrIntstat            : 1;
		U64 enableSlvifShadowregWronValidErrIntstat  : 1;
		U64 enableSlvifWronholdErrIntstat            : 1;
		U64 rsvdDmacChxIntstatusEnablereg22to24      : 3;
		U64 enableSlvifWrparityErrIntstat            : 1;
		U64 rsvdDmacChxIntstatusEnablereg26          : 1;
		U64 enableChLockClearedIntstat               : 1;
		U64 enableChSrcSuspendedIntstat              : 1;
		U64 enableChSuspendedIntstat                 : 1;
		U64 enableChDisabledIntstat                  : 1;
		U64 enableChAbortedIntstat                   : 1;
		U64 enableEccProtChmemCorrerrIntstat         : 1;
		U64 enableEccProtChmemUncorrerrIntstat       : 1;
		U64 enableEccProtUidmemCorrerrIntstat        : 1;
		U64 enableEccProtUidmemUncorrerrIntstat      : 1;
		U64 rsvdDmacChxIntstatusEnablereg32to63      : 28;
	} reg;
};

union GDma0ChannelIntstatus {

	U64 val;
	struct {
		U64 blockTfrDoneIntstat                      : 1;
		U64 dmaTfrDoneIntstat                        : 1;
		U64 rsvdDmacChxIntstatusreg2                 : 1;
		U64 srcTranscompIntstat                      : 1;
		U64 dstTranscompIntstat                      : 1;
		U64 srcDecErrIntstat                         : 1;
		U64 dstDecErrIntstat                         : 1;
		U64 srcSlvErrIntstat                         : 1;
		U64 dstSlvErrIntstat                         : 1;
		U64 lliRdDecErrIntstat                       : 1;
		U64 lliWrDecErrIntstat                       : 1;
		U64 lliRdSlvErrIntstat                       : 1;
		U64 lliWrSlvErrIntstat                       : 1;
		U64 shadowregOrLliInvalidErrIntstat          : 1;
		U64 slvifMultiblktypeErrIntstat              : 1;
		U64 rsvdDmacChxIntstatusreg15                : 1;
		U64 slvifDecErrIntstat                       : 1;
		U64 slvifWr2roErrIntstat                     : 1;
		U64 slvifRd2rwoErrIntstat                    : 1;
		U64 slvifWronchenErrIntstat                  : 1;
		U64 slvifShadowregWronValidErrIntstat        : 1;
		U64 slvifWronholdErrIntstat                  : 1;
		U64 rsvdDmacChxIntstatusreg22to24            : 3;
		U64 slvifWrparityErrIntstat                  : 1;
		U64 rsvdDmacChxIntstatusreg26                : 1;
		U64 chLockClearedIntstat                     : 1;
		U64 chSrcSuspendedIntstat                    : 1;
		U64 chSuspendedIntstat                       : 1;
		U64 chDisabledIntstat                        : 1;
		U64 chAbortedIntstat                         : 1;
		U64 eccProtChmemCorrerrIntstat               : 1;
		U64 eccProtChmemUncorrerrIntstat             : 1;
		U64 eccProtUidmemCorrerrIntstat              : 1;
		U64 eccProtUidmemUncorrerrIntstat            : 1;
		U64 rsvdDmacChxIntstatusreg36to63            : 28;
	} reg;
};

union GDma0ChannelIntsignalEnablereg {

	U64 val;
	struct {
		U64 enableBlockTfrDoneIntsignal              : 1;
		U64 enableDmaTfrDoneIntsignal                : 1;
		U64 rsvdDmacChxIntstatusEnablereg2           : 1;
		U64 enableSrcTranscompIntsignal              : 1;
		U64 enableDstTranscompIntsignal              : 1;
		U64 enableSrcDecErrIntsignal                 : 1;
		U64 enableDstDecErrIntsignal                 : 1;
		U64 enableSrcSlvErrIntsignal                 : 1;
		U64 enableDstSlvErrIntsignal                 : 1;
		U64 enableLliRdDecErrIntsignal               : 1;
		U64 enableLliWrDecErrIntsignal               : 1;
		U64 enableLliRdSlvErrIntsignal               : 1;
		U64 enableLliWrSlvErrIntsignal               : 1;
		U64 enableShadowregOrLliInvalidErrIntsignal  : 1;
		U64 enableSlvifMultiblktypeErrIntsignal      : 1;
		U64 rsvdDmacChxIntstatusEnablereg15          : 1;
		U64 enableSlvifDecErrIntsignal               : 1;
		U64 enableSlvifWr2roErrIntsignal             : 1;
		U64 enableSlvifRd2rwoErrIntsignal            : 1;
		U64 enableSlvifWronchenErrIntsignal          : 1;
		U64 enableSlvifShadowregWronValidErrIntsignal : 1;
		U64 enableSlvifWronholdErrIntsignal          : 1;
		U64 rsvdDmacChxIntsignalEnablereg22to24      : 3;
		U64 enableSlvifWrparityErrIntsignal          : 1;
		U64 rsvdDmacChxIntsignalEnablereg26          : 1;
		U64 enableChLockClearedIntsignal             : 1;
		U64 enableChSrcSuspendedIntsignal            : 1;
		U64 enableChSuspendedIntsignal               : 1;
		U64 enableChDisabledIntsignal                : 1;
		U64 enableChAbortedIntsignal                 : 1;
		U64 enableEccProtChmemCorrerrIntsignal       : 1;
		U64 enableEccProtChmemUncorrerrIntsignal     : 1;
		U64 enableEccProtUidmemCorrerrIntsignal      : 1;
		U64 enableEccProtUidmemUncorrerrIntsignal    : 1;
		U64 rsvdDmacChxIntsignalEnablereg36to63      : 28;
	} reg;
};

union GDma0ChannelIntclearreg {

	U64 val;
	struct {
		U64 clearBlockTfrDoneIntstat                 : 1;
		U64 clearDmaTfrDoneIntstat                   : 1;
		U64 rsvdDmacChxIntclearreg2                  : 1;
		U64 clearSrcTranscompIntstat                 : 1;
		U64 clearDstTranscompIntstat                 : 1;
		U64 clearSrcDecErrIntstat                    : 1;
		U64 clearDstDecErrIntstat                    : 1;
		U64 clearSrcSlvErrIntstat                    : 1;
		U64 clearDstSlvErrIntstat                    : 1;
		U64 clearLliRdDecErrIntstat                  : 1;
		U64 clearLliWrDecErrIntstat                  : 1;
		U64 clearLliRdSlvErrIntstat                  : 1;
		U64 clearLliWrSlvErrIntstat                  : 1;
		U64 clearShadowregOrLliInvalidErrIntstat     : 1;
		U64 clearSlvifMultiblktypeErrIntstat         : 1;
		U64 rsvdDmacChxIntclearreg15                 : 1;
		U64 clearSlvifDecErrIntstat                  : 1;
		U64 clearSlvifWr2roErrIntstat                : 1;
		U64 clearSlvifRd2rwoErrIntstat               : 1;
		U64 clearSlvifWronchenErrIntstat             : 1;
		U64 clearSlvifShadowregWronValidErrIntstat   : 1;
		U64 clearSlvifWronholdErrIntstat             : 1;
		U64 rsvdDmacChxIntclearreg22to24             : 3;
		U64 clearSlvifWrparityErrIntstat             : 1;
		U64 rsvdDmacChxIntclearreg26                 : 1;
		U64 clearChLockClearedIntstat                : 1;
		U64 clearChSrcSuspendedIntstat               : 1;
		U64 clearChSuspendedIntstat                  : 1;
		U64 clearChDisabledIntstat                   : 1;
		U64 clearChAbortedIntstat                    : 1;
		U64 clearEccProtChmemCorrerrIntstat          : 1;
		U64 clearEccProtChmemUncorrerrIntstat        : 1;
		U64 clearEccProtUidmemCorrerrIntstat         : 1;
		U64 clearEccProtUidmemUncorrerrIntstat       : 1;
		U64 rsvdDmacChxIntclearreg36to63             : 28;
	} reg;
};

struct GDma0Channel {
	union GDma0ChannelSar                      sar;
	union GDma0ChannelDar                      dar;
	union GDma0ChannelBlockTs                  blockTs;
	union GDma0ChannelCtl                      ctl;
	union GDma0ChannelCfg                      cfg;
	union GDma0ChannelLlp                      llp;
	union GDma0ChannelStatusreg                statusreg;
	union GDma0ChannelSwhssrcreg               swhssrcreg;
	union GDma0ChannelSwhsdstreg               swhsdstreg;
	union GDma0ChannelBlkTfrResumereqreg       blkTfrResumereqreg;
	union GDma0ChannelAxiIdreg                 axiIdreg;
	union GDma0ChannelAxiQosreg                axiQosreg;
	union GDma0ChannelSstat                    sstat;
	union GDma0ChannelDstat                    dstat;
	union GDma0ChannelSstatar                  sstatar;
	union GDma0ChannelDstatar                  dstatar;
	union GDma0ChannelIntstatusEnablereg       intstatusEnablereg;
	union GDma0ChannelIntstatus                intstatus;
	union GDma0ChannelIntsignalEnablereg       intsignalEnablereg;
	union GDma0ChannelIntclearreg              intclearreg;
	U64                                    reserved1[12];
};

enum HwGdmaSrcMultiblkType {
	GDMA_SRC_MULTIBLK_TYPE_CONTIGUOUS = 0,
	GDMA_SRC_MULTIBLK_TYPE_RELOAD,
	GDMA_SRC_MULTIBLK_TYPE_SHADOW,
	GDMA_SRC_MULTIBLK_TYPE_LINKEDLIST,
	GDMA_SRC_MULTIBLK_TYPE_MAX
};

enum HwGdmaDstMultiblkType {
	GDMA_DST_MULTIBLK_TYPE_CONTIGUOUS = 0,
	GDMA_DST_MULTIBLK_TYPE_RELOAD,
	GDMA_DST_MULTIBLK_TYPE_SHADOW,
	GDMA_DST_MULTIBLK_TYPE_LINKEDLIST,
	GDMA_DST_MULTIBLK_TYPE_MAX
};

enum HwGdmaTransDir {
	MEM_TO_MEM_DMAC = 0,
	MEM_TO_PER_DMAC,
	PER_TO_MEM_DMAC,
	PER_TO_PER_DMAC,
	PER_TO_MEM_SRC,
	PER_TO_PER_SRC,
	MEM_TO_PER_DST,
	PER_TO_PER_DST,
	GDMA_TYPE_MAX
};

#define GDMA_CHANNEL_MAX_NUM (4)

struct GDma0 {
	struct GDma0Common  common;
	U64            reserved0[19];
	struct GDma0Channel channel[15];
};

#endif
