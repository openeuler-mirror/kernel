/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ofed 24.07 的 fallthrough 有 ifndef 判断
 * kernel 的 fallthrough 没有 ifndef 判断
 * 但是 ofed 的引用在前面，导致 kernel 的 redefined
 * 因此构造一份 kernel 的 define 提前引用，禁用 ofed 的 define
 */

#ifndef fallthrough
#ifdef __has_attribute
#if __has_attribute(__fallthrough__)
# define fallthrough __attribute__((__fallthrough__))
#else
# define fallthrough do {} while (0)
#endif
#else
# define fallthrough do {} while (0)
#endif
#endif
