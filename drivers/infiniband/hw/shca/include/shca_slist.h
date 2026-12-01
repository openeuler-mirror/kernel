/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_slist.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    定义单向循环链表处理
 * @note     创建文件
 */

#ifndef __SLIST_H__
#define __SLIST_H__

#include "shca_define.h"
#include "shca_errno.h"
#include "shca_debug.h"
#include "shca_types.h"

#define SHCA_SLIST_ITEM_INIT(p)            slistItemInit(p)
#define SHCA_SLIST_ITEM_IS_EMPTY(p)        slistItemIsEmpty(p)
#define SHCA_SLIST_INIT(p)                 slistInit(p)
#define SHCA_SLIST_ADD_ITEM_HEAD(p1, p2)   slistAddItemHead(p1, p2)
#define SHCA_SLIST_ADD_ITEM_TAIL(p1, p2)   slistAddItemTail(p1, p2)
#define SHCA_SLIST_DEL_ITEM(p1, p2, p3)    slistDelItem(p1, p2, p3)
#define SHCA_SLIST_DEL_ITEM_HEAD(p)        slistDelItemHead(p)
#define SHCA_SLIST_ADD_LIST_HEAD(p1, p2)   slistAddListHead(p1, p2)
#define SHCA_SLIST_ADD_LIST_TAIL(p1, p2)   slistAddListTail(p1, p2)
#define SHCA_SLIST_PICK_LIST(p1, p2, val)  slistPickList(p1, p2, val)
#define SHCA_SLIST_LOOK_ITEM(p)            slistLookItem(p)
#define SHCA_SLIST_ITEM_COUNT(p)           slistItemCount(p)
#define SHCA_SLIST_CLEAN(p)                slistClean(p)

struct SlistItem {
	struct SlistItem *next;
} __packed;

struct Slist {
	struct SlistItem list;
	struct SlistItem *tail;
	U32 itemCount;
} __packed;


#ifdef SHCA_SUPPORT_NO_INLINE
VOID slistItemInit(struct SlistItem *pListItem);

BOOL slistItemIsEmpty(struct SlistItem *pListItem);

VOID slistInit(struct Slist *pSlist);

VOID slistAddItemHead(struct Slist *pSlist, struct SlistItem *pListItem);

VOID slistAddItemTail(struct Slist *pSlist, struct SlistItem *pListItem);

VOID slistDelItem(struct Slist *pSlist,
	struct SlistItem *pListItemPrev, struct SlistItem *pListItem);

struct SlistItem *slistDelItemHead(struct Slist *pSlist);


VOID slistAddListHead(struct Slist *pSlist, struct Slist *pSlistSrc);

VOID slistAddListTail(struct Slist *pSlist, struct Slist *pSlistSrc);

S32 slistPickList(struct Slist *pSlist,
	struct Slist *pSlistMvIn, U32 pickCount);

struct SlistItem *slistLookItem(struct Slist *pSlist);

U32 slistItemCount(struct Slist *pSlist);

VOID slistClean(struct Slist *pSlist);

#else
static inline VOID slistItemInit(struct SlistItem *pListItem)
{
	pListItem->next = pListItem;
}

static inline BOOL slistItemIsEmpty(struct SlistItem *pListItem)
{
	return (pListItem == pListItem->next) ? SHCA_TRUE : SHCA_FALSE;
}

static inline VOID slistInit(struct Slist *pSlist)
{
	slistItemInit(&pSlist->list);
	pSlist->tail = &pSlist->list;
	pSlist->itemCount = 0;
}

static inline VOID slistAddItemHead(struct Slist *pSlist, struct SlistItem *pListItem)
{
	if (pSlist->itemCount == 0)
		pSlist->tail = pListItem;

	pListItem->next = pSlist->list.next;
	pSlist->list.next = pListItem;
	pSlist->itemCount++;
}

static inline VOID slistAddItemTail(struct Slist *pSlist, struct SlistItem *pListItem)
{
	pSlist->tail->next = pListItem;
	pListItem->next = &pSlist->list;
	pSlist->tail = pListItem;
	pSlist->itemCount++;
}

static inline VOID slistDelItem(struct Slist *pSlist,
	struct SlistItem *pListItemPrev, struct SlistItem *pListItem)
{
	SHCA_BUG_ON(pListItem == &pSlist->list);

	pListItemPrev->next = pListItem->next;
	pSlist->itemCount--;
	if (pSlist->tail == pListItem)
		pSlist->tail = pListItemPrev;

	slistItemInit(pListItem);
}

static inline struct SlistItem *slistDelItemHead(struct Slist *pSlist)
{
	struct SlistItem *pListItem = NULL;

	if (pSlist->itemCount == 0)
		return NULL;

	pListItem = pSlist->list.next;
	slistDelItem(pSlist, &pSlist->list, pListItem);

	return pListItem;
}


static inline VOID slistAddListHead(struct Slist *pSlist, struct Slist *pSlistSrc)
{
	if (pSlistSrc->itemCount == 0)
		goto l_end;

	if (pSlist->itemCount == 0) {
		pSlist->list.next = pSlistSrc->list.next;
		pSlist->tail = pSlistSrc->tail;
		pSlist->tail->next = &pSlist->list;
		pSlist->itemCount = pSlistSrc->itemCount;

		goto l_slist_mvout_init;
	}

	pSlistSrc->tail->next = pSlist->list.next;
	pSlist->list.next = pSlistSrc->list.next;
	pSlist->itemCount += pSlistSrc->itemCount;

l_slist_mvout_init:
	slistInit(pSlistSrc);

l_end:
	return;
}

static inline VOID slistAddListTail(struct Slist *pSlist, struct Slist *pSlistSrc)
{
	if (pSlistSrc->itemCount == 0)
		goto l_end;

	if (pSlist->itemCount == 0) {
		pSlist->list.next = pSlistSrc->list.next;
		pSlist->tail = pSlistSrc->tail;
		pSlist->tail->next = &pSlist->list;
		pSlist->itemCount = pSlistSrc->itemCount;

		goto l_slist_mvout_init;
	}

	pSlist->tail->next = pSlistSrc->list.next;
	pSlist->tail = pSlistSrc->tail;
	pSlist->tail->next = &pSlist->list;
	pSlist->itemCount += pSlistSrc->itemCount;

l_slist_mvout_init:
	slistInit(pSlistSrc);

l_end:
	return;
}

static inline S32 slistPickList(struct Slist *pSlist,
	struct Slist *pSlistMvIn, U32 pickCount)
{
	S32 rc = 0;

	if (pSlist->itemCount < pickCount) {
		rc = -SHCA_ENODATA;
		goto l_end;
	} else if (pickCount == 0) {
		goto l_end;
	} else if (pSlist->itemCount == pickCount) {
		slistAddListTail(pSlistMvIn, pSlist);
		goto l_end;
	}

	pSlistMvIn->itemCount += pickCount;
	pSlist->itemCount -= pickCount;

	pSlistMvIn->tail->next = pSlist->list.next;
	while (pickCount > 0) {
		pSlistMvIn->tail = pSlistMvIn->tail->next;
		pickCount--;
	}

	pSlist->list.next = pSlistMvIn->tail->next;
	pSlistMvIn->tail->next = &pSlistMvIn->list;

l_end:
	return rc;
}

static inline struct SlistItem *slistLookItem(struct Slist *pSlist)
{
	return (pSlist->itemCount > 0) ? pSlist->list.next : NULL;
}

static inline U32 slistItemCount(struct Slist *pSlist)
{
	return pSlist->itemCount;
}

static inline VOID slistClean(struct Slist *pSlist)
{
	struct SlistItem *pListItem = NULL;
	struct SlistItem *pListItemNext = NULL;

	pListItem = pSlist->list.next;
	while (pListItem != &pSlist->list) {
		pListItemNext = pListItem->next;
		slistItemInit(pListItem);

		pListItem = pListItemNext;
	}

	slistInit(pSlist);
}
#endif

#define SLIST_FOR_EACH(pListItem, pSlist)                          \
	for (pListItem = (pSlist)->list.next;                          \
	shcaPrefetch(pListItem->next),                         \
	pListItem != &(pSlist)->list;                              \
	pListItem = pListItem->next)

#define SLIST_FOR_EACH_ENTRY(_pos, type, pSlist, member)           \
	for (_pos = container_of((pSlist)->list.next, type, member);  \
	shcaPrefetch(_pos->member.next),                       \
	&_pos->member != &(pSlist)->list;                          \
	_pos = container_of((_pos)->member.next, type, member))

#define SLIST_FOR_EACH_SAFE(pListItem, pListItemPrev, pSlist)      \
	for (pListItemPrev = &(pSlist)->list,                          \
	pListItem = pListItemPrev->next;                           \
	shcaPrefetch(pListItem->next),                         \
	pListItem != &(pSlist)->list;                              \
	pListItemPrev = (pListItemPrev->next == pListItem) ?       \
	    pListItem : pListItemPrev,                             \
	pListItem = pListItemPrev->next)

#define SLIST_FOR_EACH_ENTRY_SAFE(_pos, pListItemPrev, type,       \
	pSlist, member)                                                \
	for (pListItemPrev = &(pSlist)->list,                          \
	_pos = container_of(pListItemPrev->next, type, member);    \
	shcaPrefetch(_pos->member.next),                       \
	&_pos->member != &(pSlist)->list;                          \
	pListItemPrev = (pListItemPrev->next == &_pos->member) ?   \
	    &_pos->member : pListItemPrev,                         \
	_pos = container_of(pListItemPrev->next, type, member))

#endif
