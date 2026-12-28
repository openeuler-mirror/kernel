/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_list.h
 * @author   yantong
 * @date     2023.3.23
 * @brief
 * @note
 */


#ifndef __SHCA_LIST_H__
#define __SHCA_LIST_H__

#ifdef __cplusplus
EXTERN "C"
{
#endif

#include "shca_define.h"
#include "shca_types.h"

struct ListHead {
		struct ListHead *next, *prev;
};

struct HlistNode {
		struct HlistNode *next, **pprev;
};

struct HlistHead {
		struct HlistNode *first;
};

#ifndef WRITE_ONCE
#define WRITE_ONCE(var, val) \
	(*((VOLATILE TYPEOF(val) *)(&(var))) = (val))
#endif

#ifndef READ_ONCE
#define READ_ONCE(var) \
	(*((VOLATILE TYPEOF(var) *)(&(var))))
#endif

#define LIST_POISON1  NULL
#define LIST_POISON2  NULL

#define LIST_HEAD_INIT(name) { &(name), &(name) }

#define LIST_HEAD(name) \
	struct ListHead name = LIST_HEAD_INIT(name)

static inline VOID initListHead(struct ListHead *list)
{
		WRITE_ONCE(list->next, list);
		list->prev = list;
}

static inline VOID __listAdd(struct ListHead *curr,
		  struct ListHead *prev,
		  struct ListHead *next)
{
		next->prev = curr;
		curr->next = next;
		curr->prev = prev;
		WRITE_ONCE(prev->next, curr);
}

static inline VOID listAdd(struct ListHead *curr, struct ListHead *head)
{
		__listAdd(curr, head, head->next);
}

static inline VOID listAddTail(struct ListHead *curr, struct ListHead *head)
{
		__listAdd(curr, head->prev, head);
}

static inline VOID listInsertHead(struct ListHead *curr, struct ListHead *head)
{
		__listAdd(curr, head, head->next);
}

static inline VOID __listDel(struct ListHead *prev, struct ListHead *next)
{
		next->prev = prev;
		WRITE_ONCE(prev->next, next);
}

static inline VOID listDelEntry(struct ListHead *entry)
{
		__listDel(entry->prev, entry->next);
}

static inline VOID listDel(struct ListHead *entry)
{
		listDelEntry(entry);
		entry->next = LIST_POISON1;
		entry->prev = LIST_POISON2;
}

static inline VOID listReplace(struct ListHead *old,
		struct ListHead *curr)
{
		curr->next = old->next;
		curr->next->prev = curr;
		curr->prev = old->prev;
		curr->prev->next = curr;
}

static inline VOID listReplaceInit(struct ListHead *old,
		    struct ListHead *curr)
{
		listReplace(old, curr);
		initListHead(old);
}

static inline VOID listDelInit(struct ListHead *entry)
{
		listDelEntry(entry);
		initListHead(entry);
}

static inline VOID listMove(struct ListHead *list, struct ListHead *head)
{
		listDelEntry(list);
		listAdd(list, head);
}

static inline VOID listMoveTail(struct ListHead *list,
		  struct ListHead *head)
{
		listDelEntry(list);
		listAddTail(list, head);
}

static inline VOID listBulkMoveTail(struct ListHead *head,
		    struct ListHead *first,
		    struct ListHead *last)
{
		first->prev->next = last->next;
		last->next->prev = first->prev;

		head->prev->next = first;
		first->prev = head->prev;

		last->next = head;
		head->prev = last;
}

static inline BOOL listIsLast(CONST struct ListHead *list,
		CONST struct ListHead *head)
{
		return (BOOL)(list->next == head);
}

static inline BOOL listEmpty(CONST struct ListHead *head)
{
		return (BOOL)(READ_ONCE(head->next) == head);
}

static inline struct ListHead *listGetNext(CONST struct ListHead *head)
{
		return head->next;
}
static inline BOOL listIsAfterLastNode(CONST struct ListHead *pList, CONST struct ListHead *pNode)
{
		return (BOOL)(pNode == pList);
}

static inline BOOL listEmptyCareful(CONST struct ListHead *head)
{
		struct ListHead *next = head->next;

		return (BOOL)((next == head) && (next == head->prev));
}

static inline VOID listRotateLeft(struct ListHead *head)
{
		struct ListHead *first;

		if (!listEmpty(head)) {
			first = head->next;
			listMoveTail(first, head);
		}
}

static inline BOOL listIsSingular(CONST struct ListHead *head)
{
		return (BOOL)(!listEmpty(head) && (head->next == head->prev));
}

static inline VOID __listCutPosition(struct ListHead *list,
	struct ListHead *head, struct ListHead *entry)
{
		struct ListHead *new_first = entry->next;

		list->next = head->next;
		list->next->prev = list;
		list->prev = entry;
		entry->next = list;
		head->next = new_first;
		new_first->prev = head;
}

static inline VOID listCutPosition(struct ListHead *list,
	struct ListHead *head, struct ListHead *entry)
{
		if (listEmpty(head))
			return;
		if (listIsSingular(head) &&
		(head->next != entry && head != entry))
			return;
		if (entry == head)
			initListHead(list);
		else
			__listCutPosition(list, head, entry);
}

static inline VOID __listSplice(CONST struct ListHead *list,
		 struct ListHead *prev,
		 struct ListHead *next)
{
		struct ListHead *first = list->next;
		struct ListHead *last = list->prev;

		first->prev = prev;
		prev->next = first;

		last->next = next;
		next->prev = last;
}

static inline VOID listSplice(CONST struct ListHead *list,
		struct ListHead *head)
{
		if (!listEmpty(list))
			__listSplice(list, head, head->next);
}

static inline VOID listSpliceTail(struct ListHead *list,
		struct ListHead *head)
{
		if (!listEmpty(list))
			__listSplice(list, head->prev, head);
}

static inline VOID listSpliceInit(struct ListHead *list,
		    struct ListHead *head)
{
		if (!listEmpty(list)) {
			__listSplice(list, head, head->next);
			initListHead(list);
		}
}

static inline VOID listSpliceTailInit(struct ListHead *list,
		     struct ListHead *head)
{
		if (!listEmpty(list)) {
			__listSplice(list, head->prev, head);
			initListHead(list);
		}
}

#define LIST_ENTRY(ptr, type, member) \
	    container_of(ptr, type, member)

#define LIST_FIRST_ENTRY(ptr, type, member) \
	    LIST_ENTRY((ptr)->next, type, member)

#define LIST_LAST_ENTRY(ptr, type, member) \
	    LIST_ENTRY((ptr)->prev, type, member)

#ifndef PCLINT
#define LIST_FIRST_ENTRY_OR_NULL(ptr, type, member) ({ \
		struct ListHead *head__ = (ptr); \
		struct ListHead *pos__ = READ_ONCE(head__->next); \
		    pos__ != head__ ? LIST_ENTRY(pos__, type, member) : NULL; \
})
#else
#define LIST_FIRST_ENTRY_OR_NULL(ptr, type, member) \
	    ((type *)&(((type *)ptr)->member))
#endif

#define LIST_NEXT_ENTRY(pos, member) \
	    LIST_ENTRY((pos)->member.next, TYPEOF(*(pos)), member)

#define LIST_PREV_ENTRY(pos, member) \
	    LIST_ENTRY((pos)->member.prev, TYPEOF(*(pos)), member)

#define LIST_FOR_EACH(pos, head) \
	for (pos = (head)->next; pos != (head); pos = pos->next)

#define LIST_FOR_EACH_PREV(pos, head) \
	for (pos = (head)->prev; pos != (head); pos = pos->prev)

#define LIST_FOR_EACH_CONTINUE(pos, head) \
	for (pos = (pos)->next; pos != (head); pos = pos->next)

#define LIST_FOR_EACH_SAFE(pos, n, head) \
	for (pos = (head)->next, n = pos->next; pos != (head); \
	pos = n, n = pos->next)

#define LIST_FOR_EACH_PREV_SAFE(pos, n, head) \
	for (pos = (head)->prev, n = pos->prev; \
	 pos != (head); \
	 pos = n, n = pos->prev)

#ifndef PCLINT
#define LIST_FOR_EACH_ENTRY(pos, head, member)                \
	for (pos = LIST_FIRST_ENTRY(head, TYPEOF(*pos), member);    \
	 &pos->member != (head);                    \
	 pos = LIST_NEXT_ENTRY(pos, member))

#define LIST_FOR_EACH_ENTRY_REVERSE(pos, head, member)            \
	for (pos = LIST_LAST_ENTRY(head, TYPEOF(*pos), member);        \
	 &pos->member != (head);                     \
	 pos = LIST_PREV_ENTRY(pos, member))
#else
#define LIST_FOR_EACH_ENTRY(pos, head, member)            \
	for (char loop##member = ((pos) = (VOID *)(head), 0);    \
	     loop##member <= 2; loop##member++)

#define LIST_FOR_EACH_ENTRY_REVERSE(pos, head, member)            \
	for (char loop##member = ((pos) = (VOID *)(head), 0);    \
	     loop##member <= 2; loop##member++)
#endif

#define LIST_PREPARE_ENTRY(pos, head, member) \
	    ((pos) ? : LIST_ENTRY(head, TYPEOF(*pos), member))

#ifndef PCLINT
#define LIST_FOR_EACH_ENTRY_CONTINUE(pos, head, member)         \
	for (pos = LIST_NEXT_ENTRY(pos, member);            \
	 &pos->member != (head);                    \
	 pos = LIST_NEXT_ENTRY(pos, member))
#else
#define LIST_FOR_EACH_ENTRY_CONTINUE(pos, head, member)            \
	((pos) = (VOID *)(head))
#endif

#define LIST_FOR_EACH_ENTRY_CONTINUE_REVERSE(pos, head, member)        \
	for (pos = LIST_PREV_ENTRY(pos, member);            \
	 &pos->member != (head);                    \
	 pos = LIST_PREV_ENTRY(pos, member))

#define LIST_FOR_EACH_ENTRY_FROM(pos, head, member)             \
	for (; &pos->member != (head);                    \
	 pos = LIST_NEXT_ENTRY(pos, member))

#define LIST_FOR_EACH_ENTRY_FROM_REVERSE(pos, head, member)        \
	for (; &pos->member != (head);                    \
	 pos = LIST_PREV_ENTRY(pos, member))

#ifndef PCLINT
#define LIST_FOR_EACH_ENTRY_SAFE(pos, n, head, member)            \
	for (pos = LIST_FIRST_ENTRY(head, TYPEOF(*pos), member),    \
	n = LIST_NEXT_ENTRY(pos, member);            \
	 &pos->member != (head);                     \
	 pos = n, n = LIST_NEXT_ENTRY(n, member))
#else
#define LIST_FOR_EACH_ENTRY_SAFE(pos, n, head, member)            \
	for (char loop##member = ((n) = (VOID *)(head), (pos) = n, 0);    \
	     loop##member <= 2; loop##member++)
#endif

#define LIST_FOR_EACH_ENTRY_SAFE_CONTINUE(pos, n, head, member)         \
	for (pos = LIST_NEXT_ENTRY(pos, member),                 \
	n = LIST_NEXT_ENTRY(pos, member);                \
	 &pos->member != (head);                        \
	 pos = n, n = LIST_NEXT_ENTRY(n, member))

#define LIST_FOR_EACH_ENTRY_SAFE_FROM(pos, n, head, member)             \
	for (n = LIST_NEXT_ENTRY(pos, member);                    \
	 &pos->member != (head);                        \
	 pos = n, n = LIST_NEXT_ENTRY(n, member))

#ifndef PCLINT
#define LIST_FOR_EACH_ENTRY_SAFE_REVERSE(pos, n, head, member)        \
	for (pos = LIST_LAST_ENTRY(head, TYPEOF(*pos), member),        \
	n = LIST_PREV_ENTRY(pos, member);            \
	 &pos->member != (head);                     \
	 pos = n, n = LIST_PREV_ENTRY(n, member))
#else
#define LIST_FOR_EACH_ENTRY_SAFE_REVERSE(pos, n, head, member)        \
	for (char loop##member = ((n) = (VOID *)(head), (pos) = n, 0);    \
	     loop##member <= 2; loop##member++)
#endif
#define LIST_SAFE_RESET_NEXT(pos, n, member)                \
	    (n = LIST_NEXT_ENTRY(pos, member))


#define HLIST_HEAD_INIT { .first = NULL }
#define HLIST_HEAD(name) struct HlistHead name = {  .first = NULL }
#define INIT_HLIST_HEAD(ptr) ((ptr)->first = NULL)
static inline VOID initHlistNode(struct HlistNode *h)
{
		h->next = NULL;
		h->pprev = NULL;
}

static inline BOOL hlistUnhashed(CONST struct HlistNode *h)
{
		return (BOOL)(!h->pprev);
}

static inline BOOL hlistEmpty(CONST struct HlistHead *h)
{
		return (BOOL)(!READ_ONCE(h->first));
}

static inline VOID __hlistDel(struct HlistNode *n)
{
		struct HlistNode *next = n->next;
		struct HlistNode **pprev = n->pprev;

		WRITE_ONCE(*pprev, next);
		if (next)
			next->pprev = pprev;
}

static inline VOID hlistDel(struct HlistNode *n)
{
		__hlistDel(n);
		n->next = LIST_POISON1;
		n->pprev = LIST_POISON2;
}

static inline VOID hlistDelInit(struct HlistNode *n)
{
		if (!hlistUnhashed(n)) {
			__hlistDel(n);
			initHlistNode(n);
		}
}

static inline VOID hlistAddHead(struct HlistNode *n, struct HlistHead *h)
{
		struct HlistNode *first = h->first;

		n->next = first;
		if (first)
			first->pprev = &n->next;
		WRITE_ONCE(h->first, n);
		n->pprev = &h->first;
}

static inline VOID hlistAddBefore(struct HlistNode *n,
		    struct HlistNode *next)
{
		n->pprev = next->pprev;
		n->next = next;
		next->pprev = &n->next;
		WRITE_ONCE(*(n->pprev), n);
}

static inline VOID hlistAddBehind(struct HlistNode *n,
		    struct HlistNode *prev)
{
		n->next = prev->next;
		WRITE_ONCE(prev->next, n);
		n->pprev = &prev->next;

		if (n->next)
			n->next->pprev  = &n->next;
}

static inline VOID hlistAddFake(struct HlistNode *n)
{
		n->pprev = &n->next;
}

static inline BOOL hlistFake(struct HlistNode *h)
{
		return (BOOL)(h->pprev == &h->next);
}

static inline BOOL
hlistIsSingularNode(struct HlistNode *n, struct HlistHead *h)
{
		return (BOOL)(!n->next && n->pprev == &h->first);
}

static inline VOID hlistMoveList(struct HlistHead *old,
		   struct HlistHead *curr)
{
		curr->first = old->first;
		if (curr->first)
			curr->first->pprev = &curr->first;
		old->first = NULL;
}

#define HLIST_ENTRY(ptr, type, member) container_of(ptr, type, member)

#define HLIST_FOR_EACH(pos, head) \
	for (pos = (head)->first; pos; pos = pos->next)

#define HLIST_FOR_EACH_SAFE(pos, n, head) \
	for (pos = (head)->first; pos && ({ n = pos->next; 1; }); \
	 pos = n)

#define HLIST_ENTRY_SAFE(ptr, type, member) \
	    ({ TYPEOF(ptr) ____ptr = (ptr); \
		       ____ptr ? HLIST_ENTRY(____ptr, type, member) : NULL; \
	    })

#define HLIST_FOR_EACH_ENTRY(pos, head, member)                \
	for (pos = HLIST_ENTRY_SAFE((head)->first, TYPEOF(*(pos)), member);\
	 pos;                            \
	 pos = HLIST_ENTRY_SAFE((pos)->member.next, TYPEOF(*(pos)), member))

#define HLIST_FOR_EACH_ENTRY_CONTINUE(pos, member)            \
	for (pos = HLIST_ENTRY_SAFE((pos)->member.next, TYPEOF(*(pos)), member);\
	 pos;                            \
	 pos = HLIST_ENTRY_SAFE((pos)->member.next, TYPEOF(*(pos)), member))

#define HLIST_FOR_EACH_ENTRY_FROM(pos, member)                \
	for (; pos;                            \
	 pos = HLIST_ENTRY_SAFE((pos)->member.next, TYPEOF(*(pos)), member))

#define HLIST_FOR_EACH_ENTRY_SAFE(pos, n, head, member)         \
	for (pos = HLIST_ENTRY_SAFE((head)->first, TYPEOF(*pos), member);\
	 pos && ({ n = pos->member.next; 1; });            \
	 pos = HLIST_ENTRY_SAFE(n, TYPEOF(*pos), member))

VOID listSort(VOID *priv, struct ListHead *head,
	   int (*cmp)(VOID *priv, struct ListHead *a, struct ListHead *b));

#ifdef __cplusplus
}
#endif

#endif
