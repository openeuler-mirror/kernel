/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file    : shca_rbtree.c
 * @author  : yantong
 * @date    : 2023.3.23
 * @brief   : 红黑树
 *            注1: 支持外部直接按照红黑树方式使用
 *            注2: 支持搜索树
 * @history :
 *            1.日    期   : 2010~2017年
 *              作    者   : Yang Hao, Yang Peng, Jiang JiaFu
 *              修改内容   : 红黑树算法由Yang Hao从linux.kernel提取
 *                           查找算法由Yang Peng, Jiang JiaFu完成
 *
 *            2.日    期   : 2019年7月27日
 *              作    者   : jimin
 *              修改内容   :
 *                           注1: 解决前版查找比较时, 因构建node结构而增加栈开销
 *                           注2: 前版实现耗费内存, rbnode结构中存在额外list结构, 需40B
 *                           注3: 支持rbroot方式访问(仅占用8B), rbtree其他信息由外部提供.
 *                                (直接使用ROOT管理, ofs_rbt_*接口, 节省内存)
 *                                (直接使用TREE管理, ofs_rbtree_*接口, 使用简单)
 *                           注4: 支持KEY冲突, 依据KEY查找时, 存在KEY冲突节点, 返回最新节点;
 *                                依据KEY遍历, 则KEY冲突节点, 只会访问最新节点;
 *                                依据NODE遍历, 则可访问所有冲突节点;
 *            3.日    期   : 2020年9月8日
 *              作    者   : liujinxiang
 *              修改内容     : 移植到SHCA项目
 *
 *            4.日    期   : 2023年3月23日
 *              作    者   : yantong
 *              修改内容   : 移植到武仙项目
 * @note    :
 */

#ifndef __SHCA_RBTREE_H__
#define __SHCA_RBTREE_H__

#include <stdint.h>
#include "shca_types.h"
#include "shca_errno.h"
#include "shca_define.h"
#include "shca_bitops.h"


#define SHCA_RB_NODE_INIT(p)                shcaRbNodeInit(p)
#define SHCA_RB_NODE_LINK(p1, p2, pp)       shcaRbNodeLink(p1, p2, pp)
#define SHCA_RB_NODE_GET_KEY(p1, p2)        shcaRbNodeGetKey(p1, p2)
#define SHCA_RB_ROOT_INIT(p)                shcaRbRootInit(p)
#define SHCA_RBT_COLOR_AFTER_ADD(p1, p2)    shcaRbtColorAfterAdd(p1, p2)
#define SHCA_RBT_HEAD_NODE(p)               shcaRbtHeadNode(p)
#define SHCA_RBT_TAIL_NODE(p)               shcaRbtTailNode(p)
#define SHCA_RBT_PREV_NODE(p)               shcaRbtPrevNode(p)
#define SHCA_RBT_NEXT_NODE(p)               shcaRbtNextNode(p)
#define SHCA_RBT_REPLACE_NODE(p1, p2, p3)   shcaRbtReplaceNode(p1, p2, p3)
#define SHCA_RBT_DEL_NODE(p1, p2)           shcaRbtDelNode(p1, p2)
#define SHCA_RBT_ADD_NODE(p1, p2, p3)       shcaRbtAddNode(p1, p2, p3)
#define SHCA_RBT_FIND_NODE(p1, p2, p3)      shcaRbtFindNode(p1, p2, p3)
#define SHCA_RBT_FIND_NEXT_NODE(p1, p2, p3) shcaRbtFindNextNode(p1, p2, p3)
#define SHCA_RBT_CLEAN(p)                   shcaRbtClean(p)
#define SHCA_RBT_TRAVERSE(p1, value, p2)    shcaRbtTraverse(p1, value, p2)
#define SHCA_RBT_IS_EMPTY(p)                shcaRbtIsEmpty(p)
#define SHCA_RB_TREE_INIT(p)                shcaRbTreeInit(p)
#define SHCA_RB_TREE_INIT_GET_KEY(p1, val1, val2, p2) \
	shcaRbTreeInitGetKey(p1, val1, val2, p2)
#define SHCA_RB_TREE_INIT_KEY_OFFSET(p1, val1, val2, p2) \
	shcaRbTreeInitKeyOffset(p1, val1, val2, p2)
#define SHCA_RB_TREE_HEAD_NODE(p)           shcaRbTreeHeadNode(p)
#define SHCA_RB_TREE_TAIL_NODE(p)           shcaRbTreeTailNode(p)
#define SHCA_RB_TREE_PREV_NODE(p)           shcaRbTreePrevNode(p)
#define SHCA_RB_TREE_NEXT_NODE(p)           shcaRbTreeNextNode(p)
#define SHCA_RB_TREE_REPLACE_NODE(p1, p2, p3)   shcaRbTreeReplaceNode(p1, p2, p3)
#define SHCA_RB_TREE_DEL_NODE(p1, p2)       shcaRbTreeDelNode(p1, p2)
#define SHCA_RB_TREE_ADD_NODE(p1, p2)       shcaRbTreeAddNode(p1, p2)
#define SHCA_RB_TREE_FIND_NODE(p1, p2)      shcaRbTreeFindNode(p1, p2)
#define SHCA_RB_TREE_FIND_NEXT_NODE(p1, p2) shcaRbTreeFindNextNode(p1, p2)
#define SHCA_RB_TREE_CLEAN(p)               shcaRbTreeClean(p)
#define SHCA_RB_TREE_TRAVERSE(p1, value, p2)    shcaRbTreeTraverse(p1, value, p2)
#define SHCA_RB_TREE_IS_EMPTY(p)            shcaRbTreeIsEmpty(p)
#define SHCA_RB_TREE_NODE_NR(p)             shcaRbTreeNodeNr(p)

struct ShcaRbNode {
	CACHE_ALIGNED
	U64 pParentColor;

	struct {
		struct ShcaRbNode *pLeft;
		struct ShcaRbNode *pRight;
	};
} SHCA_PACKED;

struct ShcaRbRoot {
	struct ShcaRbNode *pRoot;
} SHCA_PACKED;

#define SHCA_RBROOT_INITNIL          {NULL}

enum ShcaCmp {
	SHCA_EQ = 0,
	SHCA_GT = 1,
	SHCA_LT = 2,
	SHCA_CMPNR = 3,
};

typedef enum ShcaCmp (*shcaCmpKeyFunc)(void *pKey1, void *pKey2);

typedef void * (*shcaRbtreeGetKeyFunc)(struct ShcaRbNode *pNode, void *pCtxt);

typedef s32 (*shcaRbtreeVisitFunc)(struct ShcaRbNode *pNode, void *pCtxt);

enum ShcaRbtreebFlag {
	RBTBF_KEYOFFSET_ENABLE = 0,
	RBTBF_CONFLICT_ENABLE,
} SHCA_PACKED;

struct ShcaRbTreeOps {
	shcaCmpKeyFunc cmpkey;

	union {
		shcaRbtreeGetKeyFunc getkey;
		U64 keyoffset;
	};

	U32 flags;
	VOID *pCtxt;
} SHCA_PACKED;

struct ShcaRbTree {
	struct ShcaRbRoot root;
	U32 nodenr;
	struct ShcaRbTreeOps ops;
} SHCA_PACKED;

static inline VOID shcaRbNodeInit(struct ShcaRbNode *pNode)
{
	pNode->pParentColor = ((uintptr_t)(VOID *)pNode);
}

static inline VOID shcaRbNodeLink(struct ShcaRbNode *pNode,
	struct ShcaRbNode *pParent, struct ShcaRbNode **ppLinker)
{
	pNode->pParentColor = ((uintptr_t)(VOID *)pParent);
	pNode->pLeft = NULL;
	pNode->pRight = NULL;

	(*ppLinker) = pNode;
}

static inline VOID *shcaRbNodeGetKey(struct ShcaRbNode *pNode,
	struct ShcaRbTreeOps *pOps)
{
	if (testBitNonAtomic(RBTBF_KEYOFFSET_ENABLE, (VOLATILE ULong *)&pOps->flags))
		return (VOID *)((U8 *)pNode + pOps->keyoffset);

	return pOps->getkey(pNode, pOps->pCtxt);
}

static inline VOID shcaRbRootInit(struct ShcaRbRoot *pRoot)
{
	pRoot->pRoot = NULL;
}

VOID shcaRbtColorAfterAdd(struct ShcaRbRoot *pRoot, struct ShcaRbNode *pNode);

struct ShcaRbNode *shcaRbtHeadNode(struct ShcaRbRoot *pRoot);

struct ShcaRbNode *shcaRbtTailNode(struct ShcaRbRoot *pRoot);

struct ShcaRbNode *shcaRbtPrevNode(struct ShcaRbNode *pNode);

struct ShcaRbNode *shcaRbtNextNode(struct ShcaRbNode *pNode);

VOID shcaRbtReplaceNode(struct ShcaRbRoot *pRoot, struct ShcaRbNode *pNew,
	struct ShcaRbNode *pVictim);

S32 shcaRbtDelNode(struct ShcaRbRoot *pRoot, struct ShcaRbNode *pNode);

S32 shcaRbtAddNode(struct ShcaRbRoot *pRoot, struct ShcaRbNode *pNode,
	struct ShcaRbTreeOps *pOps);

struct ShcaRbNode *shcaRbtFindNode(struct ShcaRbRoot *pRoot, VOID *pKey,
	struct ShcaRbTreeOps *pOps);

struct ShcaRbNode *shcaRbtFindNextNode(struct ShcaRbRoot *pRoot, VOID *pKey,
	struct ShcaRbTreeOps *pOps);

VOID shcaRbtClean(struct ShcaRbRoot *pRoot);

S32 shcaRbtTraverse(struct ShcaRbRoot *pRoot, shcaRbtreeVisitFunc visit,
	VOID *pCtxt);

static inline BOOL shcaRbtIsEmpty(struct ShcaRbRoot *pRoot)
{
	return (BOOL)(pRoot->pRoot == NULL);
}

static inline S32 shcaRbTreeInit(struct ShcaRbTree *pTree,
	struct ShcaRbTreeOps *pOps)
{
	S32 rc = 0;

	shcaRbRootInit(&pTree->root);
	pTree->nodenr = 0;

	MEMSET(&pTree->ops, 0, SIZEOF(struct ShcaRbTreeOps));
	if (pOps != NULL)
		pTree->ops = (*pOps);

	return rc;
}

static inline S32 shcaRbTreeInitGetKey(struct ShcaRbTree *pTree,
	shcaCmpKeyFunc cmpkey, shcaRbtreeGetKeyFunc getkey, VOID *pCtxt)
{
	struct ShcaRbTreeOps ops;

	MEMSET(&ops, 0, SIZEOF(struct ShcaRbTreeOps));
	ops.cmpkey = cmpkey;
	ops.getkey = getkey;
	ops.pCtxt = pCtxt;

	return shcaRbTreeInit(pTree, &ops);
}

static inline S32 shcaRbTreeInitKeyOffset(struct ShcaRbTree *pTree,
	shcaCmpKeyFunc cmpkey, U64 keyoffset, VOID *pCtxt)
{
	struct ShcaRbTreeOps ops;

	MEMSET(&ops, 0, SIZEOF(struct ShcaRbTreeOps));
	ops.cmpkey = cmpkey;
	ops.keyoffset = keyoffset;
	ops.pCtxt = pCtxt;
	setBitNonAtomic(RBTBF_KEYOFFSET_ENABLE, (VOLATILE ULong *)&ops.flags);

	return shcaRbTreeInit(pTree, &ops);
}

static inline struct ShcaRbNode *shcaRbTreeHeadNode(struct ShcaRbTree *pTree)
{
	return shcaRbtHeadNode(&pTree->root);
}

static inline struct ShcaRbNode *shcaRbTreeTailNode(struct ShcaRbTree *pTree)
{
	return shcaRbtTailNode(&pTree->root);
}

static inline struct ShcaRbNode *shcaRbTreePrevNode(struct ShcaRbNode *pNode)
{
	return shcaRbtPrevNode(pNode);
}

static inline struct ShcaRbNode *shcaRbTreeNextNode(struct ShcaRbNode *pNode)
{
	return shcaRbtNextNode(pNode);
}

static inline VOID shcaRbTreeReplaceNode(struct ShcaRbTree *pTree,
	struct ShcaRbNode *pNew, struct ShcaRbNode *pVictim)
{
	shcaRbtReplaceNode(&pTree->root, pNew, pVictim);
}

static inline S32 shcaRbTreeDelNode(struct ShcaRbTree *pTree,
	struct ShcaRbNode *pNode)
{
	S32 rc = 0;

	rc = shcaRbtDelNode(&pTree->root, pNode);
	if (rc >= 0)
		pTree->nodenr--;

	return rc;
}

static inline S32 shcaRbTreeAddNode(struct ShcaRbTree *pTree,
	struct ShcaRbNode *pNode)
{
	S32 rc = 0;

	rc = shcaRbtAddNode(&pTree->root, pNode, &pTree->ops);
	if (rc >= 0)
		pTree->nodenr++;

	return rc;
}

static inline struct ShcaRbNode *shcaRbTreeFindNode(struct ShcaRbTree *pTree,
	VOID *pKey)
{
	return shcaRbtFindNode(&pTree->root, pKey, &pTree->ops);
}

static inline struct ShcaRbNode *shcaRbTreeFindNextNode(struct ShcaRbTree *pTree,
	VOID *pKey)
{
	return shcaRbtFindNextNode(&pTree->root, pKey, &pTree->ops);
}

static inline VOID shcaRbTreeClean(struct ShcaRbTree *pTree)
{
	shcaRbtClean(&pTree->root);
	pTree->nodenr = 0;
}

static inline S32 shcaRbTreeTraverse(struct ShcaRbTree *pTree,
	shcaRbtreeVisitFunc visit, VOID *pCtxt)
{
	return shcaRbtTraverse(&pTree->root, visit, pCtxt);
}

static inline BOOL shcaRbTreeIsEmpty(struct ShcaRbTree *pTree)
{
	return (BOOL)(pTree->root.pRoot == NULL);
}

static inline U32 shcaRbTreeNodeNr(struct ShcaRbTree *pTree)
{
	return pTree->nodenr;
}

#define RBT_RED                   (0)
#define RBT_BLACK                 (1)

#define RBT_PARENT(_n)            ((struct ShcaRbNode *)(uintptr_t)((_n)->pParentColor & ~3ULL))
#define RBT_COLOR(_n)             ((_n)->pParentColor & 1ULL)

#define RBT_IS_RED(_n)            (!RBT_COLOR(_n))
#define RBT_IS_BLACK(_n)          RBT_COLOR(_n)
#define RBT_SET_RED(_n) ((_n)->pParentColor &= ~1ULL)
#define RBT_SET_BLACK(_n) ((_n)->pParentColor |= 1ULL)

#define RBT_ROOT_IS_EMPTY(_r)     ((_r)->pRoot == NULL)
#define RBT_TREE_IS_EMPTY(_t)     RBT_ROOT_IS_EMPTY(&(_t)->root)
#define RBT_NODE_IS_EMPTY(_n)     (RBT_PARENT(_n) == (_n))
#define RBT_NODE_CLEAR(_n) shcaRbNodeInit(_n)

#define RBT_FOR_EACH(_p_node, _p_root)                               \
	for (_p_node = shcaRbtHeadNode(_p_root);                        \
	_p_node != NULL;                                             \
	_p_node = shcaRbtNextNode(_p_node))

#define RBT_FOR_EACH_SAFE(_p_node, _p_next, _p_root)                 \
	for (_p_node = shcaRbtHeadNode(_p_root),                        \
	_p_next = shcaRbtNextNode(_p_node);                         \
	_p_node != NULL;                                             \
	_p_node = _p_next,                                           \
	_p_next = shcaRbtNextNode(_p_node))

#define RBTREE_FOR_EACH(_p_node, _p_tree)                            \
	RBT_FOR_EACH((_p_node), &(_p_tree)->root)

#define RBTREE_FOR_EACH_SAFE(_p_node, _p_next, _p_tree)              \
	RBT_FOR_EACH_SAFE((_p_node), (_p_next), &(_p_tree)->root)

#endif
