/*
 * INET		An implementation of the TCP/IP protocol suite for the LINUX
 *		operating system.  INET is implemented using the  BSD Socket
 *		interface as the means of communication with the user level.
 *
 *		IPv4 FIB: lookup engine and maintenance routines.
 *
 * Version:	$Id: fib_hash.c,v 1.13 2001/10/31 21:55:54 davem Exp $
 *
 * Authors:	Alexey Kuznetsov, <kuznet@ms2.inr.ac.ru>
 *
 *		This program is free software; you can redistribute it and/or
 *		modify it under the terms of the GNU General Public License
 *		as published by the Free Software Foundation; either version
 *		2 of the License, or (at your option) any later version.
 */

#include <linux/config.h>
#include <asm/uaccess.h>
#include <asm/system.h>
#include <linux/bitops.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/socket.h>
#include <linux/sockios.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/netdevice.h>
#include <linux/if_arp.h>
#include <linux/proc_fs.h>
#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <linux/init.h>

#include <net/ip.h>
#include <net/protocol.h>
#include <net/route.h>
#include <net/tcp.h>
#include <net/sock.h>
#include <net/ip_fib.h>

#include "fib_lookup.h"

static kmem_cache_t *fn_hash_kmem;
static kmem_cache_t *fn_alias_kmem;

/**
 * 一条路由表项。 表明一个目的地子网
 * 例如，该数据结构用于存储由route add或ip route add命令添加一条路由时生成的信息。
 * 内核路由项中每一个唯一的目的网络对应一个fib_node实例。目的网络相同但其它配置参数不同的路由项共享同一个fib_node实例。
 */
struct fib_node {
	/**
	 * fib_node元素是用哈希表来组织的。
	 * 这个指针用于将分布在一张哈希表中的一个桶内所有的fib_node元素链接在一起。
	 */
	struct hlist_node	fn_hash;
	/**
	 * 同一网段内的所有路由项。 到达同一目的网段但诸如TOS等参数不同的路由表项是通过fib_alias实例来区分的。
	 * 每个fib_node结构与包含一个或多个fib_alias结构的链表相关联。fn_alias指针指向该链表的头部。
	 *到达同一个子网，可能有多条不同的路由
	 * fib_alias先以TOS递增顺序排序，tos一样的以fib_protocol字段递增顺序排序
	 */
	struct list_head	fn_alias;
	/**
	 * 关键字，对应路由网段。
	 * 这是路由项的前缀（或网络地址，用路由项的netmask字段来表示）。该字段被用作查找路由表时的搜索key。
	 * ip地址的网络字段;不包含主机地址
	 */
	u32			fn_key;
};

/**
 * 一个zone表示网络掩码长度相同的一组路由表项。
 * 因为网络掩码占用32比特（对IPv4而言），因而每个路由表有33个zone。
 * 这样，到达子网10.0.1.0/24与10.0.2.0/24的路由项都将放在24比特的zone链表（即第25个zone）内，到达子网10.0.3.128/25的路由项将放在25比特的zone链表内。
 */
struct fn_zone {
	/**
	 * 将活动zones链接在一起的指针。
	 * 该链表的头部由fn_zone_list来跟踪，fn_zone_list是fn_hash数据结构的一个字段。
	 * 比如自己是4,那next就是3 和fn_zone_list相辅相成; fn_zone_list是最后一个不为空的;然后通过fz_next从尾部遍历到头部
	 */
	struct fn_zone		*fz_next;	/* Next not empty zone	*/
	/**
	 * 指向存储该zone中路由项的哈希表。
	 */
	struct hlist_head	*fz_hash;	/* Hash table pointer	*/
	/**
	 * 在该zone中路由项的数目（即在该zone的哈希表中fib_node实例的数目）。
	 * 这个值可以用于检查是否需要改变该哈希表的容量
	 */
	int			fz_nent;	/* Number of entries	*/

	/**
	 * HASH表桶数量。
	 * 哈希表fz_hash的容量（桶的数目）
	 */
	int			fz_divisor;	/* Hash divisor		*/
	/**
	 * 这为fz_divisor-1，提供该字段的理由是可以用操作数更少的按位与操作，而不是用操作数更多的取模操作来计算一个值对fz_divisor取模操作
	 */
	u32			fz_hashmask;	/* (fz_divisor - 1)	*/
#define FZ_HASHMASK(fz)		((fz)->fz_hashmask)

	/**
	 * 在网络掩码fz_mask中（所有连续）的比特数目，在代码中也用prefixlen来表示。
	 * 例如，网络掩码255.255.255.0所对应的fz_order为24。
	 */
	int			fz_order;	/* Zone order		*/
	/**
	 * 用fz_order构造的网络掩码。
	 * 例如设fz_order值取3，则生成的fz_mask的二进制表示为11100000.00000000.00000000.00000000，其十进制表示为224.0.0.0。
	 */
	u32			fz_mask;
#define FZ_MASK(fz)		((fz)->fz_mask)
};

/* NOTE. On fast computers evaluation of fz_hashmask and fz_mask
 * can be cheaper than memory lookup, so that FZ_* macros are used.
 */
/**
 * 该结构内包含指向33个fn_zone链表的头指针，以及将活动zone（active zone，即那些至少有一个元素的zone）链接在一起的一个链表。
 * 后面一个链表中的元素按照网络掩码长度的降序排列。
 */
struct fn_hash {
	struct fn_zone	*fn_zones[33];
	struct fn_zone	*fn_zone_list;// 最后一个不为空的fn_zones
};

static inline u32 fn_hash(u32 key, struct fn_zone *fz)
{
	u32 h = ntohl(key)>>(32 - fz->fz_order);
	h ^= (h>>20);
	h ^= (h>>10);
	h ^= (h>>5);
	h &= FZ_HASHMASK(fz);
	return h;
}

static inline u32 fz_key(u32 dst, struct fn_zone *fz)
{
	return dst & FZ_MASK(fz);
}

/**
 * 这个读写spin锁（rwlock）保护所有的路由表。
 */
static DEFINE_RWLOCK(fib_hash_lock);

#define FZ_MAX_DIVISOR ((PAGE_SIZE<<MAX_ORDER) / sizeof(struct hlist_head))

static struct hlist_head *fz_hash_alloc(int divisor)
{
	unsigned long size = divisor * sizeof(struct hlist_head);

	if (size <= PAGE_SIZE) {
		return kmalloc(size, GFP_KERNEL);
	} else {
		return (struct hlist_head *)
			__get_free_pages(GFP_KERNEL, get_order(size));
	}
}

/* The fib hash lock must be held when this is called. */
static inline void fn_rebuild_zone(struct fn_zone *fz,
				   struct hlist_head *old_ht,
				   int old_divisor)
{
	int i;

	for (i = 0; i < old_divisor; i++) {
		struct hlist_node *node, *n;
		struct fib_node *f;

		hlist_for_each_entry_safe(f, node, n, &old_ht[i], fn_hash) {
			struct hlist_head *new_head;

			hlist_del(&f->fn_hash);

			new_head = &fz->fz_hash[fn_hash(f->fn_key, fz)];
			hlist_add_head(&f->fn_hash, new_head);
		}
	}
}

static void fz_hash_free(struct hlist_head *hash, int divisor)
{
	unsigned long size = divisor * sizeof(struct hlist_head);

	if (size <= PAGE_SIZE)
		kfree(hash);
	else
		free_pages((unsigned long)hash, get_order(size));
}

static void fn_rehash_zone(struct fn_zone *fz)
{
	struct hlist_head *ht, *old_ht;
	int old_divisor, new_divisor;
	u32 new_hashmask;
		
	old_divisor = fz->fz_divisor;

	switch (old_divisor) {
	case 16:
		new_divisor = 256;
		break;
	case 256:
		new_divisor = 1024;
		break;
	default:
		if ((old_divisor << 1) > FZ_MAX_DIVISOR) {
			printk(KERN_CRIT "route.c: bad divisor %d!\n", old_divisor);
			return;
		}
		new_divisor = (old_divisor << 1);
		break;
	}

	new_hashmask = (new_divisor - 1);

#if RT_CACHE_DEBUG >= 2
	printk("fn_rehash_zone: hash for zone %d grows from %d\n", fz->fz_order, old_divisor);
#endif

	ht = fz_hash_alloc(new_divisor);

	if (ht)	{
		memset(ht, 0, new_divisor * sizeof(struct hlist_head));

		write_lock_bh(&fib_hash_lock);
		old_ht = fz->fz_hash;
		fz->fz_hash = ht;
		fz->fz_hashmask = new_hashmask;
		fz->fz_divisor = new_divisor;
		fn_rebuild_zone(fz, old_ht, old_divisor);
		write_unlock_bh(&fib_hash_lock);

		fz_hash_free(old_ht, old_divisor);
	}
}

static inline void fn_free_node(struct fib_node * f)
{
	kmem_cache_free(fn_hash_kmem, f);
}

static inline void fn_free_alias(struct fib_alias *fa)
{
	fib_release_info(fa->fa_info);
	kmem_cache_free(fn_alias_kmem, fa);
}

static struct fn_zone *
fn_new_zone(struct fn_hash *table, int z)
{
	int i;
	struct fn_zone *fz = kmalloc(sizeof(struct fn_zone), GFP_KERNEL);
	if (!fz)
		return NULL;

	memset(fz, 0, sizeof(struct fn_zone));
	if (z) {
		fz->fz_divisor = 16;
	} else {
		fz->fz_divisor = 1;
	}
	fz->fz_hashmask = (fz->fz_divisor - 1);
	fz->fz_hash = fz_hash_alloc(fz->fz_divisor);
	if (!fz->fz_hash) {
		kfree(fz);
		return NULL;
	}
	memset(fz->fz_hash, 0, fz->fz_divisor * sizeof(struct hlist_head *));
	fz->fz_order = z;
	fz->fz_mask = inet_make_mask(z);

    //  第一个不为空的fn_zone; 比如 2,4,5 有数据;fn_zone_list=2,添加了一个1的话那fn_zone就是1
    // i = 第一个不为空的下标
	/* Find the first not empty zone with more specific mask */
	for (i=z+1; i<=32; i++)
		if (table->fn_zones[i])
			break;
	write_lock_bh(&fib_hash_lock);
	if (i>32) {// 找不到不为空的在fz后面
		/* No more specific masks, we are the first. */
		fz->fz_next = table->fn_zone_list;
		table->fn_zone_list = fz;
	} else {
		fz->fz_next = table->fn_zones[i]->fz_next;
		table->fn_zones[i]->fz_next = fz;
	}
	table->fn_zones[z] = fz;
	write_unlock_bh(&fib_hash_lock);
	return fz;
}

/**
 * 所有的路由表查找，不论路由表是否由策略路由提供，也不论流量方向如何，都是利用fn_hash_lookup来查找。
 *		tb:		搜索的路由表。
 *		flp:	搜索key。
 *		res:	查找成功时，利用路由信息来初始化res。
 * 返回值:
 *		0:		成功。已经根据转发信息初始化res（通过fib_semantic_match函数）。
 *		1:		失败。没有与搜索key匹配的路由项。
 *		小于0：	管理失败。这表示查找不成功，因为查找到的路由没有价值：例如相关的主机可能被标记为不可达。
 */
static int
fn_hash_lookup(struct fib_table *tb, const struct flowi *flp, struct fib_result *res)
{
	int err;
	struct fn_zone *fz;
	struct fn_hash *t = (struct fn_hash*)tb->tb_data;

	read_lock(&fib_hash_lock);
	/**
	 * 从表示最长网络掩码的zone开始遍历路由。
	 */
	for (fz = t->fn_zone_list; fz; fz = fz->fz_next) {
		struct hlist_head *head;
		struct hlist_node *node;
		struct fib_node *f;
		/**
		 * 将目的IP地址与检查的active zone的网络掩码相与（ANDs），与操作的结果作为搜索key。
		 */
		u32 k = fz_key(flp->fl4_dst, fz);

		/**
		 * 因为路由被存储在哈希表（fz_hash）内，所以首先通过一个哈希函数对搜索key k进行哈希，得到相应的哈希桶head。
		 */
		head = &fz->fz_hash[fn_hash(k, fz)];
		/**
		 * 遍历与该哈希桶相关的路由链表（fib_node结构），查找与k匹配的路由项。
		 */
		hlist_for_each_entry(f, node, head, fn_hash) {
			if (f->fn_key != k)
				continue;

			/**
			 * 一个fib_node覆盖了同一子网内的所有路由项，但这些路由项在诸如TOS等其他字段上可能不同。
			 * 现在，如果fn_hash_lookup函数找到了与搜索key k匹配的fib_node，它还需要检查每一个潜在的路由项，来查找与输入参数flp中其他搜索字段相匹配的路由。
			 * 这个详细检查是由fib_semantic_match来完成的
			 * 遍历同一个node里面的 fib_alias
			 */
			err = fib_semantic_match(&f->fn_alias,
						 flp, res,
						 fz->fz_order);
			/**
			 * fib_semantic_match也用查找结果来初始化输入参数res，如果它返回成功，fn_hash_lookup就将该结果返回给调用方。
			 */
			if (err <= 0)
				goto out;
		}
	}
	err = 1;
out:
	read_unlock(&fib_hash_lock);
	return err;
}

static int fn_hash_last_dflt=-1;

/**
 * IPV4中，确定一个缺省网关。
 *		res:		fib_lookup返回的路由查找结果。
 */
static void
fn_hash_select_default(struct fib_table *tb, const struct flowi *flp, struct fib_result *res)
{
	int order, last_idx;
	struct hlist_node *node;
	struct fib_node *f;
	struct fib_info *fi = NULL;
	struct fib_info *last_resort;
	struct fn_hash *t = (struct fn_hash*)tb->tb_data;
	struct fn_zone *fz = t->fn_zones[0];

	if (fz == NULL)
		return;

	last_idx = -1;
	last_resort = NULL;
	order = -1;

	read_lock(&fib_hash_lock);
	hlist_for_each_entry(f, node, &fz->fz_hash[0], fn_hash) {
		struct fib_alias *fa;

		list_for_each_entry(fa, &f->fn_alias, fa_list) {
			struct fib_info *next_fi = fa->fa_info;

			if (fa->fa_scope != res->scope || /* 为了被选中，缺省路由的scope必须与res->scope相同 */
			    fa->fa_type != RTN_UNICAST)
				continue;

			/**
			 * 优先级要小于或等于res->fi->fib_priority
			 */
			if (next_fi->fib_priority > res->fi->fib_priority)
				break;
			if (!next_fi->fib_nh[0].nh_gw ||
			    next_fi->fib_nh[0].nh_scope != RT_SCOPE_LINK)/* 下一跳的scope必须为RT_SCOPE_LINK */
				continue;
			fa->fa_state |= FA_S_ACCESSED;

			if (fi == NULL) {
				if (next_fi != res->fi)
					break;
			} else if (!fib_detect_death(fi, order, &last_resort,/* fib_detect_death函数将路由项中L3地址已经被解析为L2地址的下一跳（即状态为NUD_REACHABLE）给予更高的优先级。 */
						     &last_idx, &fn_hash_last_dflt)) {/* 选择出的缺省路由被保存在全局变量fn_hash_last_dflt中。 */
				if (res->fi)
					fib_info_put(res->fi);
				res->fi = fi;
				atomic_inc(&fi->fib_clntref);
				fn_hash_last_dflt = order;
				goto out;
			}
			fi = next_fi;
			order++;
		}
	}

	if (order <= 0 || fi == NULL) {
		fn_hash_last_dflt = -1;
		goto out;
	}

	if (!fib_detect_death(fi, order, &last_resort, &last_idx, &fn_hash_last_dflt)) {
		if (res->fi)
			fib_info_put(res->fi);
		res->fi = fi;
		atomic_inc(&fi->fib_clntref);
		fn_hash_last_dflt = order;
		goto out;
	}

	if (last_idx >= 0) {
		if (res->fi)
			fib_info_put(res->fi);
		res->fi = last_resort;
		if (last_resort)
			atomic_inc(&last_resort->fib_clntref);
	}
	fn_hash_last_dflt = last_idx;
out:
	read_unlock(&fib_hash_lock);
}

/* Insert node F to FZ. */
static inline void fib_insert_node(struct fn_zone *fz, struct fib_node *f)
{
	struct hlist_head *head = &fz->fz_hash[fn_hash(f->fn_key, fz)];

	hlist_add_head(&f->fn_hash, head);
}

/* Return the node in FZ matching KEY. */
static struct fib_node *fib_find_node(struct fn_zone *fz, u32 key)
{
	struct hlist_head *head = &fz->fz_hash[fn_hash(key, fz)];
	struct hlist_node *node;
	struct fib_node *f;

	hlist_for_each_entry(f, node, head, fn_hash) {
		if (f->fn_key == key)
			return f;
	}

	return NULL;
}

/**
 * 添加路由表项
 * @param tb 路由表 指向一个路由表（Forwarding Information Base table）的指针。这个表存储了路由条目，用于决定数据包的转发路径。
 * @param r 路由项数据 指向一个路由消息（route message）的指针，这个结构体包含了路由的基本信息，如目标地址、网关、子网掩码等。
 * @param rta 当内核接收到来自用户空间中一条IPROUTE2命令要求添加或删除一条路由时，内核解析请求并存储到kern_rta结构内.
 * 指向路由属性（route attributes）的指针，这个结构体通常包含了一些额外的路由信息，如路由的度量值、网络接口索引等。
 * @param
 * @param fn_hash 该结构内包含指向33个fn_zone链表的头指针，
 * @param fib_node 一条路由表项
 * @param fib_alias  到达同一目的网段但诸如TOS等参数不同的路由表项是通过fib_alias实例来区分的。
 * @param fn_zone 一个zone表示网络掩码长度相同的一组路由表项。
 * @param fib_info  该实例存储着如何处理与该路由相匹配报文的信息。
 *
 *
 *
 NLM_F_REPLACE	0x100	Override existing		        已经存在则替换
 NLM_F_EXCL	0x200	    Do not touch, if it exists	    已经存在,则不执行任何操作  不存在创建
 NLM_F_CREATE	0x400	Create, if it does not exist     不存在 创建,存在就失败
 NLM_F_APPEND	0x800	Add to end of list		        应该将新对象添加到列表的末尾，而不是尝试替换或更新现有对象。这在处理列表或集合时特别有用，

 ->在fib_table里面添加zone，在zone里面添加fib_node，在fib_node里面添加fib_info和fib_alias;
*/
static int
fn_hash_insert(struct fib_table *tb, struct rtmsg *r, struct kern_rta *rta,
	       struct nlmsghdr *n, struct netlink_skb_parms *req)
{
	struct fn_hash *table = (struct fn_hash *) tb->tb_data;
	struct fib_node *new_f, *f; // 一条路由表项
	struct fib_alias *fa, *new_fa; //目的地址一样 但是TOS等参数不一样
	struct fn_zone *fz; // 网络掩码相同的fib_node集合
	struct fib_info *fi; // 不同路由表项的共享数据
	int z = r->rtm_dst_len; // 目的地址掩码长度
	int type = r->rtm_type; // 路由项类型 对于路由表项的类型，它一定程度上决定了数据包匹配该路由表项后应该采取的动作。
	u8 tos = r->rtm_tos; // 路由项的服务质量，对应IP首部的服务字段
	u32 key;
	int err;

	if (z > 32)
		return -EINVAL;
	fz = table->fn_zones[z];
    /// 添加的是该路由区的第一条路由，先创建路由区，目的地址子网掩码长度作为第二个入参
	if (!fz && !(fz = fn_new_zone(table, z)))
		return -ENOBUFS;

    // 计算路由结点在路由区哈希表中的索引key，计算的输入就是路由结点代表的目的网络地址
	key = 0; // 该子网掩码下的ip地址 10.0.0.3/24
	if (rta->rta_dst) {// 有目标IP地址
		u32 dst;
		memcpy(&dst, rta->rta_dst, 4);
        // 路由项中，所有的目的地址都应该只有网络号，主机号都应该为0（对于主机路由项，
        // 子网掩码长度为32，没有主机号，所以下面条件也成立）
        // 和网络掩码的取反 进行& 如果不为0 就return; 就是应该只有网络号才正确
		if (dst & ~FZ_MASK(fz))
			return -EINVAL;
        //dst & FZ_MASK(fz); key 应该是=dst的 因为有前面的dst & ~FZ_MASK(fz)判断;
        // fz_key应该是获取网络掩码的
		key = fz_key(dst, fz);
	}

    // 根据路由配置信息查询或者新建fib_info对象
	if  ((fi = fib_create_info(r, rta, n, &err)) == NULL)
		return err;

// 如果zone中路由项太多了会导致查找性能降低，此时尝试扩展zone的哈希表
	if (fz->fz_nent > (fz->fz_divisor<<1) &&
	    fz->fz_divisor < FZ_MAX_DIVISOR &&
	    (z==32 || (1<<z) > fz->fz_divisor))
		fn_rehash_zone(fz);

    // 根据网络号key寻找对应的node，如果node不存在，那么alias必然也不存在，
    // 否则根据tos和优先级寻找匹配的alias
	f = fib_find_node(fz, key);

	if (!f)
		fa = NULL;
	else
        //返回第一个  fa->fa_info->fib_priority >= prio || fa->fa_tos < tos
		fa = fib_find_alias(&f->fn_alias, tos, fi->fib_priority);

	/* Now fa, if non-NULL, points to the first fib alias
	 * with the same keys [prefix,tos,priority], if such key already
	 * exists or to the node before which we will insert new one.
	 *
	 * If fa is NULL, we will need to allocate a new one and
	 * insert to the head of f.
	 *
	 * If f is NULL, no fib node matched the destination key
	 * and we need to allocate a new one of those as well.
	 */
// 如注释所述，路由项的目的地址网络号、tos、优先级三个字段决定了是否是同一个fib_alias
	if (fa && fa->fa_tos == tos &&
	    fa->fa_info->fib_priority == fi->fib_priority) {
		struct fib_alias *fa_orig;

		err = -EEXIST;
		if (n->nlmsg_flags & NLM_F_EXCL)// 有相同路由项，但是参数指定了不能替换已有项
			goto out;
// 插入的路由项和已有路由项完全相同，并且指定了替换标记，那么替换旧的路由项，完成插入过程
		if (n->nlmsg_flags & NLM_F_REPLACE) {
			struct fib_info *fi_drop;
			u8 state;
            //直接吧 旧的fib_alias数据给替换掉
			write_lock_bh(&fib_hash_lock);
			fi_drop = fa->fa_info;
			fa->fa_info = fi;
			fa->fa_type = type;
			fa->fa_scope = r->rtm_scope;
			state = fa->fa_state;
			fa->fa_state &= ~FA_S_ACCESSED;
			write_unlock_bh(&fib_hash_lock);

			fib_release_info(fi_drop);
			if (state & FA_S_ACCESSED)
				rt_cache_flush(-1); // 刷新缓存
			return 0;
		}

		/* Error if we find a perfect match which
		 * uses the same scope, type, and nexthop
		 * information.
		 */
        // 如果找到一个完全匹配的使用相同的作用域、类型和下一跳信息。
		fa_orig = fa;
		fa = list_entry(fa->fa_list.prev, struct fib_alias, fa_list);
		list_for_each_entry_continue(fa, &f->fn_alias, fa_list) {
			if (fa->fa_tos != tos) // 路由的服务类型（TOS）比特位字段。
				break;
			if (fa->fa_info->fib_priority != fi->fib_priority) // 路由项共享数据优先级
				break;
			if (fa->fa_type == type && // 路由类型。它间接定义了当路由查找匹配时应采取的动作。
			    fa->fa_scope == r->rtm_scope && // 路由的scope
			    fa->fa_info == fi) // 共享数据用同一个
				goto out;
		}
        // fa现在是第一个不符合条件的fib_alias 如果没有标识 NLM_F_APPEND,则将其赋值为之前找的第一个的fib_alias
        // NLM_F_APPEND是一个与网络管理消息（netlink消息）相关的标志，它指示如果消息指定的项已存在，则不应替换现有项，而是应该在其后追加。
		if (!(n->nlmsg_flags & NLM_F_APPEND))
			fa = fa_orig;
	}

	err = -ENOENT;
    // 对象不存在，则应该创建它。如果对象已经存在，并且没有设置NLM_F_REPLACE标志，则操作可能会失败或忽略
    // 走到这里 就肯定是要创建新的 fib_alias;不需要创建的话在 list_for_each_entry_continue(fa, &f->fn_alias, fa_list) 这里已经找到合法的并且返回了
	if (!(n->nlmsg_flags&NLM_F_CREATE))
		goto out;

	err = -ENOBUFS;
	new_fa = kmem_cache_alloc(fn_alias_kmem, SLAB_KERNEL);
	if (new_fa == NULL)
		goto out;

	new_f = NULL;
	if (!f) {
        // 路由节点也不存在，新建路由节点
		new_f = kmem_cache_alloc(fn_hash_kmem, SLAB_KERNEL);
		if (new_f == NULL)
			goto out_free_new_fa;

		INIT_HLIST_NODE(&new_f->fn_hash);
		INIT_LIST_HEAD(&new_f->fn_alias);
		new_f->fn_key = key;
		f = new_f;
	}
    // 为路由别名赋值，第一条路由会直接使用路由结点中内嵌的路由别名fn_embedded_alias，
    // 后续其它路由项会分配新的路由别名
	new_fa->fa_info = fi;
	new_fa->fa_tos = tos;
	new_fa->fa_type = type;
	new_fa->fa_scope = r->rtm_scope;
	new_fa->fa_state = 0;

	/*
	 * Insert new entry to the list.
	 */

	write_lock_bh(&fib_hash_lock);
	if (new_f)    // 将新建的路由结点插入路由区中 插入到 fn_zone
		fib_insert_node(fz, new_f);
    // 将新的路由别名插入路由结点的链表中 有fa就连接在fa前面,没有fa就直接再f的前面
	list_add_tail(&new_fa->fa_list,
		 (fa ? &fa->fa_list : &f->fn_alias));
	write_unlock_bh(&fib_hash_lock);

	if (new_f) // 累加路由区中的路由项计数器
		fz->fz_nent++;
	rt_cache_flush(-1);// 刷新路由缓存

	rtmsg_fib(RTM_NEWROUTE, key, new_fa, z, tb->tb_id, n, req);
	return 0;

out_free_new_fa:
	kmem_cache_free(fn_alias_kmem, new_fa);
out:
	fib_release_info(fi);
	return err;
}


/**
 * 删除路由表项
 */
static int
fn_hash_delete(struct fib_table *tb, struct rtmsg *r, struct kern_rta *rta,
	       struct nlmsghdr *n, struct netlink_skb_parms *req)
{
	struct fn_hash *table = (struct fn_hash*)tb->tb_data;
	struct fib_node *f;
	struct fib_alias *fa, *fa_to_delete;
	int z = r->rtm_dst_len;
	struct fn_zone *fz;
	u32 key;
	u8 tos = r->rtm_tos;

	if (z > 32)
		return -EINVAL;
	if ((fz  = table->fn_zones[z]) == NULL)
		return -ESRCH;

	/**
	 * 构造搜索key
	 */
	key = 0;
	if (rta->rta_dst) {
		u32 dst;
		memcpy(&dst, rta->rta_dst, 4);
		if (dst & ~FZ_MASK(fz))
			return -EINVAL;
		key = fz_key(dst, fz);
	}

	/**
	 * 查找待删除的表项是否还存在。
	 */
	f = fib_find_node(fz, key);

	if (!f)
		fa = NULL;
	else
		fa = fib_find_alias(&f->fn_alias, tos, 0);
	if (!fa)
		return -ESRCH;

	/**
	 * 当查找到fib_alias结构时，就删除它
	 */
	fa_to_delete = NULL;
	fa = list_entry(fa->fa_list.prev, struct fib_alias, fa_list);
	list_for_each_entry_continue(fa, &f->fn_alias, fa_list) {
		struct fib_info *fi = fa->fa_info;

		if (fa->fa_tos != tos)
			break;

		if ((!r->rtm_type ||
		     fa->fa_type == r->rtm_type) &&
		    (r->rtm_scope == RT_SCOPE_NOWHERE ||
		     fa->fa_scope == r->rtm_scope) &&
		    (!r->rtm_protocol ||
		     fi->fib_protocol == r->rtm_protocol) &&
		    fib_nh_match(r, n, rta, fi) == 0) {
			fa_to_delete = fa;
			break;
		}
	}

	if (fa_to_delete) {
		int kill_fn;

		fa = fa_to_delete;
		/**
		 * 通过Netlink广播通知感兴趣的子系统
		 */
		rtmsg_fib(RTM_DELROUTE, key, fa, z, tb->tb_id, n, req);

		kill_fn = 0;
		write_lock_bh(&fib_hash_lock);
		list_del(&fa->fa_list);
        // fn_alias 为空的话 就吧 fib_node也删除
		if (list_empty(&f->fn_alias)) {
			hlist_del(&f->fn_hash);
			kill_fn = 1;
		}
		write_unlock_bh(&fib_hash_lock);

		/**
		 * 如果该路由表项已经被使用（即设置了FA_S_ACCESSED标志）则flush路由缓存表。
		 */
		if (fa->fa_state & FA_S_ACCESSED)
			rt_cache_flush(-1);
		fn_free_alias(fa);
		if (kill_fn) {
			fn_free_node(f);
			fz->fz_nent--;
		}

		return 0;
	}
	return -ESRCH;
}

// 该函数用于将某个路由表中所有设置了无效标记的路由项清除。
static int fn_flush_list(struct fn_zone *fz, int idx)
{
	struct hlist_head *head = &fz->fz_hash[idx];
	struct hlist_node *node, *n;
	struct fib_node *f;
	int found = 0;
    //遍历路由区的指定冲突链，该冲突链上是一个个的fib_node对象    fib_node：内核路由项中每一个唯一的目的网络对应一个fib_node实例
	hlist_for_each_entry_safe(f, node, n, head, fn_hash) {
        // 到达同一目的网段但诸如TOS等参数不同的路由表项是通过fib_alias实例来区分的。
		struct fib_alias *fa, *fa_node;
        //kiff_f用于标记是否需要清楚fib_node，当该对象下所有的fib_alias对象都清除了，那么该对象也就没有存在的必要了
		int kill_f;

		kill_f = 0;
        ////对于每个fib_node对象，遍历其fib_alias对象列表
		list_for_each_entry_safe(fa, fa_node, &f->fn_alias, fa_list) {
			struct fib_info *fi = fa->fa_info;
            //fib_info对象设置了无效标记，意味着对应的fib_alias也无效了
			if (fi && (fi->fib_flags&RTNH_F_DEAD)) {
				write_lock_bh(&fib_hash_lock);
                //将fib_alias对象从fib_node中删除
				list_del(&fa->fa_list);
                //删除后，如果fib_node的fib_alias链表变为空，那么就可以将fib_node也移除了，并且设置kill_f标记
				if (list_empty(&f->fn_alias)) {
					hlist_del(&f->fn_hash);
					kill_f = 1;
				}
				write_unlock_bh(&fib_hash_lock);
                //释放fib_alias对象内存
				fn_free_alias(fa);
				found++;
			}
		}
        //释放fib_node对象内存
		if (kill_f) {
			fn_free_node(f);
			fz->fz_nent--;
		}
	}
	return found;
}

static int fn_hash_flush(struct fib_table *tb)
{
	struct fn_hash *table = (struct fn_hash *) tb->tb_data;
	struct fn_zone *fz;
	int found = 0;

	for (fz = table->fn_zone_list; fz; fz = fz->fz_next) {
		int i;

        // 对于每个路由区，调用fn_flush_list()刷新
		for (i = fz->fz_divisor - 1; i >= 0; i--)
			found += fn_flush_list(fz, i);
	}
	return found;
}


static inline int
fn_hash_dump_bucket(struct sk_buff *skb, struct netlink_callback *cb,
		     struct fib_table *tb,
		     struct fn_zone *fz,
		     struct hlist_head *head)
{
	struct hlist_node *node;
	struct fib_node *f;
	int i, s_i;

	s_i = cb->args[3];
	i = 0;
	hlist_for_each_entry(f, node, head, fn_hash) {
		struct fib_alias *fa;

		list_for_each_entry(fa, &f->fn_alias, fa_list) {
			if (i < s_i)
				goto next;

			if (fib_dump_info(skb, NETLINK_CB(cb->skb).pid,
					  cb->nlh->nlmsg_seq,
					  RTM_NEWROUTE,
					  tb->tb_id,
					  fa->fa_type,
					  fa->fa_scope,
					  &f->fn_key,
					  fz->fz_order,
					  fa->fa_tos,
					  fa->fa_info) < 0) {
				cb->args[3] = i;
				return -1;
			}
		next:
			i++;
		}
	}
	cb->args[3] = i;
	return skb->len;
}

static inline int
fn_hash_dump_zone(struct sk_buff *skb, struct netlink_callback *cb,
		   struct fib_table *tb,
		   struct fn_zone *fz)
{
	int h, s_h;

	s_h = cb->args[2];
	for (h=0; h < fz->fz_divisor; h++) {
		if (h < s_h) continue;
		if (h > s_h)
			memset(&cb->args[3], 0,
			       sizeof(cb->args) - 3*sizeof(cb->args[0]));
		if (fz->fz_hash == NULL ||
		    hlist_empty(&fz->fz_hash[h]))
			continue;
		if (fn_hash_dump_bucket(skb, cb, tb, fz, &fz->fz_hash[h])<0) {
			cb->args[2] = h;
			return -1;
		}
	}
	cb->args[2] = h;
	return skb->len;
}

static int fn_hash_dump(struct fib_table *tb, struct sk_buff *skb, struct netlink_callback *cb)
{
	int m, s_m;
	struct fn_zone *fz;
	struct fn_hash *table = (struct fn_hash*)tb->tb_data;

	s_m = cb->args[1];
	read_lock(&fib_hash_lock);
	for (fz = table->fn_zone_list, m=0; fz; fz = fz->fz_next, m++) {
		if (m < s_m) continue;
		if (m > s_m)
			memset(&cb->args[2], 0,
			       sizeof(cb->args) - 2*sizeof(cb->args[0]));
		if (fn_hash_dump_zone(skb, cb, tb, fz) < 0) {
			cb->args[1] = m;
			read_unlock(&fib_hash_lock);
			return -1;
		}
	}
	read_unlock(&fib_hash_lock);
	cb->args[1] = m;
	return skb->len;
}

/**
 * 路由表初始化过程
 */
#ifdef CONFIG_IP_MULTIPLE_TABLES
struct fib_table * fib_hash_init(int id)
#else
/**
 * 路由表初始化。被IP路由子系统的ip_fib)init调用。
 * 在配置策略路由的情况下，可以在任意时刻创建一个新路由表。所以fib_hash_init不带有__init宏。
 */
struct fib_table * __init fib_hash_init(int id)
#endif
{
	struct fib_table *tb;

	/**
	 * 创建用于分配fib_node数据结构的内存池fn_hash_kmem。
	 */
	if (fn_hash_kmem == NULL)
		fn_hash_kmem = kmem_cache_create("ip_fib_hash",
						 sizeof(struct fib_node),
						 0, SLAB_HWCACHE_ALIGN,
						 NULL, NULL);

	if (fn_alias_kmem == NULL)
		fn_alias_kmem = kmem_cache_create("ip_fib_alias",
						  sizeof(struct fib_alias),
						  0, SLAB_HWCACHE_ALIGN,
						  NULL, NULL);

	tb = kmalloc(sizeof(struct fib_table) + sizeof(struct fn_hash),
		     GFP_KERNEL);
	if (tb == NULL)
		return NULL;

	/**
	 * 分配并初始fib_table，并设置33个路由表为空。
	 */
	tb->tb_id = id;
	tb->tb_lookup = fn_hash_lookup;
	tb->tb_insert = fn_hash_insert;
	tb->tb_delete = fn_hash_delete;
	tb->tb_flush = fn_hash_flush;
	tb->tb_select_default = fn_hash_select_default;
	tb->tb_dump = fn_hash_dump;
	memset(tb->tb_data, 0, sizeof(struct fn_hash));
	return tb;
}

/* ------------------------------------------------------------------------ */
#ifdef CONFIG_PROC_FS

/**
 * 当遍历组成一张路由表的数据结构实例时存储的上下文信息，在处理/proc接口的代码中使用该数据结构。
 */
struct fib_iter_state {
	struct fn_zone	*zone;
	int		bucket;
	struct hlist_head *hash_head;
	struct fib_node *fn;
	struct fib_alias *fa;
};

static struct fib_alias *fib_get_first(struct seq_file *seq)
{
	struct fib_iter_state *iter = seq->private;
	struct fn_hash *table = (struct fn_hash *) ip_fib_main_table->tb_data;

	iter->bucket    = 0;
	iter->hash_head = NULL;
	iter->fn        = NULL;
	iter->fa        = NULL;

	for (iter->zone = table->fn_zone_list; iter->zone;
	     iter->zone = iter->zone->fz_next) {
		int maxslot;

		if (!iter->zone->fz_nent)
			continue;

		iter->hash_head = iter->zone->fz_hash;
		maxslot = iter->zone->fz_divisor;

		for (iter->bucket = 0; iter->bucket < maxslot;
		     ++iter->bucket, ++iter->hash_head) {
			struct hlist_node *node;
			struct fib_node *fn;

			hlist_for_each_entry(fn,node,iter->hash_head,fn_hash) {
				struct fib_alias *fa;

				list_for_each_entry(fa,&fn->fn_alias,fa_list) {
					iter->fn = fn;
					iter->fa = fa;
					goto out;
				}
			}
		}
	}
out:
	return iter->fa;
}

static struct fib_alias *fib_get_next(struct seq_file *seq)
{
	struct fib_iter_state *iter = seq->private;
	struct fib_node *fn;
	struct fib_alias *fa;

	/* Advance FA, if any. */
	fn = iter->fn;
	fa = iter->fa;
	if (fa) {
		BUG_ON(!fn);
		list_for_each_entry_continue(fa, &fn->fn_alias, fa_list) {
			iter->fa = fa;
			goto out;
		}
	}

	fa = iter->fa = NULL;

	/* Advance FN. */
	if (fn) {
		struct hlist_node *node = &fn->fn_hash;
		hlist_for_each_entry_continue(fn, node, fn_hash) {
			iter->fn = fn;

			list_for_each_entry(fa, &fn->fn_alias, fa_list) {
				iter->fa = fa;
				goto out;
			}
		}
	}

	fn = iter->fn = NULL;

	/* Advance hash chain. */
	if (!iter->zone)
		goto out;

	for (;;) {
		struct hlist_node *node;
		int maxslot;

		maxslot = iter->zone->fz_divisor;

		while (++iter->bucket < maxslot) {
			iter->hash_head++;

			hlist_for_each_entry(fn, node, iter->hash_head, fn_hash) {
				list_for_each_entry(fa, &fn->fn_alias, fa_list) {
					iter->fn = fn;
					iter->fa = fa;
					goto out;
				}
			}
		}

		iter->zone = iter->zone->fz_next;

		if (!iter->zone)
			goto out;
		
		iter->bucket = 0;
		iter->hash_head = iter->zone->fz_hash;

		hlist_for_each_entry(fn, node, iter->hash_head, fn_hash) {
			list_for_each_entry(fa, &fn->fn_alias, fa_list) {
				iter->fn = fn;
				iter->fa = fa;
				goto out;
			}
		}
	}
out:
	return fa;
}

static void *fib_seq_start(struct seq_file *seq, loff_t *pos)
{
	void *v = NULL;

	read_lock(&fib_hash_lock);
	if (ip_fib_main_table)
		v = *pos ? fib_get_next(seq) : SEQ_START_TOKEN;
	return v;
}

static void *fib_seq_next(struct seq_file *seq, void *v, loff_t *pos)
{
	++*pos;
	return v == SEQ_START_TOKEN ? fib_get_first(seq) : fib_get_next(seq);
}

static void fib_seq_stop(struct seq_file *seq, void *v)
{
	read_unlock(&fib_hash_lock);
}

static unsigned fib_flag_trans(int type, u32 mask, struct fib_info *fi)
{
	static unsigned type2flags[RTN_MAX + 1] = {
		[7] = RTF_REJECT, [8] = RTF_REJECT,
	};
	unsigned flags = type2flags[type];

	if (fi && fi->fib_nh->nh_gw)
		flags |= RTF_GATEWAY;
	if (mask == 0xFFFFFFFF)
		flags |= RTF_HOST;
	flags |= RTF_UP;
	return flags;
}

/* 
 *	This outputs /proc/net/route.
 *
 *	It always works in backward compatibility mode.
 *	The format of the file is not supposed to be changed.
 */
static int fib_seq_show(struct seq_file *seq, void *v)
{
	struct fib_iter_state *iter;
	char bf[128];
	u32 prefix, mask;
	unsigned flags;
	struct fib_node *f;
	struct fib_alias *fa;
	struct fib_info *fi;

	if (v == SEQ_START_TOKEN) {
		seq_printf(seq, "%-127s\n", "Iface\tDestination\tGateway "
			   "\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU"
			   "\tWindow\tIRTT");
		goto out;
	}

	iter	= seq->private;
	f	= iter->fn;
	fa	= iter->fa;
	fi	= fa->fa_info;
	prefix	= f->fn_key;
	mask	= FZ_MASK(iter->zone);
	flags	= fib_flag_trans(fa->fa_type, mask, fi);
	if (fi)
		snprintf(bf, sizeof(bf),
			 "%s\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t%d\t%u\t%u",
			 fi->fib_dev ? fi->fib_dev->name : "*", prefix,
			 fi->fib_nh->nh_gw, flags, 0, 0, fi->fib_priority,
			 mask, (fi->fib_advmss ? fi->fib_advmss + 40 : 0),
			 fi->fib_window,
			 fi->fib_rtt >> 3);
	else
		snprintf(bf, sizeof(bf),
			 "*\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t%d\t%u\t%u",
			 prefix, 0, flags, 0, 0, 0, mask, 0, 0, 0);
	seq_printf(seq, "%-127s\n", bf);
out:
	return 0;
}

static struct seq_operations fib_seq_ops = {
	.start  = fib_seq_start,
	.next   = fib_seq_next,
	.stop   = fib_seq_stop,
	.show   = fib_seq_show,
};

static int fib_seq_open(struct inode *inode, struct file *file)
{
	struct seq_file *seq;
	int rc = -ENOMEM;
	struct fib_iter_state *s = kmalloc(sizeof(*s), GFP_KERNEL);
       
	if (!s)
		goto out;

	rc = seq_open(file, &fib_seq_ops);
	if (rc)
		goto out_kfree;

	seq	     = file->private_data;
	seq->private = s;
	memset(s, 0, sizeof(*s));
out:
	return rc;
out_kfree:
	kfree(s);
	goto out;
}

static struct file_operations fib_seq_fops = {
	.owner		= THIS_MODULE,
	.open           = fib_seq_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.release	= seq_release_private,
};

int __init fib_proc_init(void)
{
	if (!proc_net_fops_create("route", S_IRUGO, &fib_seq_fops))
		return -ENOMEM;
	return 0;
}

void __init fib_proc_exit(void)
{
	proc_net_remove("route");
}
#endif /* CONFIG_PROC_FS */
