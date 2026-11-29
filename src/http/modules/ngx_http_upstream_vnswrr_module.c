
/*
 * Copyright (C) nginx1161 contributors
 *
 * vnswrr: Virtual Node Smooth Weighted Round-Robin
 *
 * 设计说明
 * --------
 * 本模块移植 Tengine 的 VNSWRR（虚拟节点平滑加权轮询）算法，思路类比
 * "北京小汽车摇号"：把每台后端的权重展开成若干个**虚拟节点**，所有虚拟
 * 节点首尾相接组成一个环，请求到达时沿着环上的游标依次取下一个虚拟节点，
 * 再映射回真实后端。
 *
 * 关键性质：
 *
 *   1. 环的长度 = total_weight / gcd(所有权重)。这正好是平滑加权轮询
 *      (SWRR) 的最小完整周期，用最大公约数归约后节点数可以大幅压缩
 *      （例如 weight=100/200 只需 3 个虚拟节点，而不是 300 个）。
 *
 *   2. 环上虚拟节点的排列次序由 SWRR 生成，因此走完一整圈的比例严格等于
 *      配置的权重比例，且选点是 O(1)（不像标准 RR 每次都要遍历所有 peer
 *      做全量累加）。
 *
 *   3. 环是**分批增量构建**的（每批 max_init 个），新虚拟节点总是追加到
 *      环尾，已经生效的轮询次序保持不变。这样权重比例是"渐进式"逼近目标
 *      值的，不会像 SWRR 那样在权重变化后瞬间跳变 —— 这是 VNSWRR 相对
 *      SWRR 的核心差异，同时也把大权重场景下的建环开销从配置期摊到了
 *      运行期。
 *
 * 与本仓库既有设施的对接：
 *
 *   - 请求级数据把 ngx_http_upstream_rr_peer_data_t 放在首位，从而可以直接
 *     复用 ngx_http_upstream_init_round_robin_peer()（tried 位图、tries、
 *     free 回调、SSL 会话回调）与 ngx_http_upstream_free_round_robin_peer()。
 *   - 虚拟节点环在**运行期**构建，并用 peers->config 代数（zone 模式）以及
 *     number/total_weight 做失效检测，因此 zone / resolve / dyups 动态改动
 *     upstream 后环会自动重建，不会持有悬垂的 peer 指针。
 *   - 主动健康检查（ngx_http_upstream_check_module）通过
 *     peers->check_index + 虚拟节点记录的 rindex 查询。
 *   - 单节点 upstream、空 upstream（dyups 占位）以及环构建失败等场景，一律
 *     委托给 ngx_http_upstream_get_round_robin_peer()，行为与标准轮询一致。
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_upstream_check_module.h>


/* last_number 的哨兵值：表示全局游标尚未确定（worker 首个请求时随机选起点） */
#define NGX_HTTP_VNSWRR_UNSET       ((ngx_uint_t) -1)


/*
 * 环上的一个虚拟节点。
 * rindex 是它所指向的真实后端在 peers 链表中的序号，
 * 用于 tried 位图定位以及主动健康检查的下标查询。
 */
typedef struct {
    ngx_http_upstream_rr_peer_t        *vpeer;
    ngx_uint_t                          rindex;
} ngx_http_upstream_vnswrr_vpeer_t;


typedef struct ngx_http_upstream_vnswrr_srv_conf_s
    ngx_http_upstream_vnswrr_srv_conf_t;

/*
 * upstream（server 组）级的环状态。主组与备份组各持有一份，
 * 通过 next 串联。注意：这些状态是 **worker 私有** 的（位于 cf->pool，
 * fork 之后写时复制），每个 worker 独立维护自己的环与游标；
 * 由于环的生成是完全确定性的，各 worker 的分配比例仍然一致。
 */
struct ngx_http_upstream_vnswrr_srv_conf_s {

    /* ---- 虚拟节点环 ---- */
    ngx_http_upstream_vnswrr_vpeer_t   *vpeers;    /* 环数组，ngx_alloc 分配 */
    ngx_uint_t                          vtotal;    /* 环完整长度 total/gcd   */
    ngx_uint_t                          vnumber;   /* 已构建的虚拟节点数     */
    ngx_uint_t                          max_init;  /* 每批最多构建多少个     */

    /*
     * 建环专用的 SWRR 私有累加器（长度 = number）。
     * 刻意不复用 peer->current_weight：一来 zone 模式下那是共享内存、
     * 多 worker 并发建环会互相踩；二来运行期的失败惩罚会改动
     * effective_weight，导致环的比例失真。用私有累加器 + 静态 weight，
     * 环的生成结果只取决于配置，完全确定。
     */
    ngx_int_t                          *accum;
    ngx_uint_t                          number;    /* accum 长度 = 真实节点数 */

    /* ---- 全局轮询游标 ---- */
    ngx_uint_t                          last_number;

    /* ---- 环失效检测 ---- */
    ngx_http_upstream_rr_peers_t       *built_peers;   /* 建环时的 peers 结构体 */
    ngx_uint_t                          built_number;  /* 建环时的 peers->number */
    ngx_uint_t                          built_weight;  /* 建环时的 total_weight  */
#if (NGX_HTTP_UPSTREAM_ZONE)
    ngx_uint_t                          config;        /* 建环时的配置代数       */
#endif

    ngx_http_upstream_vnswrr_srv_conf_t  *next;        /* 备份组的环状态 */
};


/* 请求级数据：round robin 数据必须放在首位 */
typedef struct {
    ngx_http_upstream_rr_peer_data_t      rrp;
    ngx_http_upstream_vnswrr_srv_conf_t  *uvnscf;
} ngx_http_upstream_vnswrr_peer_data_t;


static ngx_int_t ngx_http_upstream_init_vnswrr(ngx_conf_t *cf,
    ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_upstream_init_vnswrr_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_upstream_get_vnswrr_peer(ngx_peer_connection_t *pc,
    void *data);
static ngx_http_upstream_rr_peer_t *ngx_http_upstream_get_vnswrr(
    ngx_http_upstream_vnswrr_peer_data_t *vnsp);

static ngx_int_t ngx_http_upstream_vnswrr_update(
    ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers, ngx_log_t *log);
static void ngx_http_upstream_vnswrr_extend(
    ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers);
static ngx_http_upstream_rr_peer_t *ngx_http_upstream_vnswrr_next(
    ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers, ngx_uint_t *rindex);
static void ngx_http_upstream_vnswrr_reset(
    ngx_http_upstream_vnswrr_srv_conf_t *uvnscf);
static ngx_uint_t ngx_http_upstream_vnswrr_gcd(ngx_uint_t a, ngx_uint_t b);

static void *ngx_http_upstream_vnswrr_create_conf(ngx_conf_t *cf);
static char *ngx_http_upstream_vnswrr(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


static ngx_command_t  ngx_http_upstream_vnswrr_commands[] = {

    { ngx_string("vnswrr"),
      NGX_HTTP_UPS_CONF|NGX_CONF_NOARGS,
      ngx_http_upstream_vnswrr,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_upstream_vnswrr_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_upstream_vnswrr_create_conf,  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_upstream_vnswrr_module = {
    NGX_MODULE_V1,
    &ngx_http_upstream_vnswrr_module_ctx,  /* module context */
    ngx_http_upstream_vnswrr_commands,     /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


/*
 * 配置期入口：在标准轮询初始化完成后接管 us->peer.init。
 *
 * 这里刻意**不**构建虚拟节点环：zone 模式下 ngx_http_upstream_init_zone()
 * 会在配置解析结束后把 us->peer.data 替换成共享内存里的 peers 副本，
 * 配置期缓存下来的 peer 指针届时会全部失效。环统一推迟到运行期构建。
 */
static ngx_int_t
ngx_http_upstream_init_vnswrr(ngx_conf_t *cf, ngx_http_upstream_srv_conf_t *us)
{
    ngx_http_upstream_rr_peers_t         *peers, *backup;
    ngx_http_upstream_vnswrr_srv_conf_t  *uvnscf, *ubvnscf;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, cf->log, 0, "init vnswrr");

    /* peers 链表、备份组、主动健康检查注册等全部由标准轮询完成 */

    if (ngx_http_upstream_init_round_robin(cf, us) != NGX_OK) {
        return NGX_ERROR;
    }

    uvnscf = ngx_http_conf_upstream_srv_conf(us,
                                             ngx_http_upstream_vnswrr_module);
    if (uvnscf == NULL) {
        return NGX_ERROR;
    }

    ngx_http_upstream_vnswrr_reset(uvnscf);

    us->peer.init = ngx_http_upstream_init_vnswrr_peer;

    /* 为备份组准备一份独立的环状态；没有备份组时 next 保持 NULL，
       届时失败转移会自动委托给标准轮询处理 */

    peers = us->peer.data;
    backup = peers ? peers->next : NULL;

    if (backup) {
        ubvnscf = ngx_pcalloc(cf->pool,
                              sizeof(ngx_http_upstream_vnswrr_srv_conf_t));
        if (ubvnscf == NULL) {
            return NGX_ERROR;
        }

        ngx_http_upstream_vnswrr_reset(ubvnscf);

        uvnscf->next = ubvnscf;
    }

    return NGX_OK;
}


/*
 * 请求级初始化：复用 round robin 的初始化逻辑（tried 位图、tries、
 * free 回调、SSL 会话回调），只把 get 替换成 vnswrr 的实现。
 */
static ngx_int_t
ngx_http_upstream_init_vnswrr_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_http_upstream_vnswrr_srv_conf_t   *uvnscf;
    ngx_http_upstream_vnswrr_peer_data_t  *vnsp;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "init vnswrr peer");

    uvnscf = ngx_http_conf_upstream_srv_conf(us,
                                             ngx_http_upstream_vnswrr_module);

    vnsp = ngx_palloc(r->pool, sizeof(ngx_http_upstream_vnswrr_peer_data_t));
    if (vnsp == NULL) {
        return NGX_ERROR;
    }

    /*
     * 先把 peer.data 指向内嵌的 rrp，init_round_robin_peer 发现它非 NULL
     * 就会直接复用这块内存，而不会另外分配一个 rr_peer_data_t。
     * 由于 rrp 是结构体首成员，(void *) vnsp == &vnsp->rrp，
     * 因此 RR 的 free / SSL 回调可以直接作用于 vnsp。
     */
    r->upstream->peer.data = &vnsp->rrp;

    if (ngx_http_upstream_init_round_robin_peer(r, us) != NGX_OK) {
        return NGX_ERROR;
    }

    r->upstream->peer.get = ngx_http_upstream_get_vnswrr_peer;

    vnsp->uvnscf = uvnscf;

    return NGX_OK;
}


static ngx_int_t
ngx_http_upstream_get_vnswrr_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_upstream_vnswrr_peer_data_t  *vnsp = data;

    ngx_int_t                          rc;
    ngx_uint_t                         i, n;
    ngx_http_upstream_rr_peer_t       *peer;
    ngx_http_upstream_rr_peers_t      *peers;
    ngx_http_upstream_rr_peer_data_t  *rrp;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "get vnswrr peer, try: %ui", pc->tries);

    rrp = &vnsp->rrp;
    peers = rrp->peers;

    /*
     * 单节点 upstream 没有加权轮转的意义；uvnscf 为 NULL 说明已经切换到
     * 一个没有环状态的组（例如备份组未分配）。两种情况都直接委托给标准
     * 轮询，语义完全一致。
     */
    if (peers->single || vnsp->uvnscf == NULL) {
        return ngx_http_upstream_get_round_robin_peer(pc, rrp);
    }

    pc->cached = 0;
    pc->connection = NULL;

    /* 选择过程会改动 peer->conns / refs / tried，需要写锁 */
    ngx_http_upstream_rr_peers_wlock(peers);

#if (NGX_HTTP_UPSTREAM_ZONE)
    if (peers->config && rrp->config != *peers->config) {
        goto busy;
    }
#endif

    /*
     * upstream 可能已被 zone resolve / dyups 改动，peers 链表里的节点
     * 也可能被替换。环里缓存的是 peer 指针，必须在这里做失效检测并按需
     * 重建，否则会用到已经释放的节点。
     */
    if (ngx_http_upstream_vnswrr_update(vnsp->uvnscf, peers, pc->log)
        != NGX_OK)
    {
        ngx_http_upstream_rr_peers_unlock(peers);
        return ngx_http_upstream_get_round_robin_peer(pc, rrp);
    }

    peer = ngx_http_upstream_get_vnswrr(vnsp);

    if (peer == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                       "get vnswrr peer, no peer found");
        goto failed;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "get vnswrr peer, current: %p, ring cursor: %ui",
                   peer, vnsp->uvnscf->last_number);

    pc->sockaddr = peer->sockaddr;
    pc->socklen = peer->socklen;
    pc->name = &peer->name;

#if (NGX_HTTP_UPSTREAM_SID)
    pc->sid = &peer->sid;
#endif

    peer->conns++;

    ngx_http_upstream_rr_peers_unlock(peers);

    return NGX_OK;

failed:

    if (peers->next) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0, "backup servers");

        rrp->peers = peers->next;

        /* 同步切换到备份组的环状态；备份组没有环时置 NULL，
           递归调用会自动委托给标准轮询 */
        vnsp->uvnscf = vnsp->uvnscf->next;

        /* 换组之后，之前"已尝试过"的记录不能再沿用 */
        n = (rrp->peers->number + (8 * sizeof(uintptr_t) - 1))
                / (8 * sizeof(uintptr_t));

        for (i = 0; i < n; i++) {
            rrp->tried[i] = 0;
        }

        ngx_http_upstream_rr_peers_unlock(peers);

        rc = ngx_http_upstream_get_vnswrr_peer(pc, vnsp);

        if (rc != NGX_BUSY) {
            return rc;
        }

        ngx_http_upstream_rr_peers_wlock(peers);
    }

#if (NGX_HTTP_UPSTREAM_ZONE)
busy:
#endif

    ngx_http_upstream_rr_peers_unlock(peers);

    pc->name = peers->name;

    return NGX_BUSY;
}


/*
 * VNSWRR 核心：沿一致性环取下一个可用的虚拟节点，映射回真实后端。
 * 返回 NULL 表示整圈都没有可用节点（全部 down / 已试过 / 连接数打满）。
 *
 * 调用前必须持有 peers 的写锁。
 */
static ngx_http_upstream_rr_peer_t *
ngx_http_upstream_get_vnswrr(ngx_http_upstream_vnswrr_peer_data_t *vnsp)
{
    time_t                                  now;
    uintptr_t                               m;
    ngx_uint_t                              i, n, begin, vtotal;
    ngx_http_upstream_rr_peer_t            *peer, *best;
    ngx_http_upstream_rr_peers_t           *peers;
    ngx_http_upstream_rr_peer_data_t       *rrp;
    ngx_http_upstream_vnswrr_vpeer_t       *vp;
    ngx_http_upstream_vnswrr_srv_conf_t    *uvnscf;

    rrp = &vnsp->rrp;
    peers = rrp->peers;
    uvnscf = vnsp->uvnscf;

    /* 环不可用（空 upstream、内存分配失败），交由调用方退回标准轮询 */
    if (uvnscf->vpeers == NULL || uvnscf->vnumber == 0) {
        return NULL;
    }

    now = ngx_time();

    best = NULL;
    n = 0;
    m = 0;

    /*
     * 1) 本 worker 首次选点：在已构建好的虚拟节点里随机挑一个起点。
     *    这样多个 worker 不会都从环上同一位置开始，避免短时间内的倾斜。
     */
    if (uvnscf->last_number == NGX_HTTP_VNSWRR_UNSET) {
        uvnscf->last_number = ngx_random() % uvnscf->vnumber;
    }

    /*
     * 2) 游标即将越过已构建区域的末尾：按 max_init 向后追加一批虚拟节点。
     *    新节点总是追加在环尾，已生效的轮询次序完全不变，因此权重比例是
     *    逐步逼近目标值的，不会出现 SWRR 那种权重一变比例就瞬间跳变的现象。
     */
    if (uvnscf->vnumber < uvnscf->vtotal
        && uvnscf->last_number + 1 == uvnscf->vnumber)
    {
        ngx_http_upstream_vnswrr_extend(uvnscf, peers);
    }

    /*
     * 3) 本次扫描固定使用当前的环长度。
     *    扩容只允许发生在这一步之前，扫描过程中取模基数不再变化，
     *    保证恰好遍历一整圈，不会漏扫也不会重扫。
     */
    vtotal = uvnscf->vnumber;
    begin = (uvnscf->last_number + 1) % vtotal;

    i = begin;

    for ( ;; ) {

        vp = &uvnscf->vpeers[i];
        peer = vp->vpeer;

        /* tried 位图按**真实后端**的序号标记，同一台后端的多个虚拟节点
           会共享同一个 bit，因此一次请求内不会重复选中同一台后端 */
        n = vp->rindex / (8 * sizeof(uintptr_t));
        m = (uintptr_t) 1 << vp->rindex % (8 * sizeof(uintptr_t));

        if (rrp->tried[n] & m) {
            goto next;
        }

        /* 配置里显式 down */
        if (peer->down) {
            goto next;
        }

        /* 主动健康检查模块判定为 down */
        if (ngx_http_upstream_check_peer_down(peers->check_index, vp->rindex)) {
            goto next;
        }

        /* 被动健康检查：fail_timeout 窗口内失败次数达到 max_fails */
        if (peer->max_fails
            && peer->fails >= peer->max_fails
            && now - peer->checked <= peer->fail_timeout)
        {
            goto next;
        }

        /* 并发连接数打满 */
        if (peer->max_conns && peer->conns >= peer->max_conns) {
            goto next;
        }

        best = peer;
        break;

    next:

        i = (i + 1) % vtotal;

        if (i == begin) {
            break;
        }
    }

    if (best == NULL) {
        return NULL;
    }

    /*
     * 4) 推进全局游标。下一次请求会从环上的下一个虚拟节点继续，
     *    这就是 vnswrr 跨请求维持权重比例的方式。
     */
    uvnscf->last_number = i;

    rrp->current = best;

    /* zone 模式下必须持有引用计数，与 free_round_robin_peer 里的 unref 配对，
       否则 resolve 线程可能在请求仍在使用时释放掉该 peer */
    ngx_http_upstream_rr_peer_ref(peers, best);

    rrp->tried[n] |= m;

    if (now - best->checked > best->fail_timeout) {
        best->checked = now;
    }

    return best;
}


/*
 * 环的失效检测与重建。
 *
 * 快路径只做三次 O(1) 比较（peers 结构体指针、节点数、总权重，zone 模式下
 * 再加一次配置代数），因此每次选点都要调用它也不会拖慢热路径 ——
 * vnswrr 相对标准轮询的 O(1) 选点优势得以保留。
 *
 * 触发重建（慢路径）的条件：
 *   - 环还没建过（worker 首个请求）；
 *   - peers 结构体被整体换掉（dyups 替换 upstream、zone 初始化时的
 *     共享内存副本），此时环里缓存的 peer 指针已全部悬垂；
 *   - 节点数或总权重变了（resolve 增删地址）；
 *   - zone 模式下的配置代数 *peers->config 变了（共享内存里的 peer
 *     节点被替换）。
 *
 * 返回 NGX_OK 表示环可用（包括"空 upstream 刻意不建环"这种情况，
 * 此时 vpeers 为 NULL，调用方会退回标准轮询）；NGX_ERROR 表示内存不足。
 */
static ngx_int_t
ngx_http_upstream_vnswrr_update(ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers, ngx_log_t *log)
{
    ngx_uint_t                     n, total, g;
    ngx_http_upstream_rr_peer_t   *peer;

    /* ---- 快路径：环仍然有效，直接复用 ---- */

    if (uvnscf->vpeers != NULL
        && uvnscf->built_peers == peers
        && uvnscf->built_number == peers->number
        && uvnscf->built_weight == peers->total_weight
#if (NGX_HTTP_UPSTREAM_ZONE)
        && (peers->config == NULL || uvnscf->config == *peers->config)
#endif
       )
    {
        return NGX_OK;
    }

    /*
     * 空 upstream（dyups 允许创建只有占位而没有 server 的组）：不建环，
     * 运行时委托给标准轮询，由它返回干净的 502/NGX_BUSY，
     * 同时也避免了对 number 取模时的除零。
     */
    if (peers->number == 0) {
        if (uvnscf->vpeers) {
            ngx_http_upstream_vnswrr_reset(uvnscf);
        }

        uvnscf->built_peers = peers;
        return NGX_OK;
    }

    /* ---- 慢路径：统计当前 peers 链表并重建 ---- */

    n = 0;
    total = 0;
    g = 0;

    for (peer = peers->peer; peer; peer = peer->next) {
        n++;
        total += peer->weight;
        g = ngx_http_upstream_vnswrr_gcd(g, peer->weight);
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, log, 0,
                   "vnswrr: rebuilding ring for upstream \"%V\","
                   " peers:%ui total_weight:%ui",
                   peers->name, n, total);

    ngx_http_upstream_vnswrr_reset(uvnscf);

    if (n == 0 || total == 0 || g == 0) {
        /* 防御分支：权重全为 0 等异常情况，同样退回标准轮询 */
        uvnscf->built_peers = peers;
        return NGX_OK;
    }

    /* 环的完整长度就是 SWRR 的最小周期 total_weight / gcd */
    uvnscf->vtotal = total / g;

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, log, 0,
                   "vnswrr: ring length %ui (gcd %ui), batch size %ui",
                   uvnscf->vtotal, g, n);

    uvnscf->vpeers = ngx_alloc(sizeof(ngx_http_upstream_vnswrr_vpeer_t)
                               * uvnscf->vtotal, log);
    if (uvnscf->vpeers == NULL) {
        return NGX_ERROR;
    }

    uvnscf->accum = ngx_alloc(sizeof(ngx_int_t) * n, log);
    if (uvnscf->accum == NULL) {
        ngx_free(uvnscf->vpeers);
        uvnscf->vpeers = NULL;
        return NGX_ERROR;
    }

    ngx_memzero(uvnscf->accum, sizeof(ngx_int_t) * n);

    uvnscf->number = n;
    uvnscf->built_peers = peers;
    uvnscf->built_number = n;
    uvnscf->built_weight = total;

    /*
     * 每批最多构建 n 个虚拟节点（n = 真实后端数）。
     * 权重很大时 vtotal 可能达到成千上万，分批可以把建环开销摊到运行期，
     * 同时让分配比例渐进式逼近目标权重。
     */
    uvnscf->max_init = n;

#if (NGX_HTTP_UPSTREAM_ZONE)
    uvnscf->config = peers->config ? *peers->config : 0;
#endif

    /* 立刻构建第一批，保证 vnumber >= 1，后续可以直接对 vnumber 取模 */
    ngx_http_upstream_vnswrr_extend(uvnscf, peers);

    return NGX_OK;
}


/*
 * 向环尾追加一批虚拟节点，最多 max_init 个。
 * 追加位置永远是 [vnumber, vnumber + batch)，已有序次不受影响。
 */
static void
ngx_http_upstream_vnswrr_extend(ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers)
{
    ngx_uint_t                     i, batch, rindex;
    ngx_http_upstream_rr_peer_t   *peer;

    if (uvnscf->vpeers == NULL || uvnscf->vnumber >= uvnscf->vtotal) {
        return;
    }

    batch = uvnscf->vtotal - uvnscf->vnumber;

    if (batch > uvnscf->max_init) {
        batch = uvnscf->max_init;
    }

    for (i = 0; i < batch; i++) {

        peer = ngx_http_upstream_vnswrr_next(uvnscf, peers, &rindex);

        if (peer == NULL) {
            /* 正常情况下不会发生：peers 链表非空时 SWRR 必然能选出节点 */
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "vnswrr: failed to pick a peer while building the "
                          "ring of upstream \"%V\", ring truncated at %ui "
                          "of %ui virtual nodes",
                          peers->name, uvnscf->vnumber, uvnscf->vtotal);
            return;
        }

        uvnscf->vpeers[uvnscf->vnumber].vpeer = peer;
        uvnscf->vpeers[uvnscf->vnumber].rindex = rindex;

        uvnscf->vnumber++;
    }
}


/*
 * 平滑加权轮询(SWRR)的单步推进，用于生成虚拟节点序列。
 *
 * 与标准 RR 的 ngx_http_upstream_get_peer() 算法完全一致，但有三点区别：
 *   1. 累加器是 uvnscf->accum（worker 私有），不碰 peer->current_weight，
 *      因此 zone 模式下不会和其他 worker 抢共享内存里的状态；
 *   2. 只用静态的 peer->weight，不用会被失败惩罚衰减的 effective_weight，
 *      保证环的比例严格由配置决定；
 *   3. 不做 tried / down / max_conns 过滤 —— 环描述的是"理想分配次序"，
 *      可用性过滤留到取节点的时候做，这样摘除一台后端不会打乱环本身。
 *
 * 由于累加器从全 0 开始、恰好生成 total/gcd 个节点，走完整整一圈后
 * 累加器会自然回到全 0，与 SWRR 的周期性一致。
 */
static ngx_http_upstream_rr_peer_t *
ngx_http_upstream_vnswrr_next(ngx_http_upstream_vnswrr_srv_conf_t *uvnscf,
    ngx_http_upstream_rr_peers_t *peers, ngx_uint_t *rindex)
{
    ngx_int_t                      total;
    ngx_uint_t                     i, p;
    ngx_http_upstream_rr_peer_t   *peer, *best;

    best = NULL;
    total = 0;
    p = 0;

    for (peer = peers->peer, i = 0; peer; peer = peer->next, i++) {

        if (i >= uvnscf->number) {
            /* 防御：链表比建环时更长（正常不会发生），避免 accum 越界 */
            break;
        }

        uvnscf->accum[i] += peer->weight;
        total += peer->weight;

        if (best == NULL || uvnscf->accum[i] > uvnscf->accum[p]) {
            best = peer;
            p = i;
        }
    }

    if (best == NULL) {
        return NULL;
    }

    uvnscf->accum[p] -= total;

    *rindex = p;

    return best;
}


/* 释放环相关内存并把状态复位到"未构建" */
static void
ngx_http_upstream_vnswrr_reset(ngx_http_upstream_vnswrr_srv_conf_t *uvnscf)
{
    if (uvnscf->vpeers) {
        ngx_free(uvnscf->vpeers);
        uvnscf->vpeers = NULL;
    }

    if (uvnscf->accum) {
        ngx_free(uvnscf->accum);
        uvnscf->accum = NULL;
    }

    uvnscf->vtotal = 0;
    uvnscf->vnumber = 0;
    uvnscf->number = 0;
    uvnscf->max_init = 0;

    uvnscf->built_peers = NULL;
    uvnscf->built_number = 0;
    uvnscf->built_weight = 0;

    /* 游标必须复位：环内容变了，旧位置已经没有意义 */
    uvnscf->last_number = NGX_HTTP_VNSWRR_UNSET;

#if (NGX_HTTP_UPSTREAM_ZONE)
    uvnscf->config = 0;
#endif
}


/* 求最大公约数，gcd(0, x) == x，便于在遍历中累加 */
static ngx_uint_t
ngx_http_upstream_vnswrr_gcd(ngx_uint_t a, ngx_uint_t b)
{
    ngx_uint_t  t;

    while (b) {
        t = a % b;
        a = b;
        b = t;
    }

    return a;
}


static void *
ngx_http_upstream_vnswrr_create_conf(ngx_conf_t *cf)
{
    ngx_http_upstream_vnswrr_srv_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_upstream_vnswrr_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     conf->vpeers = NULL;
     *     conf->vtotal = 0;
     *     conf->vnumber = 0;
     *     conf->next = NULL;
     */

    conf->last_number = NGX_HTTP_VNSWRR_UNSET;

    return conf;
}


static char *
ngx_http_upstream_vnswrr(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_upstream_srv_conf_t  *uscf;

    uscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_upstream_module);

    if (uscf->peer.init_upstream) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "load balancing method redefined");
    }

    uscf->peer.init_upstream = ngx_http_upstream_init_vnswrr;

    uscf->flags = NGX_HTTP_UPSTREAM_CREATE
                 |NGX_HTTP_UPSTREAM_MODIFY
                 |NGX_HTTP_UPSTREAM_WEIGHT
                 |NGX_HTTP_UPSTREAM_MAX_CONNS
                 |NGX_HTTP_UPSTREAM_MAX_FAILS
                 |NGX_HTTP_UPSTREAM_FAIL_TIMEOUT
                 |NGX_HTTP_UPSTREAM_DOWN
                 |NGX_HTTP_UPSTREAM_BACKUP;

    return NGX_CONF_OK;
}
