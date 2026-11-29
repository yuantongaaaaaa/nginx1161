
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * Per-process request statistics (Tengine style "reqstat" module).
 *
 * "reqstat" (server or location level) turns the accounting on: an
 * REWRITE phase handler creates a per-request node in a global rbtree
 * (keyed by a per-process sequence number), the request body filter and
 * the body filter accumulate the traffic sizes into the node, and a LOG
 * phase handler removes the node and folds its counters into a global
 * summary (total requests, per-status distribution, response time,
 * request/response traffic, upstream traffic).
 *
 * The module is registered in the HTTP_FILTER section of auto/modules
 * (right after ngx_http_headers_filter_module) so that its
 * postconfiguration runs after the write/header filter chain has been
 * mounted: the body filter then sits between the copy filter and the
 * headers filter,
 *     copy -> reqstat -> headers -> ... -> write,
 * and sees every response body chunk instead of being lost behind the
 * write filter (which terminates the chain and never calls next).
 * (This nginx version has a single NGX_HTTP_MODULE type for all http
 * modules; the auto/modules section only controls the array order.)
 *
 * The "reqstat_output" location renders the summary as plain text:
 *
 *     pid:12345
 *     total requests: 10
 *     active requests: 1
 *     status 200: 10
 *     total RT: 12 ms avg RT: 1 ms max RT: 3 ms min RT: 0 ms
 *     request body bytes: 1200
 *     response body bytes: 6120
 *     upstream bytes received: 6120
 *     upstream bytes sent: 1200
 *
 * Everything is per worker process; no cross-process aggregation is done.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#define NGX_HTTP_REQSTAT_STATUS_MAX   512


typedef struct {
    ngx_flag_t          enabled;
} ngx_http_reqstat_loc_conf_t;


typedef struct {
    ngx_rbtree_node_t   node;
    ngx_msec_t          start;
    off_t               req_len;
    off_t               resp_len;
} ngx_http_reqstat_rbnode_t;


typedef struct {
    ngx_uint_t          requests;
    ngx_uint_t          active;
    ngx_uint_t          statuses[NGX_HTTP_REQSTAT_STATUS_MAX];
    ngx_msec_t          total_rt;
    ngx_msec_t          max_rt;
    ngx_msec_t          min_rt;
    off_t               req_bytes;
    off_t               resp_bytes;
    off_t               upstream_received;
    off_t               upstream_sent;
} ngx_http_reqstat_stats_t;


static ngx_rbtree_t       ngx_http_reqstat_rbtree;
static ngx_rbtree_node_t  ngx_http_reqstat_sentinel;
static ngx_uint_t         ngx_http_reqstat_seq;

static ngx_http_reqstat_stats_t  ngx_http_reqstat_stats;


/*
 * ngx_current_msec is based on the monotonic clock (see ngx_monotonic_time
 * in ngx_times.c) while r->start_sec/start_msec are wall clock based;
 * return the monotonic milliseconds the same way ngx_time_update() does
 */

static ngx_msec_t
ngx_http_reqstat_monotonic_msec(void)
{
#if (NGX_HAVE_CLOCK_MONOTONIC)
    struct timespec  ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        return 0;
    }

    return (ngx_msec_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

#else
    ngx_time_t  *tp;

    tp = ngx_timeofday();

    return (ngx_msec_t) tp->sec * 1000 + tp->msec;

#endif
}


static ngx_http_output_body_filter_pt    ngx_http_next_body_filter;
static ngx_http_request_body_filter_pt   ngx_http_next_request_body_filter;


static char *ngx_http_reqstat(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_reqstat_output(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);

static void *ngx_http_reqstat_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_reqstat_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);

static ngx_int_t ngx_http_reqstat_init(ngx_conf_t *cf);

static void ngx_http_reqstat_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel);

static ngx_int_t ngx_http_reqstat_init_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_reqstat_log_handler(ngx_http_request_t *r);
static void ngx_http_reqstat_count(ngx_http_reqstat_rbnode_t *rbnode,
    ngx_http_request_t *r);

static ngx_int_t ngx_http_reqstat_body_filter(ngx_http_request_t *r,
    ngx_chain_t *in);
static ngx_int_t ngx_http_reqstat_request_body_filter(ngx_http_request_t *r,
    ngx_chain_t *in);
static off_t ngx_http_reqstat_chain_size(ngx_chain_t *in);

static ngx_int_t ngx_http_reqstat_output_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_reqstat_output_buf(ngx_pool_t *pool, ngx_buf_t *b);


static ngx_command_t  ngx_http_reqstat_commands[] = {

    { ngx_string("reqstat"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_reqstat,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("reqstat_output"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_reqstat_output,
      0,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_reqstat_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_reqstat_init,                 /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_reqstat_create_loc_conf,      /* create location configuration */
    ngx_http_reqstat_merge_loc_conf        /* merge location configuration */
};


ngx_module_t  ngx_http_reqstat_module = {
    NGX_MODULE_V1,
    &ngx_http_reqstat_module_ctx,          /* module context */
    ngx_http_reqstat_commands,             /* module directives */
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


static char *
ngx_http_reqstat(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    /* NGX_HTTP_LOC_CONF_OFFSET: in a server{} block this lands in the
     * server level loc_conf and is inherited by every location through
     * the merge chain, exactly like client_max_body_size does */

    ((ngx_http_reqstat_loc_conf_t *) conf)->enabled = 1;

    return NGX_CONF_OK;
}


static char *
ngx_http_reqstat_output(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_reqstat_output_handler;

    return NGX_CONF_OK;
}


static void *
ngx_http_reqstat_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_reqstat_loc_conf_t  *rlcf;

    rlcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_reqstat_loc_conf_t));
    if (rlcf == NULL) {
        return NULL;
    }

    rlcf->enabled = NGX_CONF_UNSET;

    return rlcf;
}


static char *
ngx_http_reqstat_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_reqstat_loc_conf_t  *prev = parent;
    ngx_http_reqstat_loc_conf_t  *conf = child;

    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_reqstat_init(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_handler_pt        *h;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /* create the per-request store node in the REWRITE phase */

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_REWRITE_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_reqstat_init_handler;

    /* fold the node into the global summary in the LOG phase */

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_reqstat_log_handler;

    /* account the traffic sizes in the filter chains */

    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_reqstat_body_filter;

    ngx_http_next_request_body_filter = ngx_http_top_request_body_filter;
    ngx_http_top_request_body_filter = ngx_http_reqstat_request_body_filter;

    /* the per-process rbtree of active requests */

    ngx_rbtree_init(&ngx_http_reqstat_rbtree, &ngx_http_reqstat_sentinel,
                    ngx_http_reqstat_rbtree_insert_value);

    ngx_memzero(&ngx_http_reqstat_stats, sizeof(ngx_http_reqstat_stats_t));

    return NGX_OK;
}


static void
ngx_http_reqstat_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t  **p;

    for ( ;; ) {

        p = (node->key < temp->key) ? &temp->left : &temp->right;

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


/* the REWRITE phase handler: prepare the per-request store node */

static ngx_int_t
ngx_http_reqstat_init_handler(ngx_http_request_t *r)
{
    ngx_http_reqstat_loc_conf_t  *rlcf;
    ngx_http_reqstat_rbnode_t    *rbnode;

    rlcf = ngx_http_get_module_loc_conf(r, ngx_http_reqstat_module);

    if (!rlcf->enabled) {
        return NGX_DECLINED;
    }

    /* the rewrite phase may be re-entered on internal redirects */

    if (ngx_http_get_module_ctx(r, ngx_http_reqstat_module) != NULL) {
        return NGX_DECLINED;
    }

    rbnode = ngx_alloc(sizeof(ngx_http_reqstat_rbnode_t), r->connection->log);
    if (rbnode == NULL) {
        return NGX_DECLINED;
    }

    rbnode->node.key = ngx_http_reqstat_seq++;
    rbnode->start = ngx_http_reqstat_monotonic_msec();
    rbnode->req_len = 0;
    rbnode->resp_len = 0;

    ngx_rbtree_insert(&ngx_http_reqstat_rbtree, &rbnode->node);

    ngx_http_reqstat_stats.active++;

    ngx_http_set_ctx(r, rbnode, ngx_http_reqstat_module);

    return NGX_DECLINED;
}


/* the LOG phase handler: fold the node into the global summary */

static ngx_int_t
ngx_http_reqstat_log_handler(ngx_http_request_t *r)
{
    ngx_http_reqstat_rbnode_t  *rbnode;

    rbnode = ngx_http_get_module_ctx(r, ngx_http_reqstat_module);

    if (rbnode == NULL) {
        /* the request never entered the REWRITE phase (e.g. rejected
         * earlier by limit_req), nothing to account */
        return NGX_OK;
    }

    ngx_http_set_ctx(r, NULL, ngx_http_reqstat_module);

    ngx_rbtree_delete(&ngx_http_reqstat_rbtree, &rbnode->node);

    ngx_http_reqstat_stats.active--;

    ngx_http_reqstat_count(rbnode, r);

    ngx_free(rbnode);

    return NGX_OK;
}


static void
ngx_http_reqstat_count(ngx_http_reqstat_rbnode_t *rbnode, ngx_http_request_t *r)
{
    ngx_msec_t   rt;
    ngx_uint_t   status;

    ngx_http_reqstat_stats.requests++;

    if (ngx_current_msec >= rbnode->start) {
        rt = ngx_current_msec - rbnode->start;

    } else {
        /* the monotonic clock went backwards, account zero */
        rt = 0;
    }

    ngx_http_reqstat_stats.total_rt += rt;

    if (rt > ngx_http_reqstat_stats.max_rt) {
        ngx_http_reqstat_stats.max_rt = rt;
    }

    if (ngx_http_reqstat_stats.min_rt == 0 || rt < ngx_http_reqstat_stats.min_rt) {
        ngx_http_reqstat_stats.min_rt = rt;
    }

    status = (ngx_uint_t) r->headers_out.status;

    if (status < NGX_HTTP_REQSTAT_STATUS_MAX) {
        ngx_http_reqstat_stats.statuses[status]++;
    }

    ngx_http_reqstat_stats.req_bytes += rbnode->req_len;
    ngx_http_reqstat_stats.resp_bytes += rbnode->resp_len;

    if (r->upstream && r->upstream->state) {
        ngx_http_reqstat_stats.upstream_received
            += r->upstream->state->bytes_received;
        ngx_http_reqstat_stats.upstream_sent
            += r->upstream->state->bytes_sent;
    }
}


/* the body filter: account the response bytes sent to the client */

static ngx_int_t
ngx_http_reqstat_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_http_reqstat_rbnode_t  *rbnode;

    rbnode = ngx_http_get_module_ctx(r, ngx_http_reqstat_module);

    if (rbnode != NULL && in != NULL) {
        rbnode->resp_len += ngx_http_reqstat_chain_size(in);
    }

    return ngx_http_next_body_filter(r, in);
}


/* the request body filter: account the request body received
 * from the client */

static ngx_int_t
ngx_http_reqstat_request_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_http_reqstat_rbnode_t  *rbnode;

    rbnode = ngx_http_get_module_ctx(r, ngx_http_reqstat_module);

    if (rbnode != NULL && in != NULL) {
        rbnode->req_len += ngx_http_reqstat_chain_size(in);
    }

    return ngx_http_next_request_body_filter(r, in);
}


static off_t
ngx_http_reqstat_chain_size(ngx_chain_t *in)
{
    off_t  size;

    size = 0;

    for ( /* void */ ; in; in = in->next) {
        size += ngx_buf_size(in->buf);
    }

    return size;
}


static ngx_int_t
ngx_http_reqstat_output_handler(ngx_http_request_t *r)
{
    ngx_int_t    rc;
    ngx_buf_t   *b;
    ngx_chain_t  out;

    /* only GET is allowed */

    if (r->method != NGX_HTTP_GET) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    /* discard the request body so that keepalive is not affected */

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    b = ngx_palloc(r->pool, sizeof(ngx_buf_t));
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ngx_http_reqstat_output_buf(r->pool, b) == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


#define NGX_HTTP_REQSTAT_PID_SIZE       (NGX_TIME_T_LEN + sizeof("pid:\n") - 1)
#define NGX_HTTP_REQSTAT_PID_FORMAT     "pid:%P\n"

#define NGX_HTTP_REQSTAT_LINE_SIZE      96

#define NGX_HTTP_REQSTAT_TOTAL_FORMAT   "total requests: %ui\n"
#define NGX_HTTP_REQSTAT_ACTIVE_FORMAT  "active requests: %ui\n"
#define NGX_HTTP_REQSTAT_STATUS_FORMAT  "status %ui: %ui\n"
#define NGX_HTTP_REQSTAT_RT_FORMAT      "total RT: %M ms avg RT: %M ms "      \
                                        "max RT: %M ms min RT: %M ms\n"
#define NGX_HTTP_REQSTAT_REQ_FORMAT     "request body bytes: %O\n"
#define NGX_HTTP_REQSTAT_RESP_FORMAT    "response body bytes: %O\n"
#define NGX_HTTP_REQSTAT_UPRECV_FORMAT  "upstream bytes received: %O\n"
#define NGX_HTTP_REQSTAT_UPSENT_FORMAT  "upstream bytes sent: %O\n"


static ngx_int_t
ngx_http_reqstat_output_buf(ngx_pool_t *pool, ngx_buf_t *b)
{
    u_char      *p;
    size_t       size;
    ngx_msec_t   avg_rt, min_rt;
    ngx_uint_t   i;

    /* pid line + per-status lines + the fixed summary lines */

    size = NGX_HTTP_REQSTAT_PID_SIZE
           + NGX_HTTP_REQSTAT_STATUS_MAX * NGX_HTTP_REQSTAT_LINE_SIZE
           + 8 * NGX_HTTP_REQSTAT_LINE_SIZE;

    p = ngx_palloc(pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    b->pos = p;

    p = ngx_sprintf(p, NGX_HTTP_REQSTAT_PID_FORMAT, ngx_pid);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_TOTAL_FORMAT,
                     ngx_http_reqstat_stats.requests);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_ACTIVE_FORMAT,
                     ngx_http_reqstat_stats.active);

    for (i = 0; i < NGX_HTTP_REQSTAT_STATUS_MAX; i++) {

        if (ngx_http_reqstat_stats.statuses[i] == 0) {
            continue;
        }

        p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                         NGX_HTTP_REQSTAT_STATUS_FORMAT,
                         i, ngx_http_reqstat_stats.statuses[i]);
    }

    avg_rt = ngx_http_reqstat_stats.requests
             ? ngx_http_reqstat_stats.total_rt / ngx_http_reqstat_stats.requests
             : 0;

    min_rt = ngx_http_reqstat_stats.requests
             ? ngx_http_reqstat_stats.min_rt : 0;

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_RT_FORMAT,
                     ngx_http_reqstat_stats.total_rt,
                     avg_rt,
                     ngx_http_reqstat_stats.max_rt,
                     min_rt);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_REQ_FORMAT,
                     ngx_http_reqstat_stats.req_bytes);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_RESP_FORMAT,
                     ngx_http_reqstat_stats.resp_bytes);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_UPRECV_FORMAT,
                     ngx_http_reqstat_stats.upstream_received);

    p = ngx_snprintf(p, NGX_HTTP_REQSTAT_LINE_SIZE,
                     NGX_HTTP_REQSTAT_UPSENT_FORMAT,
                     ngx_http_reqstat_stats.upstream_sent);

    b->last = p;
    b->memory = 1;
    b->last_buf = 1;

    return NGX_OK;
}
