
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * Internal timer monitor (Tengine style "debug_timer" module).
 *
 * Every nginx timer is a ngx_rbtree_node_t embedded in an ngx_event_t
 * (ev->timer); the timers live in ngx_event_timer_rbtree keyed by the
 * expiration time.  The "debug_timer" location traverses that rbtree
 * in-order (read only, safe inside the single threaded event loop),
 * collects the nodes into an array and renders each one, e.g.:
 *
 *     pid:12345
 *     timers: 3
 *     index:0 node:00000000006A2F30 timer:-12ms event:00000000006A2EE8 \
 *     data:00000000006A2EE8 handler:0000000000446A6A action:0000000000446A6A
 *     ...
 *
 * "timer" is the time left before the expiration (negative if the timer
 * is overdue), "handler/action" are the event callback pointers.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_event.h>
#include <ngx_event_timer.h>


static char *ngx_http_debug_timer(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_debug_timer_handler(ngx_http_request_t *r);
static void ngx_http_debug_timer_traversal(ngx_array_t *array,
    ngx_rbtree_node_t *root);
static ngx_int_t ngx_http_debug_timer_buf(ngx_pool_t *pool, ngx_buf_t *b);


static ngx_command_t  ngx_http_debug_timer_commands[] = {

    { ngx_string("debug_timer"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_debug_timer,
      0,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_debug_timer_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_debug_timer_module = {
    NGX_MODULE_V1,
    &ngx_http_debug_timer_module_ctx,      /* module context */
    ngx_http_debug_timer_commands,         /* module directives */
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
ngx_http_debug_timer(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_debug_timer_handler;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_debug_timer_handler(ngx_http_request_t *r)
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

    if (ngx_http_debug_timer_buf(r->pool, b) == NGX_ERROR) {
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


/*
 * in-order traversal of the timer rbtree; every node (except the sentinel)
 * is pushed into the array.  The array holds pointers to the newly
 * inserted elements.  Read only traversal, safe inside the event loop.
 */

static void
ngx_http_debug_timer_traversal(ngx_array_t *array, ngx_rbtree_node_t *root)
{
    ngx_rbtree_node_t **node;

    /* the sentinel represents an empty subtree and must be skipped */

    if (array == NULL || root == NULL
        || root == ngx_event_timer_rbtree.sentinel)
    {
        return;
    }

    /* step 1: the left subtree */

    ngx_http_debug_timer_traversal(array, root->left);

    /* step 2: the node itself */

    node = ngx_array_push(array);
    if (node == NULL) {
        return;
    }

    *node = root;

    /* step 3: the right subtree */

    ngx_http_debug_timer_traversal(array, root->right);
}


#define NGX_DEBUG_TIMER_PID_SIZE     (NGX_TIME_T_LEN + sizeof("pid:\n") - 1)
#define NGX_DEBUG_TIMER_PID_FORMAT   "pid:%P\n"

#define NGX_DEBUG_TIMER_NUM_SIZE     (NGX_INT_T_LEN + sizeof("timers:\n") - 1)
#define NGX_DEBUG_TIMER_NUM_FORMAT   "timers:%ui\n"

#define NGX_DEBUG_TIMER_ENTRY_SIZE   256

#define NGX_DEBUG_TIMER_ENTRY_FORMAT                                          \
        "index:%ui node:%p timer:%Mms event:%p data:%p handler:%p action:%p\n"


static ngx_int_t
ngx_http_debug_timer_buf(ngx_pool_t *pool, ngx_buf_t *b)
{
    u_char              *p;
    size_t               size;
    ngx_uint_t           i;
    ngx_array_t          nodes;
    ngx_event_t         *ev;
    ngx_msec_int_t       timer;
    ngx_rbtree_node_t  **node_pp;
    ngx_rbtree_node_t   *node;

    /* collect the timer nodes with an in-order traversal */

    if (ngx_array_init(&nodes, pool, 64, sizeof(ngx_rbtree_node_t *))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_http_debug_timer_traversal(&nodes, ngx_event_timer_rbtree.root);

    /* pid line + timer count line + one line per timer node */

    size = NGX_DEBUG_TIMER_PID_SIZE + NGX_DEBUG_TIMER_NUM_SIZE
           + nodes.nelts * NGX_DEBUG_TIMER_ENTRY_SIZE;

    p = ngx_palloc(pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    b->pos = p;

    p = ngx_sprintf(p, NGX_DEBUG_TIMER_PID_FORMAT, ngx_pid);
    p = ngx_sprintf(p, NGX_DEBUG_TIMER_NUM_FORMAT, nodes.nelts);

    node_pp = nodes.elts;

    /* walk the in-order list and render every timer node */

    for (i = 0; i < nodes.nelts; i++) {
        node = node_pp[i];

        /* the timer node is embedded in the event, recover the event */

        ev = (ngx_event_t *) ((u_char *) node - offsetof(ngx_event_t, timer));

        /* time left until the expiration (negative when overdue) */

        timer = (ngx_msec_int_t) (node->key - ngx_current_msec);

        p = ngx_snprintf(p, NGX_DEBUG_TIMER_ENTRY_SIZE,
                         NGX_DEBUG_TIMER_ENTRY_FORMAT,
                         i, node, timer, ev, ev->data, ev->handler,
                         ev->handler);
    }

    b->last = p;
    b->memory = 1;
    b->last_buf = 1;

    return NGX_OK;
}
