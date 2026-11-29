
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * Shared memory slab monitoring (Tengine style "slab_stat" module).
 *
 * The "slab_stat" location walks ngx_cycle->shared_memory and renders
 * the usage of every ngx_slab_pool_t as plain text.  The slab pool is
 * locked while the counters are collected, so the output is a consistent
 * snapshot, e.g.:
 *
 *     pid:12345
 *     name: check_zone size: 1048576 used: 4096 free: 1044480
 *     name: dyups_zone size: 2097152 used: 8192 free: 2088960
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_slab.h>


static char *ngx_http_slab_stat(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_slab_stat_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_slab_stat_buf(ngx_pool_t *pool, ngx_buf_t *b);


static ngx_command_t  ngx_http_slab_stat_commands[] = {

    { ngx_string("slab_stat"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_slab_stat,
      0,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_slab_stat_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_slab_stat_module = {
    NGX_MODULE_V1,
    &ngx_http_slab_stat_module_ctx,        /* module context */
    ngx_http_slab_stat_commands,           /* module directives */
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
ngx_http_slab_stat(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_slab_stat_handler;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_slab_stat_handler(ngx_http_request_t *r)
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

    if (ngx_http_slab_stat_buf(r->pool, b) == NGX_ERROR) {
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


#define NGX_SLAB_STAT_PID_SIZE     (NGX_TIME_T_LEN + sizeof("pid:\n") - 1)
#define NGX_SLAB_STAT_PID_FORMAT   "pid:%P\n"

#define NGX_SLAB_STAT_ENTRY_SIZE   (128                                       \
                                    + sizeof("name:  size:  used:  free: \n") - 1)
#define NGX_SLAB_STAT_ENTRY_FORMAT                                            \
        "name:%V size:%12z used:%12z free:%12z pages:%12ui pfree:%12ui\n"


static ngx_int_t
ngx_http_slab_stat_buf(ngx_pool_t *pool, ngx_buf_t *b)
{
    u_char          *p;
    size_t           size, used, free, pages;
    ngx_uint_t       i, n, nzones;
    ngx_list_part_t  part;
    ngx_shm_zone_t  *zone;
    ngx_slab_pool_t *sp;

    nzones = 0;

    /* copy the head of the shared memory list (ngx_cycle is volatile) */

    part = ngx_cycle->shared_memory.part;
    zone = part.elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part.nelts) {
            if (part.next == NULL) {
                break;
            }

            part = *part.next;
            zone = part.elts;
            i = 0;
        }

        if (zone[i].shm.addr) {
            nzones++;
        }
    }

    size = NGX_SLAB_STAT_PID_SIZE + nzones * NGX_SLAB_STAT_ENTRY_SIZE;

    p = ngx_palloc(pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    b->pos = p;

    p = ngx_sprintf(p, NGX_SLAB_STAT_PID_FORMAT, ngx_pid);

    part = ngx_cycle->shared_memory.part;
    zone = part.elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part.nelts) {
            if (part.next == NULL) {
                break;
            }

            part = *part.next;
            zone = part.elts;
            i = 0;
        }

        if (zone[i].shm.addr == NULL) {
            continue;
        }

        sp = (ngx_slab_pool_t *) zone[i].shm.addr;

        /* lock the slab pool while the counters are collected */

        ngx_shmtx_lock(&sp->mutex);

        used = 0;
        pages = 0;

        /* sum the used pages over every slab size class */

        for (n = 0; n < (ngx_uint_t) (ngx_pagesize_shift - sp->min_shift);
             n++)
        {
            pages += sp->stats[n].total;
            used += sp->stats[n].used
                    * ((size_t) 1 << (n + sp->min_shift));
        }

        free = zone[i].shm.size > used ? zone[i].shm.size - used : 0;

        ngx_shmtx_unlock(&sp->mutex);

        p = ngx_snprintf(p, NGX_SLAB_STAT_ENTRY_SIZE, NGX_SLAB_STAT_ENTRY_FORMAT,
                         &zone[i].shm.name,
                         zone[i].shm.size,
                         used,
                         free,
                         pages,
                         sp->pfree);
    }

    b->last = p;
    b->memory = 1;
    b->last_buf = 1;

    return NGX_OK;
}
