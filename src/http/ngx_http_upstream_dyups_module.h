
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */

/*
 * Dynamic upstream interface, modeled after the Tengine dyups module.
 *
 * The module maintains a per-process table of dynamic upstreams
 * (ngx_http_dyups_main_conf_t.dy_upstreams).  Runtime updates are
 * accepted either through the RESTful interface (dyups_interface) or
 * from the embedded Lua runtime, see ngx_http_dyups_lua.h.
 *
 * Updates are distributed between workers through a shared memory
 * message queue which every worker polls on a timer, so the dyups
 * table itself needs no cross-process lock.
 *
 * NOTE: proxy_pass must reference the upstream through a variable
 * (proxy_pass http://$backend;) so that ngx_http_upstream_init_request()
 * looks the name up in ngx_http_upstream_main_conf_t.upstreams on every
 * request and picks up the swapped srv_conf.
 */


#ifndef _NGX_HTTP_UPSTREAM_DYUPS_MODULE_H_INCLUDED_
#define _NGX_HTTP_UPSTREAM_DYUPS_MODULE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


extern ngx_module_t  ngx_http_dyups_module;


/*
 * Create the upstream "name" when it does not exist or replace its
 * servers otherwise.  "buf" contains the server directives text, e.g.
 * "server 127.0.0.1:8000 weight=1;".  Returns an HTTP status code and
 * sets "rv" to a result message.
 */
ngx_int_t ngx_dyups_update_upstream(ngx_str_t *name, ngx_buf_t *buf,
    ngx_str_t *rv);

/*
 * Remove the dynamic upstream "name".  Returns an HTTP status code and
 * sets "rv" to a result message.
 */
ngx_int_t ngx_dyups_delete_upstream(ngx_str_t *name, ngx_str_t *rv);


#endif /* _NGX_HTTP_UPSTREAM_DYUPS_MODULE_H_INCLUDED_ */
