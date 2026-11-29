
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */

/*
 * Embedded Lua runtime for the dyups module.
 *
 * Unlike the OpenResty model, no external Lua host is required: the
 * module creates its own lua_State per worker (linked against the
 * system liblua), registers the "ngx.dyups" table whose update/delete
 * methods are C functions calling ngx_dyups_update_upstream() and
 * ngx_dyups_delete_upstream() directly, and loads the script named by
 * the "dyups_lua_script" directive.
 *
 * The script must define a global function apply(); the module calls
 * it periodically (dyups_lua_interval, 1 second by default) from an
 * nginx timer inside the worker event loop.  The script can call
 * ngx.dyups.update("backend", "server 10.0.0.1:8000;") and
 * ngx.dyups.delete("backend") which update the dyups table right away.
 */


#ifndef _NGX_HTTP_DYUPS_LUA_H_INCLUDED_
#define _NGX_HTTP_DYUPS_LUA_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#if (NGX_DYUPS_LUA)

/*
 * Validate the configured Lua script (compile only, the chunk is not
 * run in the master).  Called from ngx_http_dyups_init() once the
 * dynamic upstream table is ready.
 */
ngx_int_t ngx_http_dyups_lua_preload(ngx_conf_t *cf, ngx_str_t *script);

/*
 * Create the per-worker lua_State, register the ngx.dyups table, run
 * the script chunk and start the apply() timer.
 */
ngx_int_t ngx_http_dyups_lua_init_process(ngx_cycle_t *cycle,
    ngx_str_t *script, ngx_msec_t interval);

/* Release the per-worker lua_State; worker exit hook. */
void ngx_http_dyups_lua_exit_process(ngx_cycle_t *cycle);

#else /* NGX_DYUPS_LUA */

#define ngx_http_dyups_lua_preload(cf, script)   NGX_OK
#define ngx_http_dyups_lua_init_process(c, s, i) NGX_OK
#define ngx_http_dyups_lua_exit_process(c)

#endif /* NGX_DYUPS_LUA */


#endif /* _NGX_HTTP_DYUPS_LUA_H_INCLUDED_ */
