
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */

/*
 * Embedded Lua runtime for the dyups module.
 *
 * The module owns a private lua_State per worker (no OpenResty needed,
 * the system liblua is linked in).  The state exposes the "ngx.dyups"
 * table:
 *
 *   ngx.dyups.update("backend", "server 10.0.0.1:8000;")
 *   ngx.dyups.delete("backend")
 *
 * which call ngx_dyups_update_upstream() / ngx_dyups_delete_upstream()
 * directly, i.e. the very same code path used by the RESTful interface
 * (shmtx lock, local table update, shm message broadcast).
 *
 * The script configured with "dyups_lua_script" must define a global
 * apply() function; a timer calls it every "dyups_lua_interval"
 * milliseconds inside the worker event loop.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_DYUPS_LUA)

#include <ngx_http_upstream_dyups_module.h>
#include <ngx_http_dyups_lua.h>

#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>


typedef struct {
    ngx_event_t       timer;
    lua_State        *state;
    ngx_msec_t        interval;
} ngx_http_dyups_lua_ctx_t;


static ngx_http_dyups_lua_ctx_t  ngx_http_dyups_lua_ctx;


static int ngx_http_lua_update_upstream(lua_State *L);
static int ngx_http_lua_delete_upstream(lua_State *L);
static void ngx_http_dyups_lua_register(lua_State *L);
static ngx_int_t ngx_http_dyups_lua_load(ngx_log_t *log, lua_State *L,
    ngx_str_t *script, ngx_uint_t run);
static void ngx_http_dyups_lua_apply(ngx_event_t *ev);


ngx_int_t
ngx_http_dyups_lua_preload(ngx_conf_t *cf, ngx_str_t *script)
{
    lua_State  *L;

    if (script->len == 0) {
        return NGX_OK;
    }

    L = luaL_newstate();
    if (L == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "[dyups] failed to create lua state");
        return NGX_ERROR;
    }

    luaL_openlibs(L);
    ngx_http_dyups_lua_register(L);

    /*
     * the master only compiles the script to catch syntax errors at
     * configuration time; workers run the chunk themselves so that
     * every process owns its lua_State
     */
    if (ngx_http_dyups_lua_load(cf->log, L, script, 0) != NGX_OK) {
        lua_close(L);
        return NGX_ERROR;
    }

    lua_close(L);

    return NGX_OK;
}


ngx_int_t
ngx_http_dyups_lua_init_process(ngx_cycle_t *cycle, ngx_str_t *script,
    ngx_msec_t interval)
{
    lua_State  *L;

    if (script->len == 0
        || ngx_process == NGX_PROCESS_MASTER
        || ngx_process == NGX_PROCESS_HELPER)
    {
        return NGX_OK;
    }

    L = luaL_newstate();
    if (L == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "[dyups] failed to create lua state in worker %P",
                      ngx_pid);
        return NGX_ERROR;
    }

    luaL_openlibs(L);
    ngx_http_dyups_lua_register(L);

    if (ngx_http_dyups_lua_load(cycle->log, L, script, 1) != NGX_OK) {
        lua_close(L);
        return NGX_ERROR;
    }

    ngx_http_dyups_lua_ctx.state = L;
    ngx_http_dyups_lua_ctx.interval = interval;

    ngx_memzero(&ngx_http_dyups_lua_ctx.timer, sizeof(ngx_event_t));

    ngx_http_dyups_lua_ctx.timer.handler = ngx_http_dyups_lua_apply;
    ngx_http_dyups_lua_ctx.timer.log = cycle->log;
    ngx_http_dyups_lua_ctx.timer.data = &ngx_http_dyups_lua_ctx;

    ngx_add_timer(&ngx_http_dyups_lua_ctx.timer, interval);

    return NGX_OK;
}


void
ngx_http_dyups_lua_exit_process(ngx_cycle_t *cycle)
{
    if (ngx_http_dyups_lua_ctx.state == NULL) {
        return;
    }

    if (ngx_http_dyups_lua_ctx.timer.timer_set) {
        ngx_del_timer(&ngx_http_dyups_lua_ctx.timer);
    }

    lua_close(ngx_http_dyups_lua_ctx.state);
    ngx_http_dyups_lua_ctx.state = NULL;
}


static int
ngx_http_lua_update_upstream(lua_State *L)
{
    size_t        len;
    ngx_str_t     name, content, rv;
    ngx_buf_t     buf;
    ngx_int_t     status;
    const char   *p;

    if (lua_gettop(L) != 2 || !lua_isstring(L, 1) || !lua_isstring(L, 2)) {
        return luaL_error(L, "ngx.dyups.update: two string arguments "
                             "(name, content) required");
    }

    p = lua_tolstring(L, 1, &len);
    name.len = len;
    name.data = (u_char *) p;

    p = lua_tolstring(L, 2, &len);
    content.len = len;
    content.data = (u_char *) p;

    ngx_memzero(&buf, sizeof(ngx_buf_t));
    buf.start = content.data;
    buf.pos = content.data;
    buf.last = content.data + content.len;
    buf.end = buf.last;
    buf.temporary = 1;

    status = ngx_dyups_update_upstream(&name, &buf, &rv);

    if (status != NGX_HTTP_OK) {
        lua_pushlstring(L, (const char *) rv.data, rv.len);
        return lua_error(L);
    }

    lua_pushboolean(L, 1);

    return 1;
}


static int
ngx_http_lua_delete_upstream(lua_State *L)
{
    size_t        len;
    ngx_str_t     name, rv;
    ngx_int_t     status;
    const char   *p;

    if (lua_gettop(L) != 1 || !lua_isstring(L, 1)) {
        return luaL_error(L, "ngx.dyups.delete: one string argument "
                             "(name) required");
    }

    p = lua_tolstring(L, 1, &len);
    name.len = len;
    name.data = (u_char *) p;

    status = ngx_dyups_delete_upstream(&name, &rv);

    if (status != NGX_HTTP_OK) {
        lua_pushlstring(L, (const char *) rv.data, rv.len);
        return lua_error(L);
    }

    lua_pushboolean(L, 1);

    return 1;
}


static void
ngx_http_dyups_lua_register(lua_State *L)
{
    /* ngx = { dyups = { update = ..., delete = ... } } */

    lua_createtable(L, 0, 1);            /* ngx */

    lua_createtable(L, 0, 2);            /* ngx.dyups */
    lua_pushcfunction(L, ngx_http_lua_update_upstream);
    lua_setfield(L, -2, "update");
    lua_pushcfunction(L, ngx_http_lua_delete_upstream);
    lua_setfield(L, -2, "delete");

    lua_setfield(L, -2, "dyups");
    lua_setglobal(L, "ngx");
}


static ngx_int_t
ngx_http_dyups_lua_load(ngx_log_t *log, lua_State *L, ngx_str_t *script,
    ngx_uint_t run)
{
    int      rc;
    u_char  *path;

    path = ngx_alloc(script->len + 1, log);
    if (path == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(path, script->data, script->len);
    path[script->len] = '\0';

    rc = luaL_loadfile(L, (const char *) path);

    ngx_free(path);

    if (rc != 0) {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "[dyups] lua script \"%V\" failed to compile: %s",
                      script, lua_tostring(L, -1));
        lua_pop(L, 1);
        return NGX_ERROR;
    }

    if (!run) {
        return NGX_OK;
    }

    /* run the chunk; it is expected to define a global apply() */

    rc = lua_pcall(L, 0, 0, 0);

    if (rc != 0) {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "[dyups] lua script \"%V\" failed to run: %s",
                      script, lua_tostring(L, -1));
        lua_pop(L, 1);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_dyups_lua_apply(ngx_event_t *ev)
{
    int                       rc;
    lua_State                *L;
    ngx_http_dyups_lua_ctx_t *ctx;

    ctx = ev->data;
    L = ctx->state;

    if (ngx_exiting || ngx_quit) {
        return;
    }

    lua_getglobal(L, "apply");

    if (!lua_isfunction(L, -1)) {
        lua_pop(L, 1);

        ngx_log_error(NGX_LOG_WARN, ev->log, 0,
                      "[dyups] no global \"apply\" function defined "
                      "in the dyups lua script");

    } else {

        rc = lua_pcall(L, 0, 0, 0);

        if (rc != 0) {
            ngx_log_error(NGX_LOG_ERR, ev->log, 0,
                          "[dyups] lua apply() failed: %s",
                          lua_tostring(L, -1));
            lua_pop(L, 1);
        }
    }

    ngx_add_timer(ev, ctx->interval);
}

#endif /* NGX_DYUPS_LUA */
