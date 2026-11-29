
/*
 * Copyright (C) nginx1161 contributors
 *
 * session_sticky: a Tengine-flavoured session stickiness balancer.
 *
 * Design notes
 * ------------
 * This module keeps the *configuration surface* of Tengine's
 * ngx_http_upstream_session_sticky_module (the "session_sticky" directive with
 * cookie=/domain=/path=/maxage=/maxidle=/maxlife=/mode=/option=/fallback=/hash=
 * parameters), but its *runtime engine* is built on top of the session-id
 * infrastructure that already exists in this nginx tree:
 *
 *   - every round-robin peer already carries a "sid" (see
 *     ngx_http_upstream_round_robin.c:create_sid / init_round_robin_sid);
 *   - setting pc->hint to a sid makes ngx_http_upstream_get_rr_peer_by_sid()
 *     pick the matching peer while transparently honouring down/backup/retry
 *     and weight accounting;
 *   - after selection pc->sid points at the chosen peer's sid, which we use to
 *     (re)write the sticky cookie on the response.
 *
 * Reusing that machinery (instead of re-implementing peer matching like the
 * original Tengine code) gives us correct failover for free and keeps this
 * module small.  The cookie is a "direct" cookie: its value *is* the backend
 * sid, so no server-side session table (shared memory) is required and the
 * scheme is consistent across workers and reloads.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_md5.h>


/* sscf->flag bits: cookie handling mode */
#define NGX_HTTP_SESSION_STICKY_INSERT        0x0001
#define NGX_HTTP_SESSION_STICKY_PREFIX        0x0002
#define NGX_HTTP_SESSION_STICKY_REWRITE       0x0004

/* sscf->flag bits: cookie value semantics */
#define NGX_HTTP_SESSION_STICKY_INDIRECT      0x0008

/* sscf->flag bits: behaviour when the sticky backend is unavailable */
#define NGX_HTTP_SESSION_STICKY_FALLBACK_ON   0x0010
#define NGX_HTTP_SESSION_STICKY_FALLBACK_OFF  0x0020

/* sscf->flag bits: how a peer's sid is derived */
#define NGX_HTTP_SESSION_STICKY_PLAIN         0x0040
#define NGX_HTTP_SESSION_STICKY_MD5           0x0080

/* marker so we can detect a duplicated "session_sticky" directive */
#define NGX_HTTP_SESSION_STICKY_CONFIGURED    0x0100


/* separator used by mode=prefix: "<sid>$<application-cookie-data>" */
#define NGX_HTTP_SESSION_STICKY_SEP           '$'


/* per-upstream (server block) configuration */
typedef struct {
    /* the round-robin peer initializer we wrap */
    ngx_http_upstream_init_peer_pt   original_init_peer;

    ngx_str_t                        cookie;   /* cookie name              */
    ngx_str_t                        domain;   /* raw "; domain=" value    */
    ngx_str_t                        path;     /* preformatted "; path=.." */

    time_t                           maxage;   /* cookie max-age, or UNSET */
    time_t                           maxidle;  /* parsed, informational    */
    time_t                           maxlife;  /* parsed, informational    */

    ngx_uint_t                       flag;
} ngx_http_upstream_ss_srv_conf_t;


/* per-request peer data */
typedef struct {
    void                            *original_data;   /* round-robin rrp   */
    ngx_http_request_t              *request;
    ngx_http_upstream_ss_srv_conf_t *conf;

    ngx_str_t                        id;     /* sid parsed from the cookie */
    ngx_str_t                        tail;   /* mode=prefix application data */

    ngx_table_elt_t                 *cookie; /* the Set-Cookie we own       */

    ngx_event_get_peer_pt            original_get_peer;
    ngx_event_free_peer_pt           original_free_peer;

#if (NGX_HTTP_SSL)
    ngx_event_set_peer_session_pt    original_set_session;
    ngx_event_save_peer_session_pt   original_save_session;
#endif
} ngx_http_upstream_ss_peer_data_t;


static ngx_int_t ngx_http_upstream_session_sticky_init_upstream(ngx_conf_t *cf,
    ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_upstream_session_sticky_init_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us);

static void ngx_http_upstream_session_sticky_parse_cookie(ngx_http_request_t *r,
    ngx_http_upstream_ss_srv_conf_t *sscf,
    ngx_http_upstream_ss_peer_data_t *ssp);

static ngx_int_t ngx_http_upstream_session_sticky_get_peer(
    ngx_peer_connection_t *pc, void *data);
static void ngx_http_upstream_session_sticky_free_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t state);
static ngx_int_t ngx_http_upstream_session_sticky_set_cookie(
    ngx_peer_connection_t *pc, ngx_http_upstream_ss_peer_data_t *ssp);

#if (NGX_HTTP_SSL)
static ngx_int_t ngx_http_upstream_session_sticky_set_session(
    ngx_peer_connection_t *pc, void *data);
static void ngx_http_upstream_session_sticky_save_session(
    ngx_peer_connection_t *pc, void *data);
#endif

static void *ngx_http_upstream_session_sticky_create_conf(ngx_conf_t *cf);
static char *ngx_http_upstream_session_sticky(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);


static ngx_command_t  ngx_http_upstream_session_sticky_commands[] = {

    { ngx_string("session_sticky"),
      NGX_HTTP_UPS_CONF|NGX_CONF_1MORE,
      ngx_http_upstream_session_sticky,
      0,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_upstream_session_sticky_module_ctx = {
    NULL,                                                  /* preconfiguration */
    NULL,                                                  /* postconfiguration */

    NULL,                                                  /* create main configuration */
    NULL,                                                  /* init main configuration */

    ngx_http_upstream_session_sticky_create_conf,          /* create server configuration */
    NULL,                                                  /* merge server configuration */

    NULL,                                                  /* create location configuration */
    NULL                                                   /* merge location configuration */
};


ngx_module_t  ngx_http_upstream_session_sticky_module = {
    NGX_MODULE_V1,
    &ngx_http_upstream_session_sticky_module_ctx,          /* module context */
    ngx_http_upstream_session_sticky_commands,             /* module directives */
    NGX_HTTP_MODULE,                                       /* module type */
    NULL,                                                  /* init master */
    NULL,                                                  /* init module */
    NULL,                                                  /* init process */
    NULL,                                                  /* init thread */
    NULL,                                                  /* exit thread */
    NULL,                                                  /* exit process */
    NULL,                                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


/*
 * create_srv_conf: only *reset* fields to a well-defined "unset" state.
 * All cross-parameter defaults are applied at the very end of the directive
 * handler, never here and never while parsing a single argument -- doing it
 * earlier is what causes the classic "duplicate directive" / ordering bugs.
 */
static void *
ngx_http_upstream_session_sticky_create_conf(ngx_conf_t *cf)
{
    ngx_http_upstream_ss_srv_conf_t  *sscf;

    sscf = ngx_pcalloc(cf->pool, sizeof(ngx_http_upstream_ss_srv_conf_t));
    if (sscf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *   sscf->original_init_peer = NULL;
     *   sscf->cookie / domain / path = { 0, NULL };
     *   sscf->flag = 0;
     */

    sscf->maxage = NGX_CONF_UNSET;
    sscf->maxidle = NGX_CONF_UNSET;
    sscf->maxlife = NGX_CONF_UNSET;

    return sscf;
}


/*
 * "session_sticky" directive handler.
 *
 * Parses the Tengine-style parameter list and hooks our init_upstream so the
 * round-robin peer list gets wrapped with sticky behaviour.
 */
static char *
ngx_http_upstream_session_sticky(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_str_t                           *value;
    ngx_uint_t                           i;
    ngx_http_upstream_srv_conf_t        *us;
    ngx_http_upstream_ss_srv_conf_t     *sscf;

    us = ngx_http_conf_get_module_srv_conf(cf, ngx_http_upstream_module);
    sscf = ngx_http_conf_upstream_srv_conf(us,
                                           ngx_http_upstream_session_sticky_module);

    if (sscf->flag & NGX_HTTP_SESSION_STICKY_CONFIGURED) {
        return "is duplicate";
    }

    /*
     * Hook our initializer.  Note we deliberately do NOT touch us->flags:
     * the "upstream{}" block already enabled CREATE|MODIFY|WEIGHT|MAX_CONNS|
     * MAX_FAILS|FAIL_TIMEOUT|DOWN|BACKUP, and clobbering it (as the original
     * Tengine snippet does) would make "server ... max_conns=/backup/route="
     * fail with "not supported".
     */
    us->peer.init_upstream = ngx_http_upstream_session_sticky_init_upstream;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "cookie=", 7) == 0) {
            sscf->cookie.data = value[i].data + 7;
            sscf->cookie.len = value[i].len - 7;

            if (sscf->cookie.len == 0) {
                return "invalid cookie name";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "domain=", 7) == 0) {
            sscf->domain.data = value[i].data + 7;
            sscf->domain.len = value[i].len - 7;

            if (sscf->domain.len == 0) {
                return "invalid domain";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "path=", 5) == 0) {
            /* stored preformatted so the response builder can just append it */
            u_char  *p;

            value[i].data += 5;
            value[i].len -= 5;

            if (value[i].len == 0) {
                return "invalid path";
            }

            sscf->path.len = sizeof("; path=") - 1 + value[i].len;
            sscf->path.data = ngx_pnalloc(cf->pool, sscf->path.len);
            if (sscf->path.data == NULL) {
                return NGX_CONF_ERROR;
            }

            p = ngx_cpymem(sscf->path.data, "; path=", sizeof("; path=") - 1);
            ngx_memcpy(p, value[i].data, value[i].len);

            continue;
        }

        if (ngx_strncmp(value[i].data, "maxage=", 7) == 0) {
            sscf->maxage = ngx_atoi(value[i].data + 7, value[i].len - 7);
            if (sscf->maxage == (time_t) NGX_ERROR) {
                return "invalid maxage";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "maxidle=", 8) == 0) {
            /* accepts plain seconds or nginx-style suffixes: 1800 / 30m / 2h */
            ngx_str_t  s;

            s.data = value[i].data + 8;
            s.len = value[i].len - 8;

            sscf->maxidle = ngx_parse_time(&s, 1);
            if (sscf->maxidle == (time_t) NGX_ERROR) {
                return "invalid maxidle";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "maxlife=", 8) == 0) {
            ngx_str_t  s;

            s.data = value[i].data + 8;
            s.len = value[i].len - 8;

            sscf->maxlife = ngx_parse_time(&s, 1);
            if (sscf->maxlife == (time_t) NGX_ERROR) {
                return "invalid maxlife";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "mode=", 5) == 0) {
            value[i].data += 5;
            value[i].len -= 5;

            if (ngx_strcmp(value[i].data, "insert") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_INSERT;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_PREFIX;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_REWRITE;

            } else if (ngx_strcmp(value[i].data, "prefix") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_PREFIX;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_INSERT;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_REWRITE;

            } else if (ngx_strcmp(value[i].data, "rewrite") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_REWRITE;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_INSERT;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_PREFIX;

            } else {
                return "invalid mode";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "option=", 7) == 0) {
            value[i].data += 7;
            value[i].len -= 7;

            if (ngx_strcmp(value[i].data, "indirect") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_INDIRECT;

            } else if (ngx_strcmp(value[i].data, "direct") == 0) {
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_INDIRECT;

            } else {
                return "invalid option";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "fallback=", 9) == 0) {
            value[i].data += 9;
            value[i].len -= 9;

            if (ngx_strcmp(value[i].data, "on") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_FALLBACK_ON;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_FALLBACK_OFF;

            } else if (ngx_strcmp(value[i].data, "off") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_FALLBACK_OFF;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_FALLBACK_ON;

            } else {
                return "invalid fallback";
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "hash=", 5) == 0) {
            value[i].data += 5;
            value[i].len -= 5;

            if (ngx_strcmp(value[i].data, "plain") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_PLAIN;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_MD5;

            } else if (ngx_strcmp(value[i].data, "md5") == 0) {
                sscf->flag |= NGX_HTTP_SESSION_STICKY_MD5;
                sscf->flag &= ~NGX_HTTP_SESSION_STICKY_PLAIN;

            } else {
                return "invalid hash mode";
            }

            continue;
        }

        /* unknown argument */
        return "invalid argument";
    }

    /*
     * Apply defaults only now, once every parameter has been seen.  This
     * avoids the "fill a default too early -> another parameter looks like a
     * duplicate" pitfall.
     */

    if (sscf->cookie.len == 0) {
        ngx_str_set(&sscf->cookie, "route");
    }

    if (sscf->path.len == 0) {
        sscf->path.len = sizeof("; path=/") - 1;
        sscf->path.data = ngx_pnalloc(cf->pool, sscf->path.len);
        if (sscf->path.data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(sscf->path.data, "; path=/", sscf->path.len);
    }

    if (!(sscf->flag & (NGX_HTTP_SESSION_STICKY_INSERT
                        |NGX_HTTP_SESSION_STICKY_PREFIX
                        |NGX_HTTP_SESSION_STICKY_REWRITE)))
    {
        sscf->flag |= NGX_HTTP_SESSION_STICKY_INSERT;
    }

    if (!(sscf->flag & (NGX_HTTP_SESSION_STICKY_PLAIN
                        |NGX_HTTP_SESSION_STICKY_MD5)))
    {
        sscf->flag |= NGX_HTTP_SESSION_STICKY_PLAIN;
    }

    if (!(sscf->flag & (NGX_HTTP_SESSION_STICKY_FALLBACK_ON
                        |NGX_HTTP_SESSION_STICKY_FALLBACK_OFF)))
    {
        sscf->flag |= NGX_HTTP_SESSION_STICKY_FALLBACK_ON;
    }

    /*
     * maxage wins; otherwise fall back to maxidle so the cookie lifetime
     * tracks the configured session idle timeout.
     */
    if (sscf->maxage == NGX_CONF_UNSET && sscf->maxidle != NGX_CONF_UNSET) {
        sscf->maxage = sscf->maxidle;
    }

    sscf->flag |= NGX_HTTP_SESSION_STICKY_CONFIGURED;

    return NGX_CONF_OK;
}


/*
 * init_upstream: build the plain round-robin peer list, then adjust each
 * peer's sid according to the hash mode and install our init_peer hook.
 */
static ngx_int_t
ngx_http_upstream_session_sticky_init_upstream(ngx_conf_t *cf,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_http_upstream_rr_peer_t       *peer;
    ngx_http_upstream_rr_peers_t      *peers;
    ngx_http_upstream_ss_srv_conf_t   *sscf;

    /*
     * init_round_robin() also gives every peer a default sid
     * (= md5 hex of the peer name), which is exactly what hash=md5 wants.
     */
    if (ngx_http_upstream_init_round_robin(cf, us) != NGX_OK) {
        return NGX_ERROR;
    }

    sscf = ngx_http_conf_upstream_srv_conf(us,
                                           ngx_http_upstream_session_sticky_module);

    /*
     * hash=plain: use a human-readable sid (the peer name, e.g.
     * "127.0.0.1:8081") instead of the md5, so the cookie value is legible.
     * We simply alias peer->sid to peer->name; both live for the whole config
     * lifetime.  Peers with an explicit "server ... route=" keep their route.
     */
    if (sscf->flag & NGX_HTTP_SESSION_STICKY_PLAIN) {

        peers = us->peer.data;

        for (peer = peers->peer; peer; peer = peer->next) {
            if (!peer->route) {
                peer->sid = peer->name;
            }
        }

        if (peers->next) {  /* backup peers */
            for (peer = peers->next->peer; peer; peer = peer->next) {
                if (!peer->route) {
                    peer->sid = peer->name;
                }
            }
        }
    }

    /* remember the round-robin init_peer and replace it with our wrapper */
    sscf->original_init_peer = us->peer.init;
    us->peer.init = ngx_http_upstream_session_sticky_init_peer;

    return NGX_OK;
}


/*
 * init_peer: wrap the round-robin per-request peer callbacks so we can inject
 * the sticky hint on selection and rewrite the cookie on the way out.
 */
static ngx_int_t
ngx_http_upstream_session_sticky_init_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_int_t                          rc;
    ngx_http_upstream_t               *u;
    ngx_http_upstream_ss_srv_conf_t   *sscf;
    ngx_http_upstream_ss_peer_data_t  *ssp;

    sscf = ngx_http_conf_upstream_srv_conf(us,
                                           ngx_http_upstream_session_sticky_module);

    /* let round-robin set up r->upstream->peer.{data,get,free,...} first */
    rc = sscf->original_init_peer(r, us);
    if (rc != NGX_OK) {
        return rc;
    }

    ssp = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_ss_peer_data_t));
    if (ssp == NULL) {
        return NGX_ERROR;
    }

    u = r->upstream;

    ssp->original_data = u->peer.data;
    ssp->original_get_peer = u->peer.get;
    ssp->original_free_peer = u->peer.free;
    ssp->request = r;
    ssp->conf = sscf;

    u->peer.get = ngx_http_upstream_session_sticky_get_peer;
    u->peer.free = ngx_http_upstream_session_sticky_free_peer;
    u->peer.data = ssp;

#if (NGX_HTTP_SSL)
    /*
     * round-robin's set/save session callbacks expect the rrp pointer as
     * data; since we swapped peer.data to ssp we must forward them with the
     * saved original_data, otherwise SSL upstreams would misinterpret data.
     */
    ssp->original_set_session = u->peer.set_session;
    ssp->original_save_session = u->peer.save_session;
    u->peer.set_session = ngx_http_upstream_session_sticky_set_session;
    u->peer.save_session = ngx_http_upstream_session_sticky_save_session;
#endif

    /* pull the sid (and prefix tail) out of the incoming cookie, if any */
    ngx_http_upstream_session_sticky_parse_cookie(r, sscf, ssp);

    return NGX_OK;
}


/*
 * Extract the sticky sid from the request cookie.
 *
 * For mode=prefix the cookie value looks like "<sid>$<app-data>"; we split it
 * so that ssp->id is the sid (used for peer matching) and ssp->tail is the
 * application data (re-emitted verbatim on the response).
 */
static void
ngx_http_upstream_session_sticky_parse_cookie(ngx_http_request_t *r,
    ngx_http_upstream_ss_srv_conf_t *sscf,
    ngx_http_upstream_ss_peer_data_t *ssp)
{
    u_char     *p, *last;
    ngx_str_t   value;

    ngx_str_null(&ssp->id);
    ngx_str_null(&ssp->tail);

    if (r->headers_in.cookie == NULL) {
        return;
    }

    if (ngx_http_parse_cookie_lines(r, r->headers_in.cookie, &sscf->cookie,
                                    &value)
        == NULL)
    {
        return;
    }

    if (value.len == 0) {
        return;
    }

    if (sscf->flag & NGX_HTTP_SESSION_STICKY_PREFIX) {

        last = value.data + value.len;

        for (p = value.data; p < last; p++) {
            if (*p == NGX_HTTP_SESSION_STICKY_SEP) {
                ssp->id.data = value.data;
                ssp->id.len = p - value.data;

                ssp->tail.data = p + 1;
                ssp->tail.len = last - (p + 1);
                return;
            }
        }

        /* no separator present: the whole value is the sid */
    }

    ssp->id = value;
}


/*
 * get_peer: hand the round-robin selector a hint (the requested sid) and let
 * it do the matching + failover; then rewrite the sticky cookie.
 */
static ngx_int_t
ngx_http_upstream_session_sticky_get_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_upstream_ss_peer_data_t  *ssp = data;

    ngx_int_t  rc;

    if (ssp->id.len) {
        /* round-robin will prefer the peer whose sid == hint, if available */
        pc->hint = &ssp->id;
    }

    rc = ssp->original_get_peer(pc, ssp->original_data);

    pc->hint = NULL;

    if (rc != NGX_OK) {
        return rc;
    }

    /*
     * fallback=off: the client asked for a specific backend; if we ended up
     * on a different one (because the sticky peer is down/tried), refuse the
     * request instead of silently rebalancing.
     */
    if (ssp->id.len
        && (ssp->conf->flag & NGX_HTTP_SESSION_STICKY_FALLBACK_OFF)
        && (pc->sid == NULL
            || pc->sid->len != ssp->id.len
            || ngx_memcmp(pc->sid->data, ssp->id.data, ssp->id.len) != 0))
    {
        /*
         * round-robin already picked (and consumed: conns++, sockaddr set) a
         * *different* peer as a fallback.  We must release it cleanly with
         * state 0 -- i.e. no NGX_PEER_FAILED penalty -- and clear
         * pc->sockaddr, otherwise ngx_http_upstream_next() would run its
         * failure path against this healthy server and temporarily disable
         * it.  The request then correctly ends in 502.
         */
        ssp->original_free_peer(pc, ssp->original_data, 0);

        pc->sockaddr = NULL;
        pc->sid = NULL;

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                       "session_sticky: sticky peer \"%V\" unavailable, "
                       "fallback disabled", &ssp->id);

        return NGX_BUSY;
    }

    /* (re)write the sticky cookie for the peer we just selected */
    if (ngx_http_upstream_session_sticky_set_cookie(pc, ssp) != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Build the Set-Cookie header carrying the selected peer's sid.  Modelled on
 * the native sticky module: we own a single Set-Cookie entry (ssp->cookie) and
 * overwrite it on retries so the last selected peer wins.
 */
static ngx_int_t
ngx_http_upstream_session_sticky_set_cookie(ngx_peer_connection_t *pc,
    ngx_http_upstream_ss_peer_data_t *ssp)
{
    size_t                            len, vlen;
    u_char                           *data, *p;
    ngx_table_elt_t                  *cookie;
    ngx_http_request_t               *r;
    ngx_http_upstream_ss_srv_conf_t  *sscf;

    sscf = ssp->conf;
    r = ssp->request;

    if (pc->sid == NULL || pc->sid->len == 0) {
        /* the chosen balancer does not expose a sid; nothing to persist */
        return NGX_OK;
    }

    /* cookie value length: sid, plus "$tail" when in prefix mode */
    vlen = pc->sid->len;

    if (sscf->flag & NGX_HTTP_SESSION_STICKY_PREFIX) {
        vlen += 1 + ssp->tail.len;
    }

    len = sscf->cookie.len + 1 /* '=' */ + vlen + sscf->path.len;

    if (sscf->domain.len) {
        len += sizeof("; domain=") - 1 + sscf->domain.len;
    }

    if (sscf->maxage != (time_t) NGX_CONF_UNSET) {
        len += sizeof("; expires=") - 1 + NGX_TIME_T_LEN
             + sizeof("; max-age=") - 1 + NGX_TIME_T_LEN;
    }

    data = ngx_pnalloc(r->pool, len);
    if (data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_copy(data, sscf->cookie.data, sscf->cookie.len);
    *p++ = '=';
    p = ngx_copy(p, pc->sid->data, pc->sid->len);

    if (sscf->flag & NGX_HTTP_SESSION_STICKY_PREFIX) {
        *p++ = NGX_HTTP_SESSION_STICKY_SEP;
        if (ssp->tail.len) {
            p = ngx_copy(p, ssp->tail.data, ssp->tail.len);
        }
    }

    if (sscf->maxage != (time_t) NGX_CONF_UNSET) {
        p = ngx_cpymem(p, "; expires=", sizeof("; expires=") - 1);
        p = ngx_http_cookie_time(p, ngx_time() + sscf->maxage);
        p = ngx_sprintf(p, "; max-age=%T", sscf->maxage);
    }

    if (sscf->domain.len) {
        p = ngx_cpymem(p, "; domain=", sizeof("; domain=") - 1);
        p = ngx_copy(p, sscf->domain.data, sscf->domain.len);
    }

    p = ngx_cpymem(p, sscf->path.data, sscf->path.len);

    cookie = ssp->cookie;

    if (cookie == NULL) {
        cookie = ngx_list_push(&r->headers_out.headers);
        if (cookie == NULL) {
            return NGX_ERROR;
        }

        cookie->hash = 1;
        cookie->next = NULL;
        ngx_str_set(&cookie->key, "Set-Cookie");

        ssp->cookie = cookie;
    }

    cookie->value.len = p - data;
    cookie->value.data = data;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "session_sticky: set cookie \"%V\"", &cookie->value);

    return NGX_OK;
}


static void
ngx_http_upstream_session_sticky_free_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t state)
{
    ngx_http_upstream_ss_peer_data_t  *ssp = data;

    /* forward to round-robin with its own data pointer */
    ssp->original_free_peer(pc, ssp->original_data, state);
}


#if (NGX_HTTP_SSL)

static ngx_int_t
ngx_http_upstream_session_sticky_set_session(ngx_peer_connection_t *pc,
    void *data)
{
    ngx_http_upstream_ss_peer_data_t  *ssp = data;

    return ssp->original_set_session(pc, ssp->original_data);
}


static void
ngx_http_upstream_session_sticky_save_session(ngx_peer_connection_t *pc,
    void *data)
{
    ngx_http_upstream_ss_peer_data_t  *ssp = data;

    ssp->original_save_session(pc, ssp->original_data);
}

#endif
