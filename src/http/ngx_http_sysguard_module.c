
/*
 * Copyright (C) 2026 nginx1161
 */


/*
 * ngx_http_sysguard_module: service degradation (circuit breaker) module.
 *
 * The design follows Tengine's ngx_http_sysguard_module: five indicators
 * are watched -- system load, cpu usage, swap usage, free memory and the
 * average response time (RT) -- and when a threshold is exceeded the
 * request is degraded in the PREACCESS phase: either a 503 is returned
 * directly, or the client is redirected (302) to an action url.
 *
 * Unlike a naive "read /proc on every request" approach, all the system
 * indicators are sampled by a per-worker timer (sysguard_interval, 1s by
 * default) and cached in per-process memory; the request path only reads
 * the cache.  The RT indicator is produced by nginx itself: the LOG phase
 * handler accumulates each request's response time (in milliseconds) into
 * a per-location ring of one-second slots, and the PREACCESS handler
 * averages the slots that fall into the configured period window.
 *
 * Directives:
 *     sysguard on | off;
 *     sysguard_mode and | or;
 *     sysguard_load load=[ncpu*]number [action=/url];
 *     sysguard_cpu usage=num [period=time] [action=/url];
 *     sysguard_mem swapratio=ratio% [free=size] [action=/url];
 *     sysguard_rt rt=time period=time [action=/url];
 *     sysguard_interval time;
 *     sysguard_log_level info | notice | warn | error;
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#define NGX_HTTP_SYSGUARD_MODE_OR    0
#define NGX_HTTP_SYSGUARD_MODE_AND   1

#define NGX_HTTP_SYSGUARD_CPU_FIELDS 10
#define NGX_HTTP_SYSGUARD_RT_SLOTS   60


typedef struct {
    time_t      stamp;
    ngx_uint_t  total_ms;
    ngx_uint_t  requests;
} ngx_http_sysguard_rt_node_t;


typedef struct {
    ngx_uint_t                    current;
    ngx_uint_t                    nr_slots;
    ngx_http_sysguard_rt_node_t   slots[NGX_HTTP_SYSGUARD_RT_SLOTS];
} ngx_http_sysguard_rt_ring_t;


typedef struct {
    ngx_flag_t      enable;

    ngx_uint_t      mode;        /* NGX_HTTP_SYSGUARD_MODE_AND / _OR */
    ngx_uint_t      log_level;

    ngx_uint_t      load;        /* threshold * 1000 */
    ngx_str_t       load_action;

    ngx_uint_t      cpu_usage;   /* percent */
    ngx_msec_t      cpu_period;  /* accepted for compatibility, the actual
                                    sampling period is sysguard_interval */
    ngx_str_t       cpu_action;

    ngx_uint_t      swapratio;   /* percent */
    size_t          mem_free;    /* bytes */
    ngx_str_t       mem_action;

    ngx_msec_t      rt;          /* milliseconds */
    time_t          rt_period;   /* seconds */
    ngx_str_t       rt_action;

    ngx_http_sysguard_rt_ring_t  *rt_ring;
} ngx_http_sysguard_conf_t;


typedef struct {
    ngx_msec_t      interval;
} ngx_http_sysguard_main_conf_t;


/* per-worker cache of the system indicators, refreshed by the timer */

typedef struct {
    ngx_int_t       load1;       /* 1-minute load average * 1000, -1 unknown */
    ngx_int_t       mem_free;    /* available memory in KB, -1 unknown */
    ngx_int_t       swap_ratio;  /* swap usage in percent, -1 unknown */
    ngx_int_t       cpu_usage;   /* cpu usage in percent, -1 unknown */
    time_t          stamp;       /* 0 while no sample has been taken yet */
} ngx_http_sysguard_stats_t;


static ngx_http_sysguard_stats_t  ngx_http_sysguard_stats;

/* two consecutive /proc/stat snapshots used to compute the cpu usage */

static unsigned long  ngx_http_sysguard_pre_cpu[NGX_HTTP_SYSGUARD_CPU_FIELDS];
static unsigned long  ngx_http_sysguard_cur_cpu[NGX_HTTP_SYSGUARD_CPU_FIELDS];
static ngx_int_t      ngx_http_sysguard_cpu_ready;

/*
 * flags set while the configuration is parsed in the master process;
 * the workers inherit them via fork()
 */

static ngx_int_t      ngx_http_sysguard_active;     /* any location enabled */
static ngx_int_t      ngx_http_sysguard_need_stats; /* load/mem/cpu watched */

static ngx_msec_t     ngx_http_sysguard_interval;
static ngx_event_t    ngx_http_sysguard_timer_event;

/*
 * the timer event is not tied to a connection, but the debug logging of
 * ngx_event_add_timer() dereferences ev->data as a connection pointer,
 * so it must point to a real (dummy) connection object
 */

static ngx_connection_t  ngx_http_sysguard_dummy_conn;


static char *ngx_http_sysguard_mode(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_sysguard_load(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_sysguard_cpu(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_sysguard_mem(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_sysguard_rt(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_sysguard_log_level(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);

static ngx_int_t ngx_http_sysguard_init(ngx_conf_t *cf);
static void *ngx_http_sysguard_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_sysguard_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_sysguard_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_sysguard_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);

static ngx_int_t ngx_http_sysguard_init_process(ngx_cycle_t *cycle);

static ngx_int_t ngx_http_sysguard_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_sysguard_log_handler(ngx_http_request_t *r);

static ngx_command_t  ngx_http_sysguard_commands[] = {

    { ngx_string("sysguard"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_sysguard_conf_t, enable),
      NULL },

    { ngx_string("sysguard_mode"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_sysguard_mode,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("sysguard_load"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE12,
      ngx_http_sysguard_load,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("sysguard_cpu"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE123,
      ngx_http_sysguard_cpu,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("sysguard_mem"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE123,
      ngx_http_sysguard_mem,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("sysguard_rt"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE123,
      ngx_http_sysguard_rt,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("sysguard_interval"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_sysguard_main_conf_t, interval),
      NULL },

    { ngx_string("sysguard_log_level"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_sysguard_log_level,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_sysguard_module_ctx = {
    NULL,                                /* preconfiguration */
    ngx_http_sysguard_init,              /* postconfiguration */

    ngx_http_sysguard_create_main_conf,  /* create main configuration */
    ngx_http_sysguard_init_main_conf,    /* init main configuration */

    NULL,                                /* create server configuration */
    NULL,                                /* merge server configuration */

    ngx_http_sysguard_create_loc_conf,   /* create location configuration */
    ngx_http_sysguard_merge_loc_conf     /* merge location configuration */
};


ngx_module_t  ngx_http_sysguard_module = {
    NGX_MODULE_V1,
    &ngx_http_sysguard_module_ctx,       /* module context */
    ngx_http_sysguard_commands,          /* module directives */
    NGX_HTTP_MODULE,                     /* module type */
    NULL,                                /* init master */
    NULL,                                /* init module */
    ngx_http_sysguard_init_process,      /* init process */
    NULL,                                /* init thread */
    NULL,                                /* exit thread */
    NULL,                                /* exit process */
    NULL,                                /* exit master */
    NGX_MODULE_V1_PADDING
};


/* parse "[0-9]*(\.[0-9]*)?" into value * point, return the consumed length;
 * NGX_ERROR on a syntax error */

static ngx_int_t
ngx_http_sysguard_atofp(u_char *line, size_t n, size_t point, size_t *consumed)
{
    ngx_int_t  value, scale;
    size_t     i;

    if (n == 0 || point == 0) {
        return NGX_ERROR;
    }

    value = 0;

    for (i = 0; i < n && line[i] >= '0' && line[i] <= '9'; i++) {
        value = value * 10 + line[i] - '0';
    }

    value *= (ngx_int_t) point;

    scale = (ngx_int_t) point;

    if (i < n && line[i] == '.') {
        i++;

        while (i < n && line[i] >= '0' && line[i] <= '9') {
            scale /= 10;

            if (scale == 0) {
                /* ignore digits beyond the point precision */
                i++;
                continue;
            }

            value += (line[i] - '0') * scale;
            i++;
        }
    }

    *consumed = i;

    return value;
}


static char *
ngx_http_sysguard_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "and") == 0) {
        glcf->mode = NGX_HTTP_SYSGUARD_MODE_AND;

    } else if (ngx_strcmp(value[1].data, "or") == 0) {
        glcf->mode = NGX_HTTP_SYSGUARD_MODE_OR;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\" in \"%V\" directive",
                           &value[1], &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_sysguard_load(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value, v;
    ngx_uint_t                 i;
    ngx_int_t                  load, ncpu;
    size_t                     consumed;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (value[i].len > 5
            && ngx_strncmp(value[i].data, "load=", 5) == 0)
        {
            v.data = value[i].data + 5;
            v.len = value[i].len - 5;

            ncpu = 1;

            if (v.len > 5 && ngx_strncmp(v.data, "ncpu*", 5) == 0) {
                v.data += 5;
                v.len -= 5;
                ncpu = ngx_ncpu;
            }

            load = ngx_http_sysguard_atofp(v.data, v.len, 1000, &consumed);

            if (load == NGX_ERROR || consumed != v.len) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->load = (ngx_uint_t) (load * ncpu);

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "action=", 7) == 0)
        {
            glcf->load_action.len = value[i].len - 7;
            glcf->load_action.data = value[i].data + 7;

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\" in \"%V\" directive",
                           &value[i], &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (glcf->load == NGX_CONF_UNSET_UINT) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"load\" is not specified in \"%V\" directive",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_sysguard_cpu(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value, v;
    ngx_uint_t                 i;
    ngx_int_t                  usage;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (value[i].len > 6
            && ngx_strncmp(value[i].data, "usage=", 6) == 0)
        {
            v.data = value[i].data + 6;
            v.len = value[i].len - 6;

            usage = ngx_atoi(v.data, v.len);

            if (usage == NGX_ERROR || usage < 0 || usage > 100) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->cpu_usage = (ngx_uint_t) usage;

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "period=", 7) == 0)
        {
            v.data = value[i].data + 7;
            v.len = value[i].len - 7;

            glcf->cpu_period = ngx_parse_time(&v, 1);

            if (glcf->cpu_period == (ngx_msec_t) NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "action=", 7) == 0)
        {
            glcf->cpu_action.len = value[i].len - 7;
            glcf->cpu_action.data = value[i].data + 7;

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\" in \"%V\" directive",
                           &value[i], &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (glcf->cpu_usage == NGX_CONF_UNSET_UINT) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"usage\" is not specified in \"%V\" directive",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_sysguard_mem(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value, v;
    ngx_uint_t                 i;
    ngx_int_t                  ratio;
    ssize_t                    size;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (value[i].len > 10
            && ngx_strncmp(value[i].data, "swapratio=", 10) == 0)
        {
            v.data = value[i].data + 10;
            v.len = value[i].len - 10;

            if (v.len < 1 || v.data[v.len - 1] != '%') {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            v.len--;

            ratio = ngx_atoi(v.data, v.len);

            if (ratio == NGX_ERROR || ratio < 0 || ratio > 100) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->swapratio = (ngx_uint_t) ratio;

            continue;
        }

        if (value[i].len > 5
            && ngx_strncmp(value[i].data, "free=", 5) == 0)
        {
            v.data = value[i].data + 5;
            v.len = value[i].len - 5;

            size = ngx_parse_size(&v);

            if (size == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->mem_free = (size_t) size;

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "action=", 7) == 0)
        {
            glcf->mem_action.len = value[i].len - 7;
            glcf->mem_action.data = value[i].data + 7;

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\" in \"%V\" directive",
                           &value[i], &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (glcf->swapratio == NGX_CONF_UNSET_UINT
        && glcf->mem_free == NGX_CONF_UNSET_SIZE)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"swapratio\" or \"free\" must be specified "
                           "in \"%V\" directive", &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_sysguard_rt(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value, v;
    ngx_uint_t                 i;
    ngx_msec_t                 msec;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (value[i].len > 3 && ngx_strncmp(value[i].data, "rt=", 3) == 0) {
            v.data = value[i].data + 3;
            v.len = value[i].len - 3;

            /* milliseconds mode: accepts both "200ms" and "3s" */
            msec = ngx_parse_time(&v, 0);

            if (msec == (ngx_msec_t) NGX_ERROR || msec <= 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->rt = msec;

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "period=", 7) == 0)
        {
            v.data = value[i].data + 7;
            v.len = value[i].len - 7;

            msec = ngx_parse_time(&v, 0);

            if (msec == (ngx_msec_t) NGX_ERROR || msec < 1000) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid value \"%V\" in \"%V\" directive",
                                   &value[i], &cmd->name);
                return NGX_CONF_ERROR;
            }

            glcf->rt_period = msec / 1000;

            continue;
        }

        if (value[i].len > 7
            && ngx_strncmp(value[i].data, "action=", 7) == 0)
        {
            glcf->rt_action.len = value[i].len - 7;
            glcf->rt_action.data = value[i].data + 7;

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\" in \"%V\" directive",
                           &value[i], &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (glcf->rt == NGX_CONF_UNSET_UINT) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"rt\" is not specified in \"%V\" directive",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_sysguard_log_level(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_sysguard_conf_t  *glcf = conf;
    ngx_str_t                 *value;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "info") == 0) {
        glcf->log_level = NGX_LOG_INFO;

    } else if (ngx_strcmp(value[1].data, "notice") == 0) {
        glcf->log_level = NGX_LOG_NOTICE;

    } else if (ngx_strcmp(value[1].data, "warn") == 0) {
        glcf->log_level = NGX_LOG_WARN;

    } else if (ngx_strcmp(value[1].data, "error") == 0) {
        glcf->log_level = NGX_LOG_ERR;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\" in \"%V\" directive",
                           &value[1], &cmd->name);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static void *
ngx_http_sysguard_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_sysguard_main_conf_t  *gmcf;

    gmcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_sysguard_main_conf_t));
    if (gmcf == NULL) {
        return NULL;
    }

    gmcf->interval = NGX_CONF_UNSET_MSEC;

    return gmcf;
}


static char *
ngx_http_sysguard_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_sysguard_main_conf_t  *gmcf = conf;

    if (gmcf->interval == NGX_CONF_UNSET_MSEC) {
        gmcf->interval = 1000;
    }

    ngx_http_sysguard_interval = gmcf->interval;

    return NGX_CONF_OK;
}


static void *
ngx_http_sysguard_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_sysguard_conf_t  *glcf;

    glcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_sysguard_conf_t));
    if (glcf == NULL) {
        return NULL;
    }

    glcf->enable = NGX_CONF_UNSET;
    glcf->mode = NGX_CONF_UNSET_UINT;
    glcf->log_level = NGX_CONF_UNSET_UINT;

    glcf->load = NGX_CONF_UNSET_UINT;
    glcf->cpu_usage = NGX_CONF_UNSET_UINT;
    glcf->cpu_period = NGX_CONF_UNSET_MSEC;
    glcf->swapratio = NGX_CONF_UNSET_UINT;
    glcf->mem_free = NGX_CONF_UNSET_SIZE;
    glcf->rt = NGX_CONF_UNSET_UINT;
    glcf->rt_period = NGX_CONF_UNSET;

    return glcf;
}


static char *
ngx_http_sysguard_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_sysguard_conf_t  *prev = parent;
    ngx_http_sysguard_conf_t  *conf = child;

    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_uint_value(conf->mode, prev->mode,
                              NGX_HTTP_SYSGUARD_MODE_OR);
    ngx_conf_merge_uint_value(conf->log_level, prev->log_level, NGX_LOG_WARN);

    ngx_conf_merge_uint_value(conf->load, prev->load, NGX_CONF_UNSET_UINT);
    ngx_conf_merge_str_value(conf->load_action, prev->load_action, "");

    ngx_conf_merge_uint_value(conf->cpu_usage, prev->cpu_usage,
                              NGX_CONF_UNSET_UINT);
    ngx_conf_merge_msec_value(conf->cpu_period, prev->cpu_period,
                              NGX_CONF_UNSET_MSEC);
    ngx_conf_merge_str_value(conf->cpu_action, prev->cpu_action, "");

    ngx_conf_merge_uint_value(conf->swapratio, prev->swapratio,
                              NGX_CONF_UNSET_UINT);
    ngx_conf_merge_size_value(conf->mem_free, prev->mem_free,
                              NGX_CONF_UNSET_SIZE);
    ngx_conf_merge_str_value(conf->mem_action, prev->mem_action, "");

    ngx_conf_merge_msec_value(conf->rt, prev->rt, NGX_CONF_UNSET_UINT);
    ngx_conf_merge_value(conf->rt_period, prev->rt_period, 10);
    ngx_conf_merge_str_value(conf->rt_action, prev->rt_action, "");

    if (conf->rt_ring == NULL) {
        conf->rt_ring = prev->rt_ring;
    }

    if (conf->enable && conf->rt != NGX_CONF_UNSET_UINT) {
        if (conf->rt_period < 1
            || conf->rt_period > NGX_HTTP_SYSGUARD_RT_SLOTS)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"sysguard_rt\" period must be within "
                               "1..%d seconds", NGX_HTTP_SYSGUARD_RT_SLOTS);
            return NGX_CONF_ERROR;
        }

        if (conf->rt_ring == NULL) {
            conf->rt_ring = ngx_pcalloc(cf->pool,
                                        sizeof(ngx_http_sysguard_rt_ring_t));
            if (conf->rt_ring == NULL) {
                return NGX_CONF_ERROR;
            }

            conf->rt_ring->nr_slots = NGX_HTTP_SYSGUARD_RT_SLOTS;
        }
    }

    /*
     * set the per-process activation flags here: the configuration is
     * parsed in the master only and the workers inherit these flags
     */

    if (conf->enable) {
        ngx_http_sysguard_active = 1;

        if (conf->load != NGX_CONF_UNSET_UINT
            || conf->cpu_usage != NGX_CONF_UNSET_UINT
            || conf->swapratio != NGX_CONF_UNSET_UINT
            || conf->mem_free != NGX_CONF_UNSET_SIZE)
        {
            ngx_http_sysguard_need_stats = 1;
        }
    }

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_sysguard_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_sysguard_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_sysguard_log_handler;

    return NGX_OK;
}


/* read a procfs file into buf, return the number of bytes read or NGX_ERROR */

static ssize_t
ngx_http_sysguard_read_file(u_char *path, u_char *buf, size_t size,
    ngx_log_t *log)
{
    ssize_t   n;
    ngx_fd_t  fd;

    fd = ngx_open_file(path, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);

    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "sysguard: ngx_open_file(\"%s\") failed", path);
        return NGX_ERROR;
    }

    n = ngx_read_fd(fd, buf, size);

    if (n == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "sysguard: ngx_read_fd(\"%s\") failed", path);
    }

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "sysguard: ngx_close_file(\"%s\") failed", path);
    }

    return n;
}


/* locate "name:" in a /proc/meminfo snapshot and parse the integer value */

static ngx_int_t
ngx_http_sysguard_meminfo_field(u_char *buf, size_t n, u_char *name,
    ngx_int_t *value)
{
    u_char  *p, *last;
    size_t   len;

    len = ngx_strlen(name);
    last = buf + n;
    p = buf;

    while (p + len <= last) {

        if (ngx_strncmp(p, name, len) == 0) {
            p += len;

            if (p >= last || *p != ':') {
                return NGX_DECLINED;
            }

            p++;

            while (p < last && (*p == ' ' || *p == '\t')) {
                p++;
            }

            /*
             * parse the digits manually: ngx_atoi() would fail on the
             * trailing " kB" suffix of /proc/meminfo lines
             */

            *value = 0;

            while (p < last && *p >= '0' && *p <= '9') {
                *value = *value * 10 + (*p - '0');
                p++;
            }

            return NGX_OK;
        }

        p++;
    }

    return NGX_DECLINED;
}


/* parse the 1-minute load average from /proc/loadavg (value * 1000) */

static ngx_int_t
ngx_http_sysguard_get_load1(ngx_log_t *log)
{
    u_char   buf[64];
    ssize_t  n;
    size_t   consumed;
    ngx_int_t  load1;

    n = ngx_http_sysguard_read_file((u_char *) "/proc/loadavg", buf,
                                    sizeof(buf), log);
    if (n == NGX_ERROR || n == 0) {
        return NGX_ERROR;
    }

    load1 = ngx_http_sysguard_atofp(buf, (size_t) n, 1000, &consumed);

    if (load1 == NGX_ERROR || consumed == 0) {
        ngx_log_error(NGX_LOG_ALERT, log, 0,
                      "sysguard: failed to parse /proc/loadavg");
        return NGX_ERROR;
    }

    return load1;
}


/* parse /proc/meminfo: available memory in KB and swap usage in percent */

static ngx_int_t
ngx_http_sysguard_get_meminfo(ngx_int_t *mem_free, ngx_int_t *swap_ratio,
    ngx_log_t *log)
{
    u_char   buf[4096];
    ssize_t  n;
    ngx_int_t  rc, avail, freemem, swaptotal, swapfree;

    n = ngx_http_sysguard_read_file((u_char *) "/proc/meminfo", buf,
                                    sizeof(buf), log);
    if (n == NGX_ERROR || n == 0) {
        return NGX_ERROR;
    }

    *mem_free = NGX_ERROR;
    *swap_ratio = NGX_ERROR;

    /* prefer MemAvailable, fall back to MemFree on old kernels */

    rc = ngx_http_sysguard_meminfo_field(buf, (size_t) n,
                                         (u_char *) "MemAvailable", &avail);
    if (rc == NGX_OK) {
        *mem_free = avail;

    } else {
        rc = ngx_http_sysguard_meminfo_field(buf, (size_t) n,
                                             (u_char *) "MemFree", &freemem);
        if (rc == NGX_OK) {
            *mem_free = freemem;
        }
    }

    rc = ngx_http_sysguard_meminfo_field(buf, (size_t) n,
                                         (u_char *) "SwapTotal", &swaptotal);
    if (rc != NGX_OK) {
        swaptotal = 0;
    }

    rc = ngx_http_sysguard_meminfo_field(buf, (size_t) n,
                                         (u_char *) "SwapFree", &swapfree);
    if (rc != NGX_OK) {
        swapfree = 0;
    }

    if (swaptotal <= 0) {
        /* no swap configured, never triggered */
        *swap_ratio = 0;

    } else if (swapfree >= 0 && swapfree <= swaptotal) {
        *swap_ratio = (swaptotal - swapfree) * 100 / swaptotal;
    }

    return NGX_OK;
}


/* compute the cpu usage in percent from two /proc/stat snapshots */

static ngx_int_t
ngx_http_sysguard_get_cpuusage(ngx_log_t *log)
{
    u_char          buf[512];
    ssize_t         n;
    u_char         *p, *last;
    ngx_uint_t      i, k;
    ngx_int_t       usage;
    unsigned long   val, busy, total, pre_busy, pre_total;
    unsigned long   d_busy, d_total;

    n = ngx_http_sysguard_read_file((u_char *) "/proc/stat", buf,
                                    sizeof(buf), log);
    if (n == NGX_ERROR || n <= 4) {
        ngx_log_error(NGX_LOG_ALERT, log, 0,
                      "sysguard: cpu: read /proc/stat failed, n=%z", n);
        return NGX_ERROR;
    }

    /* the first line looks like "cpu  user nice system idle iowait ..." */

    p = buf + 3;          /* skip "cpu" */
    last = buf + n;

    for (i = 0; i < NGX_HTTP_SYSGUARD_CPU_FIELDS; i++) {

        while (p < last && (*p == ' ' || *p == '\t')) {
            p++;
        }

        if (p >= last || *p < '0' || *p > '9') {
            break;
        }

        val = 0;

        while (p < last && *p >= '0' && *p <= '9') {
            val = val * 10 + (*p - '0');
            p++;
        }

        ngx_http_sysguard_cur_cpu[i] = val;
    }

    if (i < 4) {
        /* need at least user, nice, system, idle */
        ngx_log_error(NGX_LOG_ALERT, log, 0,
                      "sysguard: cpu: parsed only %ui fields", i);
        return NGX_ERROR;
    }

    busy = 0;
    total = 0;

    for (k = 0; k < i; k++) {
        total += ngx_http_sysguard_cur_cpu[k];
    }

    busy = total;

    /* idle and iowait count as non-busy time */
    busy -= ngx_http_sysguard_cur_cpu[3];

    if (i > 4) {
        busy -= ngx_http_sysguard_cur_cpu[4];
    }

    if (ngx_http_sysguard_cpu_ready == 0) {
        for (k = 0; k < i; k++) {
            ngx_http_sysguard_pre_cpu[k] = ngx_http_sysguard_cur_cpu[k];
        }

        ngx_http_sysguard_cpu_ready = 1;

        /* no previous snapshot to diff against yet */
        return NGX_ERROR;
    }

    d_total = 0;

    for (k = 0; k < i; k++) {
        d_total += ngx_http_sysguard_cur_cpu[k] - ngx_http_sysguard_pre_cpu[k];
    }

    pre_busy = 0;
    pre_total = 0;

    for (k = 0; k < i; k++) {
        pre_total += ngx_http_sysguard_pre_cpu[k];
    }

    pre_busy = pre_total - ngx_http_sysguard_pre_cpu[3];

    if (i > 4) {
        pre_busy -= ngx_http_sysguard_pre_cpu[4];
    }

    d_busy = busy - pre_busy;

    for (k = 0; k < i; k++) {
        ngx_http_sysguard_pre_cpu[k] = ngx_http_sysguard_cur_cpu[k];
    }

    if (d_total == 0 || d_busy > d_total) {
        ngx_log_error(NGX_LOG_ALERT, log, 0,
                      "sysguard: cpu: bad delta, d_total=%ul d_busy=%ul",
                      d_total, d_busy);
        return NGX_ERROR;
    }

    usage = (ngx_int_t) (d_busy * 100 / d_total);

    return usage;
}


/* sample all the system indicators into the per-worker cache */

static void
ngx_http_sysguard_update_stats(ngx_log_t *log)
{
    ngx_http_sysguard_stats_t  *st;

    st = &ngx_http_sysguard_stats;

    st->load1 = ngx_http_sysguard_get_load1(log);
    st->cpu_usage = ngx_http_sysguard_get_cpuusage(log);

    if (ngx_http_sysguard_get_meminfo(&st->mem_free, &st->swap_ratio, log)
        == NGX_ERROR)
    {
        st->mem_free = NGX_ERROR;
        st->swap_ratio = NGX_ERROR;
    }

    st->stamp = ngx_time();

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, log, 0,
                   "sysguard: stats: load1=%d cpu=%d%% memfree=%dKB "
                   "swap=%d%%",
                   st->load1, st->cpu_usage, st->mem_free, st->swap_ratio);
}


static void
ngx_http_sysguard_timer(ngx_event_t *ev)
{
    ngx_http_sysguard_update_stats(ev->log);

    ngx_add_timer(ev, ngx_http_sysguard_interval);
}


static ngx_int_t
ngx_http_sysguard_init_process(ngx_cycle_t *cycle)
{
    ngx_event_t  *ev;

    if (ngx_http_sysguard_active == 0) {
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "sysguard: enable sysguard, interval: %Mms",
                  ngx_http_sysguard_interval);

    if (ngx_http_sysguard_need_stats) {
        /* take an immediate sample so that the cache is valid on startup */
        ngx_http_sysguard_update_stats(cycle->log);
    }

    ev = &ngx_http_sysguard_timer_event;
    ngx_memzero(ev, sizeof(ngx_event_t));
    ev->handler = ngx_http_sysguard_timer;
    ev->log = cycle->log;

    ngx_memzero(&ngx_http_sysguard_dummy_conn, sizeof(ngx_connection_t));
    ngx_http_sysguard_dummy_conn.fd = (ngx_socket_t) -1;
    ev->data = &ngx_http_sysguard_dummy_conn;

    ngx_add_timer(ev, ngx_http_sysguard_interval);

    return NGX_OK;
}


/* average response time in milliseconds over the configured period window;
 * NGX_ERROR if the window contains no samples */

static ngx_int_t
ngx_http_sysguard_avg_rt(ngx_http_sysguard_conf_t *glcf)
{
    ngx_http_sysguard_rt_ring_t   *ring;
    ngx_http_sysguard_rt_node_t   *node;
    time_t                         now, cutoff;
    ngx_uint_t                     i, total, requests;

    ring = glcf->rt_ring;

    if (ring == NULL) {
        return NGX_ERROR;
    }

    now = ngx_time();
    cutoff = now - glcf->rt_period;

    total = 0;
    requests = 0;

    for (i = 0; i < ring->nr_slots; i++) {
        node = &ring->slots[i];

        if (node->stamp < cutoff || node->requests == 0) {
            continue;
        }

        total += node->total_ms;
        requests += node->requests;
    }

    if (requests == 0) {
        return NGX_ERROR;
    }

    return (ngx_int_t) (total / requests);
}


/* pick the action url of the first triggered indicator */

static ngx_str_t *
ngx_http_sysguard_action(ngx_http_sysguard_conf_t *glcf,
    ngx_uint_t load_trigger, ngx_uint_t cpu_trigger, ngx_uint_t mem_trigger,
    ngx_uint_t rt_trigger)
{
    if (load_trigger && glcf->load_action.len) {
        return &glcf->load_action;
    }

    if (cpu_trigger && glcf->cpu_action.len) {
        return &glcf->cpu_action;
    }

    if (mem_trigger && glcf->mem_action.len) {
        return &glcf->mem_action;
    }

    if (rt_trigger && glcf->rt_action.len) {
        return &glcf->rt_action;
    }

    return NULL;
}


static void
ngx_http_sysguard_log_trigger(ngx_http_request_t *r,
    ngx_http_sysguard_conf_t *glcf, ngx_uint_t load_trigger,
    ngx_uint_t cpu_trigger, ngx_uint_t mem_trigger, ngx_uint_t rt_trigger,
    ngx_int_t avg_rt)
{
    u_char                       reason[NGX_MAX_ERROR_STR];
    u_char                      *p;
    ngx_http_sysguard_stats_t   *st;

    st = &ngx_http_sysguard_stats;

    p = ngx_snprintf(reason, sizeof(reason), "sysguard: %V is degraded by:",
                     &r->uri);

    if (load_trigger && st->load1 >= 0) {
        p = ngx_snprintf(p, sizeof(reason) - (p - reason),
                         " load(%.3f/%.3f)",
                         st->load1 / 1000.0, glcf->load / 1000.0);
    }

    if (cpu_trigger && st->cpu_usage >= 0) {
        p = ngx_snprintf(p, sizeof(reason) - (p - reason),
                         " cpu(%d/%ui)",
                         st->cpu_usage, glcf->cpu_usage);
    }

    if (mem_trigger) {
        if (st->mem_free >= 0
            && glcf->mem_free != NGX_CONF_UNSET_SIZE)
        {
            p = ngx_snprintf(p, sizeof(reason) - (p - reason),
                             " mem(free=%dKB/%uz)",
                             st->mem_free, glcf->mem_free / 1024);
        }

        if (st->swap_ratio >= 0
            && glcf->swapratio != NGX_CONF_UNSET_UINT)
        {
            p = ngx_snprintf(p, sizeof(reason) - (p - reason),
                             " swap(%d/%ui)",
                             st->swap_ratio, glcf->swapratio);
        }
    }

    if (rt_trigger && avg_rt > 0) {
        p = ngx_snprintf(p, sizeof(reason) - (p - reason),
                         " rt(%d/%Mms)", avg_rt, glcf->rt);
    }

    /* ngx_snprintf() does not NUL-terminate the buffer */

    *p = '\0';

    ngx_log_error(glcf->log_level, r->connection->log, 0, "%s", reason);
}


static ngx_int_t
ngx_http_sysguard_handler(ngx_http_request_t *r)
{
    ngx_http_sysguard_conf_t  *glcf;
    ngx_http_sysguard_stats_t *st;
    ngx_str_t                 *action;
    ngx_table_elt_t           *h;
    ngx_uint_t                 load_trigger, cpu_trigger, mem_trigger;
    ngx_uint_t                 rt_trigger, nconf, ntrigger;
    ngx_int_t                  avg_rt;

    glcf = ngx_http_get_module_loc_conf(r, ngx_http_sysguard_module);

    if (glcf->enable == 0) {
        return NGX_DECLINED;
    }

    st = &ngx_http_sysguard_stats;

    load_trigger = 0;
    cpu_trigger = 0;
    mem_trigger = 0;
    rt_trigger = 0;
    nconf = 0;
    avg_rt = NGX_ERROR;

    if (glcf->load != NGX_CONF_UNSET_UINT) {
        nconf++;

        if (st->stamp && st->load1 >= 0
            && st->load1 > (ngx_int_t) glcf->load)
        {
            load_trigger = 1;
        }
    }

    if (glcf->cpu_usage != NGX_CONF_UNSET_UINT) {
        nconf++;

        if (st->stamp && st->cpu_usage >= 0
            && st->cpu_usage > (ngx_int_t) glcf->cpu_usage)
        {
            cpu_trigger = 1;
        }
    }

    if (glcf->swapratio != NGX_CONF_UNSET_UINT
        || glcf->mem_free != NGX_CONF_UNSET_SIZE)
    {
        nconf++;

        if (st->stamp) {

            if (glcf->swapratio != NGX_CONF_UNSET_UINT
                && st->swap_ratio >= 0
                && st->swap_ratio > (ngx_int_t) glcf->swapratio)
            {
                mem_trigger = 1;
            }

            if (glcf->mem_free != NGX_CONF_UNSET_SIZE
                && st->mem_free >= 0
                && (size_t) st->mem_free * 1024 < glcf->mem_free)
            {
                mem_trigger = 1;
            }
        }
    }

    if (glcf->rt != NGX_CONF_UNSET_UINT) {
        nconf++;

        avg_rt = ngx_http_sysguard_avg_rt(glcf);

        if (avg_rt != NGX_ERROR && avg_rt > (ngx_int_t) glcf->rt) {
            rt_trigger = 1;
        }
    }

    ntrigger = load_trigger + cpu_trigger + mem_trigger + rt_trigger;

    if (ntrigger == 0) {
        return NGX_DECLINED;
    }

    if (glcf->mode == NGX_HTTP_SYSGUARD_MODE_AND && ntrigger != nconf) {
        /* "and" requires every configured indicator to be exceeded */
        return NGX_DECLINED;
    }

    ngx_http_sysguard_log_trigger(r, glcf, load_trigger, cpu_trigger,
                                  mem_trigger, rt_trigger, avg_rt);

    action = ngx_http_sysguard_action(glcf, load_trigger, cpu_trigger,
                                      mem_trigger, rt_trigger);

    if (action != NULL) {

        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        h->hash = 1;
        ngx_str_set(&h->key, "Location");
        h->value = *action;

        ngx_log_error(glcf->log_level, r->connection->log, 0,
                      "sysguard: redirect to \"%V\"", action);

        return NGX_HTTP_MOVED_TEMPORARILY;
    }

    return NGX_HTTP_SERVICE_UNAVAILABLE;
}


/* accumulate the response time of the main request into the RT ring */

static ngx_int_t
ngx_http_sysguard_log_handler(ngx_http_request_t *r)
{
    ngx_http_sysguard_conf_t     *glcf;
    ngx_http_sysguard_rt_ring_t  *ring;
    ngx_http_sysguard_rt_node_t  *node;
    ngx_uint_t                    ms0, ms1, ms;
    ngx_int_t                     off;
    time_t                        sec;

    if (r != r->main) {
        /* subrequests would distort the average */
        return NGX_OK;
    }

    glcf = ngx_http_get_module_loc_conf(r, ngx_http_sysguard_module);

    if (glcf->enable == 0 || glcf->rt == NGX_CONF_UNSET_UINT) {
        return NGX_OK;
    }

    ring = glcf->rt_ring;

    if (ring == NULL) {
        return NGX_OK;
    }

    /* the response time in milliseconds */

    ms0 = (ngx_uint_t) ngx_cached_time->sec * 1000 + ngx_cached_time->msec;
    ms1 = (ngx_uint_t) r->start_sec * 1000 + r->start_msec;

    ms = (ms0 > ms1) ? ms0 - ms1 : 0;

    sec = ngx_time();

    /*
     * move the current pointer to the slot of the current second and
     * clear every slot passed on the way, so that stale samples never
     * leak into the average
     */

    off = (ngx_int_t) (sec - ring->slots[ring->current].stamp);

    if (off > 0) {

        if (off > (ngx_int_t) ring->nr_slots) {
            /* everything is outdated, cycle through all the slots */
            off = (ngx_int_t) ring->nr_slots;
        }

        while (off--) {
            ring->current = (ring->current + 1) % ring->nr_slots;
            node = &ring->slots[ring->current];
            ngx_memzero(node, sizeof(ngx_http_sysguard_rt_node_t));
        }
    }

    node = &ring->slots[ring->current];

    if (node->stamp == 0) {
        node->stamp = sec;
    }

    node->total_ms += ms;
    node->requests++;

    return NGX_OK;
}
