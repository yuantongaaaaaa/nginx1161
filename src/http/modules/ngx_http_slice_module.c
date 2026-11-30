
/*
 * Copyright (C) yuantong
 *
 * the slice module: serves a byte-range slice of a large local file,
 * the range is given by two querystring arguments (defaults: begin/end)
 *
 *   GET /data/big.mp3?begin=1024&end=2048
 *
 * optionally prepends a header and/or appends a footer to every slice
 * (or only to the first/last slice), which is useful for audio live
 * channels that fetch a big file piece by piece.
 *
 * NOTE: nginx upstream also has an ngx_http_slice_filter_module whose
 *       directive is named "slice" as well (it splits a proxied
 *       response into subrequests).  That module is disabled by
 *       default in this tree (HTTP_SLICE=NO, --with-http_slice_module
 *       to enable), the two must not be enabled at the same time.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


typedef struct {
    ngx_flag_t               slice;          /* slice on|off */
    ngx_str_t                begin;          /* slice_start_arg, default "begin" */
    ngx_str_t                end;            /* slice_end_arg, default "end" */
    ngx_str_t                header;         /* slice_header, prepended content */
    ngx_str_t                footer;         /* slice_footer, appended content */
    ngx_flag_t               header_first;   /* on: header only in first slice */
    ngx_flag_t               footer_last;    /* on: footer only in last slice */
} ngx_http_slice_loc_conf_t;


static ngx_int_t ngx_http_slice_handler(ngx_http_request_t *r);
static void *ngx_http_slice_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_slice_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_slice_init(ngx_conf_t *cf);


static ngx_command_t  ngx_http_slice_commands[] = {

    { ngx_string("slice"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, slice),
      NULL },

    { ngx_string("slice_start_arg"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, begin),
      NULL },

    { ngx_string("slice_end_arg"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, end),
      NULL },

    { ngx_string("slice_header"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, header),
      NULL },

    { ngx_string("slice_footer"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, footer),
      NULL },

    { ngx_string("slice_header_first"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, header_first),
      NULL },

    { ngx_string("slice_footer_last"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_slice_loc_conf_t, footer_last),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_slice_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_slice_init,                   /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_slice_create_loc_conf,        /* create location configuration */
    ngx_http_slice_merge_loc_conf          /* merge location configuration */
};


ngx_module_t  ngx_http_slice_module = {
    NGX_MODULE_V1,
    &ngx_http_slice_module_ctx,            /* module context */
    ngx_http_slice_commands,               /* module directives */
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


static ngx_int_t
ngx_http_slice_handler(ngx_http_request_t *r)
{
    u_char                    *last;
    off_t                      begin, end, len;
    size_t                     root;
    ngx_int_t                  rc;
    ngx_uint_t                 level, i, add_header, add_footer;
    ngx_str_t                  path, value;
    ngx_log_t                 *log;
    ngx_buf_t                 *b;
    ngx_chain_t                out[3];
    ngx_open_file_info_t       of;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_slice_loc_conf_t *slcf;

    slcf = ngx_http_get_module_loc_conf(r, ngx_http_slice_module);

    /* [1] 未开启 slice 时直接放行，交给 static/index 等后续 handler */
    if (!slcf->slice) {
        return NGX_DECLINED;
    }

    /* [2] 切片只服务于 GET/HEAD 下载类请求 */
    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    /* [3] URI 以 '/' 结尾说明是目录请求，交给 index/autoindex 处理 */
    if (r->uri.data[r->uri.len - 1] == '/') {
        return NGX_DECLINED;
    }

    /* [4] GET/HEAD 不应携带请求体，直接丢弃避免无谓读取 */
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    /* [5] 将 URI 映射为磁盘真实路径（root/alias 计算后的结果） */
    last = ngx_http_map_uri_to_path(r, &path, &root, 0);
    if (last == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    log = r->connection->log;

    path.len = last - path.data;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http slice filename: \"%V\"", &path);

    /* [6] 复用 core 模块的 open_file_cache/read_ahead/directio 配置 */
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    ngx_memzero(&of, sizeof(ngx_open_file_info_t));

    of.read_ahead = clcf->read_ahead;
    of.directio = clcf->directio;
    of.valid = clcf->open_file_cache_valid;
    of.min_uses = clcf->open_file_cache_min_uses;
    of.errors = clcf->open_file_cache_errors;
    of.events = clcf->open_file_cache_events;

    /* 与 static 模块保持一致，支持 disable_symlinks 安全选项 */
    if (ngx_http_set_disable_symlinks(r, clcf, &path, &of) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* [7] 打开/stat 文件失败时按 errno 映射 404/403/500 */
    if (ngx_open_cached_file(clcf->open_file_cache, &path, &of, r->pool)
        != NGX_OK)
    {
        switch (of.err) {

        case 0:
            return NGX_HTTP_INTERNAL_SERVER_ERROR;

        case NGX_ENOENT:
        case NGX_ENOTDIR:
        case NGX_ENAMETOOLONG:

            level = NGX_LOG_ERR;
            rc = NGX_HTTP_NOT_FOUND;
            break;

        case NGX_EACCES:
#if (NGX_HAVE_OPENAT)
        case NGX_EMLINK:
        case NGX_ELOOP:
#endif

            level = NGX_LOG_ERR;
            rc = NGX_HTTP_FORBIDDEN;
            break;

        default:

            level = NGX_LOG_CRIT;
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        if (rc != NGX_HTTP_NOT_FOUND || clcf->log_not_found) {
            ngx_log_error(level, log, of.err,
                          "%s \"%s\" failed", of.failed, path.data);
        }

        return rc;
    }

    /* [8] 目录请求交给后续 static handler（它会做补 '/' 的 301 跳转）；
     *     注意 fd 已由 ngx_open_cached_file 注册进 pool cleanup，
     *     这里绝不能手动 close，否则请求结束时会双重关闭 */
    if (of.is_dir) {
        return NGX_DECLINED;
    }

#if !(NGX_WIN32) /* the not regular files are probably Unix specific */

    if (!of.is_file) {
        ngx_log_error(NGX_LOG_CRIT, log, 0,
                      "\"%s\" is not a regular file", path.data);

        return NGX_HTTP_NOT_FOUND;
    }

#endif

    r->root_tested = !r->error_page;

    /* [9] 默认切片区间为整个文件 [0, size) */
    begin = 0;
    end = of.size;

    /* [10] 从 querystring 解析起止偏移，参数名可通过
     *      slice_start_arg/slice_end_arg 配置，默认 begin/end */
    if (r->args.len) {

        if (ngx_http_arg(r, slcf->begin.data, slcf->begin.len, &value)
            == NGX_OK)
        {
            begin = ngx_atoof(value.data, value.len);

            /* 非法或越界时宽松回退到文件开头 */
            if (begin == NGX_ERROR || begin >= of.size) {
                begin = 0;
            }
        }

        if (ngx_http_arg(r, slcf->end.data, slcf->end.len, &value) == NGX_OK) {
            end = ngx_atoof(value.data, value.len);

            /* 非法或越界时宽松回退到文件末尾 */
            if (end == NGX_ERROR || end > of.size) {
                end = of.size;
            }
        }
    }

    /* [11] end < begin 视为无效区间，回退为读到文件尾 */
    if (end < begin) {
        end = of.size;
    }

    /* [12] 判断本次响应是否附加 header/footer：
     *      header_first=on  -> 仅首片(begin==0)附加 header
     *      header_first=off -> 每一片都附加 header
     *      footer_last=on   -> 仅尾片(end==size)附加 footer
     *      footer_last=off  -> 每一片都附加 footer
     *      注意：Content-Length 计算与输出链拼接必须共用这两个结果，
     *      否则声明长度与实际 body 不一致会造成协议错误 */
    add_header = (slcf->header.len && !(begin && slcf->header_first))
                 ? 1 : 0;

    add_footer = (slcf->footer.len && !(end != of.size && slcf->footer_last))
                 ? 1 : 0;

    /* [13] 响应体总长 = 文件切片 + header(可选) + footer(可选)；
     *      空切片(begin==end)时只发响应头 */
    len = (end == begin) ? 0 : ((end - begin)
            + (add_header ? (off_t) slcf->header.len : 0)
            + (add_footer ? (off_t) slcf->footer.len : 0));

    log->action = "sending slice to client";

    /* [14] 200 OK + Content-Length + Last-Modified + Content-Type；
     *      有意不设置 ETag：切片内容不等于整个文件，
     *      给出整文件语义的 ETag 反而会误导 If-Range/If-None-Match 缓存协商 */
    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = len;
    r->headers_out.last_modified_time = of.mtime;

    if (ngx_http_set_content_type(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* [15] 长度为 0 时只发响应头，不带 body */
    if (len == 0) {
        r->header_only = 1;
        return ngx_http_send_header(r);
    }

    /* 允许 range 过滤器在切片结果上再做二次区间切分 */
    r->allow_ranges = 1;

    /* [16] header 是配置里的小段内容，用 memory buf 挂在链表头部 */
    if (add_header) {
        b = ngx_calloc_buf(r->pool);
        if (b == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b->pos = slcf->header.data;
        b->last = slcf->header.data + slcf->header.len;
        b->memory = 1;

        out[0].buf = b;
        out[0].next = &out[1];

        i = 0;

    } else {
        i = 1;
    }

    /* [17] 切片主体使用 file buf（file_pos/file_last 指定区间），
     *      不读入内存，由输出过滤链走 sendfile 零拷贝发送；
     *      所有内存必须在发响应头之前分配好 */
    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->file = ngx_pcalloc(r->pool, sizeof(ngx_file_t));
    if (b->file == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* [18] 先发送响应头；HEAD 请求 header_only=1 到此为止 */
    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    /* [19] 设置要发送的文件区间 [begin, end) */
    b->file_pos = begin;
    b->file_last = end;

    b->in_file = b->file_last ? 1 : 0;
    /* 子请求场景下不能标记 last_buf */
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    b->file->fd = of.fd;
    b->file->name = path;
    b->file->log = log;
    b->file->directio = of.is_directio;

    out[1].buf = b;
    out[1].next = NULL;

    /* [20] footer 用 memory buf 挂在链表末尾，
     *      并把 last_buf/last_in_chain 标记从文件 buf 移到 footer 上 */
    if (add_footer) {
        b = ngx_calloc_buf(r->pool);
        if (b == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b->pos = slcf->footer.data;
        b->last = slcf->footer.data + slcf->footer.len;
        b->memory = 1;
        b->last_buf = (r == r->main) ? 1 : 0;
        b->last_in_chain = 1;

        out[2].buf = b;
        out[2].next = NULL;

        out[1].buf->last_buf = 0;
        out[1].buf->last_in_chain = 0;
        out[1].next = &out[2];
    }

    /* [21] 交给输出过滤链：header(可选) + 文件切片 + footer(可选) */
    return ngx_http_output_filter(r, &out[i]);
}


static void *
ngx_http_slice_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_slice_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_slice_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /* slice/header_first/footer_last 为 flag，置 -1 表示"未配置"，
     * 其余字符串由 ngx_pcalloc 清零，merge 时再填默认值 */
    conf->slice = NGX_CONF_UNSET;
    conf->header_first = NGX_CONF_UNSET;
    conf->footer_last = NGX_CONF_UNSET;

    return conf;
}


static char *
ngx_http_slice_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_slice_loc_conf_t  *prev = parent;
    ngx_http_slice_loc_conf_t  *conf = child;

    /* 默认关闭切片功能 */
    ngx_conf_merge_value(conf->slice, prev->slice, 0);

    /* 起止偏移的参数名默认 begin/end */
    ngx_conf_merge_str_value(conf->begin, prev->begin, "begin");
    ngx_conf_merge_str_value(conf->end, prev->end, "end");

    /* header/footer 默认为空串，即不附加 */
    ngx_conf_merge_str_value(conf->header, prev->header, "");
    ngx_conf_merge_str_value(conf->footer, prev->footer, "");

    /* 默认每一片都附加 header/footer */
    ngx_conf_merge_value(conf->header_first, prev->header_first, 0);
    ngx_conf_merge_value(conf->footer_last, prev->footer_last, 0);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_slice_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    /* 注册到 CONTENT phase：slice off 时 handler 返回 NGX_DECLINED，
     * 请求会继续落到 static 等后续 content handler */
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_CONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_slice_handler;

    return NGX_OK;
}
