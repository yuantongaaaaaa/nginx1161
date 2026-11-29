
/*
 * Copyright (C) 2026 nginx1161
 */


/*
 * ngx_http_concat_module: 将多个静态文件合并为单个 HTTP 响应。
 *
 * 典型场景：浏览器需要加载多个 CSS/JS 文件时，通过 concat 合并为单个
 * 请求，减少 TCP 连接数和请求延迟（HTTP/1.x 下效果尤为明显）。
 *
 * 请求格式：/path/??file1.css,file2.css,file3.css?v=12345
 *   - location 的 URI 必须以 '/' 结尾（如 location /static/ { concat on; }）
 *   - 参数部分以 '?' 开头，即 URL 中出现连续的 '??'
 *     nginx 解析时第一个 '?' 是 URI/args 分隔符，第二个 '?' 成为
 *     r->args 的首字符，以此区分普通请求和 concat 请求
 *   - 文件之间用 ',' 分隔
 *   - 可选的版本串（如 ?v=12345）不参与文件名解析，仅用于缓存刷新
 *
 * 指令说明：
 *   concat on | off;                     启用/禁用（默认 off）
 *   concat_types mime-type ...;          允许合并的 MIME 类型列表
 *                                        默认：text/css text/javascript
 *                                              application/javascript
 *                                              application/x-javascript
 *   concat_unique on | off;              on 时要求所有文件 Content-Type 一致（默认 on）
 *   concat_max_files number;             单次请求最大文件数（默认 10）
 *   concat_delimiter string;             文件之间插入的分隔符（默认空）
 *   concat_ignore_file_error on | off;   on 时忽略单个文件的 404/403（默认 off）
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* location 级别配置结构体 */
typedef struct {
    ngx_flag_t    enable;             /* concat on/off：是否启用合并 */
    ngx_flag_t    unique;             /* concat_unique on/off：是否要求类型一致 */
    ngx_flag_t    ignore_file_error;  /* concat_ignore_file_error on/off：是否忽略文件错误 */
    ngx_uint_t    max_files;          /* concat_max_files：最大文件数 */
    ngx_str_t     delimiter;          /* concat_delimiter：文件间分隔符 */

    ngx_hash_t    types;              /* concat_types 编译后的哈希表（用于快速查找） */
    ngx_array_t  *types_keys;         /* concat_types 原始配置数组（用于 merge 阶段构建哈希） */
} ngx_http_concat_loc_conf_t;


/*
 * concat_types 未显式配置时使用的默认 MIME 类型列表。
 * 以 ngx_null_string 结尾，供 ngx_http_set_default_types 遍历。
 */
static ngx_str_t  ngx_http_concat_default_types[] = {
    ngx_string("text/css"),
    ngx_string("text/javascript"),
    ngx_string("application/javascript"),
    ngx_string("application/x-javascript"),
    ngx_null_string
};


static void *ngx_http_concat_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_concat_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_concat_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_concat_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_concat_add_path(ngx_http_request_t *r,
    ngx_array_t *uris, ngx_uint_t max_files, ngx_str_t *path,
    u_char *p, u_char *v);


static ngx_command_t  ngx_http_concat_commands[] = {

    /*
     * concat on|off
     * 在 location 块中启用文件合并功能。
     * 只有启用后，形如 /path/??a.css,b.css 的请求才会被本模块处理。
     */
    { ngx_string("concat"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, enable),
      NULL },

    /*
     * concat_types mime-type ...
     * 指定允许参与合并的 MIME 类型。
     * 不在列表中的文件类型会导致整个请求返回 400。
     * 支持 '*' 通配符表示允许所有类型。
     * 未配置时使用默认列表（text/css、text/javascript 等）。
     */
    { ngx_string("concat_types"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_types_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, types_keys),
      NULL },

    /*
     * concat_unique on|off
     * on（默认）：要求本次请求中所有文件的 Content-Type 必须完全一致，
     *             混合类型（如 CSS + JS）返回 400。
     * off：允许混合类型，响应的 Content-Type 取最后一个文件的类型。
     */
    { ngx_string("concat_unique"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, unique),
      NULL },

    /*
     * concat_max_files number
     * 单次 concat 请求允许合并的最大文件数，超出返回 400。
     * 默认值 10，防止恶意构造大量文件路径耗尽服务器资源。
     */
    { ngx_string("concat_max_files"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, max_files),
      NULL },

    /*
     * concat_delimiter string
     * 在相邻文件内容之间插入的分隔符字符串。
     * 常见用法：concat_delimiter "\n"; 确保 JS 文件之间换行分隔，
     * 避免最后一行注释影响下一个文件。
     */
    { ngx_string("concat_delimiter"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, delimiter),
      NULL },

    /*
     * concat_ignore_file_error on|off
     * on：当某个文件返回 404 或 403 时，跳过该文件继续处理其余文件，
     *     最终响应只包含成功打开的文件内容。
     * off（默认）：任意文件打开失败则整个请求返回对应错误码。
     */
    { ngx_string("concat_ignore_file_error"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_concat_loc_conf_t, ignore_file_error),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_concat_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_concat_init,                  /* postconfiguration：注册 handler */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_concat_create_loc_conf,       /* create location configuration */
    ngx_http_concat_merge_loc_conf         /* merge location configuration */
};


ngx_module_t  ngx_http_concat_module = {
    NGX_MODULE_V1,
    &ngx_http_concat_module_ctx,           /* module context */
    ngx_http_concat_commands,              /* module directives */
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
 * 模块初始化（postconfiguration 阶段调用）。
 *
 * 将 ngx_http_concat_handler 注册到 NGX_HTTP_CONTENT_PHASE。
 * CONTENT_PHASE 的 handler 按数组顺序依次调用：
 *   - 满足 concat 条件时处理请求并返回 NGX_OK/错误码
 *   - 不满足条件时返回 NGX_DECLINED，由后续的静态文件 handler 继续处理
 */
static ngx_int_t
ngx_http_concat_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_CONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_concat_handler;

    return NGX_OK;
}


/*
 * 将一个相对路径片段追加到 root 路径后，加入 uris 数组。
 *
 * 参数说明：
 *   path      - root 路径前缀（如 /var/www/static/）
 *   v         - 当前片段在 r->args 中的起始指针
 *   p         - 当前片段的结束指针（指向 ',' 或 '?' 字符）
 *   max_files - 允许的最大文件数
 *   uris      - 输出：完整文件路径数组
 *
 * 处理步骤：
 *   1. 检查文件数量是否已达上限
 *   2. 分配缓冲区，先复制 root 路径前缀
 *   3. 对相对路径片段做 URL 解码（%XX → 原始字节）
 *   4. 校验解码后的路径不含独立的 '..' 段（防目录穿越攻击）
 *   5. 将完整路径（以 '\0' 结尾）压入 uris 数组
 */
static ngx_int_t
ngx_http_concat_add_path(ngx_http_request_t *r, ngx_array_t *uris,
    ngx_uint_t max_files, ngx_str_t *path, u_char *p, u_char *v)
{
    u_char     *dst, *src, *c, *end;
    size_t      len;
    ngx_str_t  *uri;

    /* 文件数量超过 concat_max_files 限制，返回 400 */
    if (uris->nelts >= max_files) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "concat: too many files (max %ui)", max_files);
        return NGX_HTTP_BAD_REQUEST;
    }

    len = p - v;
    if (len == 0) {
        /* 空片段（如连续逗号 ',,'），直接跳过 */
        return NGX_OK;
    }

    uri = ngx_array_push(uris);
    if (uri == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /*
     * 分配路径缓冲区：
     * root 路径长度 + 相对路径原始长度（URL 解码后长度 <= 原始长度）+ '\0'
     */
    uri->data = ngx_pnalloc(r->pool, path->len + len + 1);
    if (uri->data == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* 复制 root 路径前缀（如 /var/www/static/） */
    dst = ngx_cpymem(uri->data, path->data, path->len);

    /* 对相对路径片段做 URL 解码，结果追加到 dst */
    src = v;
    ngx_unescape_uri(&dst, &src, len, NGX_UNESCAPE_URI);

    uri->len = dst - uri->data;
    uri->data[uri->len] = '\0';   /* open_file_cache 需要以 '\0' 结尾的路径 */

    /*
     * 路径安全校验：禁止包含独立的 '..' 路径段，防止目录穿越攻击。
     * 独立 '..' 段的判定条件：
     *   - 前面是 '/' 或位于路径开头
     *   - 后面是 '/' 或位于路径结尾
     * 例如：阻止 "../../etc/passwd"，允许 "file..name.css"（非独立段）
     */
    end = uri->data + uri->len;

    for (c = uri->data; c < end; c++) {

        if (c[0] == '.' && c + 1 < end && c[1] == '.') {

            if ((c == uri->data || c[-1] == '/')
                && (c + 2 == end || c[2] == '/'))
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "concat: path traversal blocked \"%V\"", uri);
                return NGX_HTTP_BAD_REQUEST;
            }
        }
    }

    return NGX_OK;
}


/*
 * concat 请求处理主函数（注册在 CONTENT_PHASE）。
 *
 * 整体流程：
 *   前置检查 → 解析文件列表 → 逐文件打开并构造 buf 链 → 设置响应头 → 输出过滤链发送
 *
 * 返回值：
 *   NGX_DECLINED  - 不满足 concat 条件，交由后续 handler（如静态文件）处理
 *   NGX_OK        - 响应已发送
 *   NGX_HTTP_*    - 对应 HTTP 错误码
 */
static ngx_int_t
ngx_http_concat_handler(ngx_http_request_t *r)
{
    off_t                        length;         /* 响应体总长度 = 所有文件大小 + 分隔符总长 */
    size_t                       root, last_len; /* root: map_uri_to_path 返回的 root 长度
                                                    last_len: 上一个文件的 content-type 长度（unique 校验用） */
    time_t                       last_modified;  /* 所有文件中最新的 mtime，用作 Last-Modified 响应头 */
    u_char                      *p, *v, *e, *last, *last_type;
    ngx_int_t                    rc;
    ngx_str_t                   *uri, *filename, path;  /* path: root 路径前缀；filename: 当前文件完整路径 */
    ngx_buf_t                   *b;              /* 当前正在构造的 buf（文件 buf 或分隔符 buf） */
    ngx_uint_t                   i, j, level;
    ngx_flag_t                   timestamp;      /* 1 = 当前正在解析版本串（?v=xxx），该段不作为文件名处理 */
    ngx_array_t                  uris;           /* 解析出的文件路径列表（ngx_str_t 数组） */
    ngx_chain_t                  out, **last_out, *cl;  /* out: 输出链表头；last_out: 链表尾指针的指针 */
    ngx_open_file_info_t         of;             /* open_file_cache 返回的文件元信息（fd/size/mtime 等） */
    ngx_http_core_loc_conf_t    *ccf;
    ngx_http_concat_loc_conf_t  *clcf;

    /*
     * 1) 只处理 URI 以 '/' 结尾的请求。
     *    concat 的典型配置是 location /static/ { concat on; }，
     *    请求 /static/??a.css,b.css 时 r->uri = "/static/"，以 '/' 结尾。
     *    普通静态文件请求（如 /static/a.css）不以 '/' 结尾，直接 DECLINED。
     */
    if (r->uri.data[r->uri.len - 1] != '/') {
        return NGX_DECLINED;
    }

    /* 2) 只允许 GET 和 HEAD 方法，其他方法（POST 等）不处理 */
    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_DECLINED;
    }

    /* 3) 读取本 location 的 concat 配置，未启用则不处理 */
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_concat_module);

    if (!clcf->enable) {
        return NGX_DECLINED;
    }

    /*
     * 4) 检查 r->args 格式：必须以 '?' 开头且长度 >= 2。
     *
     *    nginx 解析 URL 时，第一个 '?' 是 URI 与 args 的分隔符，
     *    args 部分从第一个 '?' 之后开始。对于 concat 请求：
     *      URL:  /static/??a.css,b.css
     *      r->uri:  "/static/"
     *      r->args: "?a.css,b.css"   ← 第二个 '?' 成为 args 的首字符
     *
     *    因此 r->args.data[0] == '?' 是 concat 请求的标志。
     */
    if (r->args.len < 2 || r->args.data[0] != '?') {
        return NGX_DECLINED;
    }

    /* 5) 丢弃请求体（GET/HEAD 通常无 body，但保持处理流程一致性） */
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    /*
     * 6) 将 r->uri 映射为本地文件系统路径前缀（root 路径）。
     *    例如：uri="/static/" + root="/var/www" → path="/var/www/static/"
     *    返回值 last 指向 path 缓冲区中 root 部分之后的位置。
     */
    last = ngx_http_map_uri_to_path(r, &path, &root, 0);
    if (last == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* 只保留 root 路径前缀（截断 URI 对应的部分，后续由 add_path 追加文件名） */
    path.len = last - path.data;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http concat root: \"%V\"", &path);

    /* 7) 获取 core 模块配置，open_file_cache 参数需要从中读取 */
    ccf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    /* 8) 初始化文件路径数组，预分配 8 个槽位（超过时自动扩容） */
#if (NGX_SUPPRESS_WARN)
    ngx_memzero(&uris, sizeof(ngx_array_t));
#endif

    if (ngx_array_init(&uris, r->pool, 8, sizeof(ngx_str_t)) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /*
     * 9) 解析 r->args，提取文件路径列表。
     *
     *    解析规则：
     *    - ',' 分隔多个文件路径片段
     *    - '?' 之后的内容是版本串（如 ?v=12345），不参与文件名解析
     *    - 版本串状态由 timestamp 标志控制
     *
     *    示例：r->args = "?a.css,b.css?v=123"
     *      p 从 args.data+1（即 'a'）开始扫描
     *      遇到 ',' → 将 "a.css" 加入 uris
     *      遇到 '?' → 将 "b.css" 加入 uris，timestamp=1（进入版本串状态）
     *      版本串 "v=123" 被忽略
     */
    e = r->args.data + r->args.len;

    for (p = r->args.data + 1, v = p, timestamp = 0; p != e; p++) {

        if (*p == ',') {
            /*
             * 遇到逗号：将 v..p 之间的内容作为一个文件路径片段。
             * 跳过条件：
             *   - p == v：空片段（如连续逗号 ',,'）
             *   - timestamp == 1：当前在版本串中，逗号是版本串的一部分
             */
            if (p == v || timestamp == 1) {
                v = p + 1;
                timestamp = 0;
                continue;
            }

            rc = ngx_http_concat_add_path(r, &uris, clcf->max_files,
                                          &path, p, v);
            if (rc != NGX_OK) {
                return rc;
            }

            v = p + 1;   /* 下一个片段从逗号之后开始 */

        } else if (*p == '?') {
            /*
             * 遇到 '?'：将前面的文件片段加入 uris，然后进入版本串状态。
             * 若已在版本串状态（timestamp==1），再遇到 '?' 视为普通字符，
             * 只更新 v 指针（版本串内部可以有 '?'）。
             */
            if (timestamp == 1) {
                v = p;
                continue;
            }

            rc = ngx_http_concat_add_path(r, &uris, clcf->max_files,
                                          &path, p, v);
            if (rc != NGX_OK) {
                return rc;
            }

            v = p;
            timestamp = 1;   /* 进入版本串状态，后续内容不作为文件名 */
        }
    }

    /*
     * 循环结束后处理最后一个片段：
     * 若最后一段不在版本串状态（timestamp==0）且非空，则作为文件路径加入。
     * 例如：args="?a.css,b.css" → 最后一段 "b.css" 在此处加入。
     *       args="?a.css?v=1"   → 最后一段是版本串，timestamp==1，不加入。
     */
    if (p - v > 0 && timestamp == 0) {
        rc = ngx_http_concat_add_path(r, &uris, clcf->max_files, &path, p, v);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    /*
     * 10) 遍历每个文件，执行以下操作：
     *     10.1  从文件名推导扩展名，设置 r->exten
     *     10.2  调用 ngx_http_set_content_type 根据扩展名设置 Content-Type
     *     10.3  校验 Content-Type 是否在 concat_types 允许列表内
     *     10.4  concat_unique 校验：所有文件类型必须一致
     *     10.5  通过 open_file_cache 打开文件（复用 fd/stat 缓存）
     *     10.6  构造文件类型 buf（in_file=1），串入输出链表
     *     10.7  在相邻文件之间插入分隔符 buf（memory=1）
     *     10.8  累加总长度，记录最新 mtime
     */
    last_modified = 0;
    last_len = 0;
    last_out = NULL;
    b = NULL;
    last_type = NULL;
    length = 0;

    /* 初始化 out 链表头，避免所有文件被跳过时使用未初始化的值 */
    ngx_memzero(&out, sizeof(ngx_chain_t));

    uri = uris.elts;

    for (i = 0; i < uris.nelts; i++) {

        filename = uri + i;

        /*
         * 10.1) 重置 r->exten，然后从文件名中推导扩展名。
         *
         * 【重要】必须在每次迭代开始时重置，否则无扩展名的文件
         * （如 README）会沿用上一个文件的 exten，导致 Content-Type 错误。
         *
         * 从文件名末尾向前扫描，找到第一个 '.'（且前一个字符不是 '/'），
         * '.' 之后的部分即为扩展名。遇到 '/' 则停止（说明没有扩展名）。
         */
        r->exten.len = 0;
        r->exten.data = NULL;

        for (j = filename->len - 1; j > 1; j--) {
            if (filename->data[j] == '.' && filename->data[j - 1] != '/') {
                r->exten.len = filename->len - j - 1;
                r->exten.data = &filename->data[j + 1];
                break;
            } else if (filename->data[j] == '/') {
                break;
            }
        }

        /*
         * 10.2) 根据扩展名设置 Content-Type。
         *
         * ngx_http_set_content_type 内部检查 content_type.len != 0 时直接返回，
         * 所以每次迭代前必须先将其清零，才能重新根据当前文件的扩展名查找类型。
         */
        r->headers_out.content_type.len = 0;

        if (ngx_http_set_content_type(r) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        /*
         * 将 content_type_lowcase 置 NULL，强制 ngx_http_test_content_type
         * 重新计算当前 Content-Type 的小写形式和哈希值。
         *
         * 原因：ngx_http_set_content_type 只设置 content_type 和 content_type_len，
         * 不设置 lowcase（除非 exten 含大写字母）。置 NULL 后 test_content_type
         * 会分配新缓冲区并填充 lowcase 和 hash，供后续 unique 校验使用。
         */
        r->headers_out.content_type_lowcase = NULL;

        /*
         * 10.3) 校验 Content-Type 是否在 concat_types 允许列表内。
         *
         * ngx_http_test_content_type 返回值：
         *   NULL      - 类型不在允许列表内
         *   (void*)4  - types 哈希为空（concat_types * 通配符），允许所有类型
         *   其他      - 指向匹配的 ngx_hash_key_t，允许该类型
         */
        if (ngx_http_test_content_type(r, &clcf->types) == NULL) {
            return NGX_HTTP_BAD_REQUEST;
        }

        /*
         * 10.4) concat_unique 校验：要求所有文件的 Content-Type 完全一致。
         *
         * 比较方式：先比长度，再比小写字符串内容（content_type_lowcase）。
         * last_type 指向上一个迭代中 test_content_type 分配的 lowcase 缓冲区，
         * 该缓冲区在 r->pool 中，整个请求期间有效。
         */
        if (clcf->unique) {

            if (i > 0
                && (last_len != r->headers_out.content_type_len
                    || (last_type != NULL
                        && r->headers_out.content_type_lowcase != NULL
                        && ngx_memcmp(last_type,
                                      r->headers_out.content_type_lowcase,
                                      last_len) != 0)))
            {
                return NGX_HTTP_BAD_REQUEST;
            }

            last_len = r->headers_out.content_type_len;
            last_type = r->headers_out.content_type_lowcase;
        }

        /*
         * 10.5) 通过 open_file_cache 打开文件。
         *
         * open_file_cache 是 nginx 的文件元信息缓存，可避免重复 stat/open 系统调用。
         * 参数从 core loc conf 中继承（read_ahead、directio、cache valid 等）。
         */
        ngx_memzero(&of, sizeof(ngx_open_file_info_t));

        of.read_ahead = ccf->read_ahead;
        of.directio = ccf->directio;
        of.valid = ccf->open_file_cache_valid;
        of.min_uses = ccf->open_file_cache_min_uses;
        of.errors = ccf->open_file_cache_errors;
        of.events = ccf->open_file_cache_events;

        if (ngx_open_cached_file(ccf->open_file_cache, filename, &of,
                                 r->pool)
            != NGX_OK)
        {
            /* 打开失败：根据 errno 映射到对应的 HTTP 错误码 */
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
                level = NGX_LOG_ERR;
                rc = NGX_HTTP_FORBIDDEN;
                break;

            default:
                level = NGX_LOG_CRIT;
                rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
                break;
            }

            if (rc != NGX_HTTP_NOT_FOUND || ccf->log_not_found) {
                ngx_log_error(level, r->connection->log, of.err,
                              "%s \"%V\" failed", of.failed, filename);
            }

            /*
             * concat_ignore_file_error on：忽略 404/403 错误，
             * 跳过当前文件继续处理后续文件（最终响应只包含成功打开的文件）。
             */
            if (clcf->ignore_file_error
                && (rc == NGX_HTTP_NOT_FOUND || rc == NGX_HTTP_FORBIDDEN))
            {
                continue;
            }

            return rc;
        }

        /* 10.6) 只接受普通文件，目录/设备文件等返回 404 */
        if (!of.is_file) {
            ngx_log_error(NGX_LOG_CRIT, r->connection->log, ngx_errno,
                          "\"%V\" is not a regular file", filename);

            if (clcf->ignore_file_error) {
                continue;
            }

            return NGX_HTTP_NOT_FOUND;
        }

        /* 10.7) 空文件（size==0）直接跳过，不加入输出链，不占 Content-Length */
        if (of.size == 0) {
            continue;
        }

        /*
         * 10.8) 累加文件长度，并记录所有文件中最新的 mtime。
         *
         * Last-Modified 取最新 mtime 的原因：
         * 浏览器用 If-Modified-Since 做条件请求时，只要任意一个文件被修改，
         * 就应该返回新内容（而不是 304），所以取最大值是正确语义。
         */
        length += of.size;

        if (last_out == NULL) {
            /* 第一个成功打开的文件，直接记录其 mtime */
            last_modified = of.mtime;
        } else {
            if (of.mtime > last_modified) {
                last_modified = of.mtime;
            }
        }

        /*
         * 10.9) 构造文件类型 buf。
         *
         * in_file=1 表示 buf 内容在磁盘文件中，nginx 输出过滤链会
         * 使用 sendfile（零拷贝）或 read+write 将文件内容发送给客户端。
         * file_pos=0, file_last=of.size 表示发送整个文件。
         */
        b = ngx_pcalloc(r->pool, sizeof(ngx_buf_t));
        if (b == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b->file = ngx_pcalloc(r->pool, sizeof(ngx_file_t));
        if (b->file == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b->file_pos = 0;
        b->file_last = of.size;
        b->in_file = b->file_last ? 1 : 0;
        b->file->fd = of.fd;
        b->file->name = *filename;
        b->file->log = r->connection->log;
        b->file->directio = of.is_directio;

        /*
         * 10.10) 将文件 buf 串入输出链表。
         *
         * 第一个文件直接使用栈上的 out 结构（避免额外分配），
         * 后续文件通过 ngx_alloc_chain_link 分配链表节点追加。
         * last_out 始终指向"最后一个节点的 next 指针的地址"，
         * 便于 O(1) 追加新节点。
         */
        if (last_out == NULL) {
            out.buf = b;
            out.next = NULL;
            last_out = &out.next;

        } else {
            cl = ngx_alloc_chain_link(r->pool);
            if (cl == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            cl->buf = b;
            cl->next = NULL;
            *last_out = cl;
            last_out = &cl->next;
        }

        /*
         * 10.11) 在相邻文件之间插入分隔符 buf。
         *
         * 跳过条件：
         *   - 当前是最后一个文件（i+1 == uris.nelts）：末尾不加分隔符
         *   - 未配置分隔符（delimiter.len == 0）
         *
         * 分隔符是内存 buf（memory=1），直接引用配置字符串，不做拷贝。
         * 注意：delimiter 内容在 cf->pool 中，整个进程生命周期内有效。
         */
        if (i + 1 == uris.nelts || clcf->delimiter.len == 0) {
            continue;
        }

        b = ngx_pcalloc(r->pool, sizeof(ngx_buf_t));
        if (b == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b->pos = clcf->delimiter.data;
        b->last = b->pos + clcf->delimiter.len;
        b->memory = 1;   /* 内容在内存中（非文件），直接引用配置字符串 */

        length += clcf->delimiter.len;

        cl = ngx_alloc_chain_link(r->pool);
        if (cl == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        cl->buf = b;
        cl->next = NULL;
        *last_out = cl;
        last_out = &cl->next;
    }

    /*
     * 11) 设置响应头。
     *
     * status=200：concat 请求成功时固定返回 200（不支持 Range 请求）。
     * content_length_n：所有文件大小 + 分隔符总长，用于 Content-Length 头。
     * last_modified_time：所有文件中最新的 mtime，用于 Last-Modified 头。
     */
    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = length;
    r->headers_out.last_modified_time = last_modified;

    /*
     * 若所有文件都被跳过（空文件或 ignore_file_error 生效），
     * b 仍为 NULL，此时只发送响应头（200 + Content-Length: 0）。
     */
    if (b == NULL) {
        r->header_only = 1;
    }

    /* 12) 发送响应头（经过 header 过滤链处理，如 gzip、chunked 等） */
    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    /*
     * 13) 标记最后一个 buf 为 last_buf/last_in_chain。
     *
     * last_buf=1 通知输出过滤链：这是响应体的最后一个 buf，
     * 过滤链可以在此处做收尾工作（如 flush、finalize chunked 编码等）。
     *
     * 注意：b 此时指向最后一个成功加入链表的 buf（文件 buf 或分隔符 buf）。
     */
    if (b != NULL) {
        b->last_in_chain = 1;
        b->last_buf = 1;
    }

    /*
     * 14) 通过输出过滤链发送合并后的响应体。
     *
     * out 链表结构（以 3 个文件 + 分隔符为例）：
     *   [file1 buf] → [delimiter buf] → [file2 buf] → [delimiter buf] → [file3 buf(last_buf=1)]
     *
     * nginx 输出过滤链会依次处理每个 buf：
     *   - in_file buf：使用 sendfile 零拷贝发送
     *   - memory buf：直接写入 socket
     */
    return ngx_http_output_filter(r, &out);
}


/*
 * 创建 location 级别配置结构体。
 *
 * 使用 ngx_pcalloc 将内存清零，然后对需要 NGX_CONF_UNSET 语义的字段
 * 显式赋值为 UNSET，以便 merge 阶段区分"未配置"和"配置为 0/off"。
 */
static void *
ngx_http_concat_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_concat_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_concat_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * ngx_pcalloc 已将以下字段初始化为 0/NULL：
     *   conf->delimiter = { 0, NULL }
     *   conf->types     = { 0, NULL }（哈希表未构建）
     *   conf->types_keys = NULL
     *
     * 以下字段需要显式设置为 UNSET，供 merge 阶段判断是否继承父级配置。
     */
    conf->enable = NGX_CONF_UNSET;
    conf->unique = NGX_CONF_UNSET;
    conf->ignore_file_error = NGX_CONF_UNSET;
    conf->max_files = NGX_CONF_UNSET_UINT;

    return conf;
}


/*
 * 合并 location 级别配置（子级继承父级的未配置项）。
 *
 * 合并规则：
 *   - 子级已配置（非 UNSET）：使用子级的值
 *   - 子级未配置：继承父级的值
 *   - 父级也未配置：使用括号中的默认值
 */
static char *
ngx_http_concat_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_concat_loc_conf_t *prev = parent;
    ngx_http_concat_loc_conf_t *conf = child;

    /* concat on/off，默认 off（不启用） */
    ngx_conf_merge_value(conf->enable, prev->enable, 0);

    /* concat_unique on/off，默认 on（要求类型一致，防止混合 CSS+JS 导致浏览器解析错误） */
    ngx_conf_merge_value(conf->unique, prev->unique, 1);

    /* concat_ignore_file_error on/off，默认 off（任意文件失败则整个请求失败） */
    ngx_conf_merge_value(conf->ignore_file_error, prev->ignore_file_error, 0);

    /* concat_max_files，默认 10（防止恶意构造大量文件路径） */
    ngx_conf_merge_uint_value(conf->max_files, prev->max_files, 10);

    /* concat_delimiter，默认空字符串（文件之间不插入任何内容） */
    ngx_conf_merge_str_value(conf->delimiter, prev->delimiter, "");

    /*
     * 合并 concat_types 哈希表。
     *
     * ngx_http_merge_types 处理逻辑：
     *   - 子级配置了 concat_types：用子级的 types_keys 构建哈希
     *   - 子级未配置、父级配置了：继承父级的哈希
     *   - 均未配置：用 ngx_http_concat_default_types 构建默认哈希
     *   - types_keys == (void*)-1（concat_types *）：允许所有类型，不构建哈希
     */
    if (ngx_http_merge_types(cf, &conf->types_keys, &conf->types,
                             &prev->types_keys, &prev->types,
                             ngx_http_concat_default_types)
        != NGX_CONF_OK)
    {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}
