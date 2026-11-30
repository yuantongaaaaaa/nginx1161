/*
 * ngx_http_trim_filter_module - 删除 HTML/JS/CSS 中的注释与重复空白字符
 *
 * 参考 Tengine 的 trim filter 设计, 以 output body filter + 流式状态机实现:
 *   trim on|off       开启 HTML 压缩(删注释/折叠空白, 保留 pre/textarea 等)
 *   trim_js on|off    开启 JS 压缩(删注释/压缩空行与缩进, 保留单个换行防 ASI)
 *   trim_css on|off   开启 CSS 压缩(删注释/折叠空白)
 *   trim_types ...    指定按 HTML 处理的 MIME 类型(默认 text/html)
 *
 * 关键设计点:
 *   1. 所有状态机状态都保存在请求 ctx 中, 注释/标签/字符串可以安全跨 buf;
 *   2. JS 的正则字面量通过"前一个有效字符 + 关键字"启发式识别, 避免把
 *      /re\/gex/ 中的 "//" 误判成行注释而删坏代码;
 *   3. JS/CSS 的块注释是 token 分隔符, 删除后补一个空格防止标识符粘连;
 *      HTML 注释本身不渲染, 直接整体删除;
 *   4. IE 条件注释 <!--[if ...]> ... <![endif]--> 原样保留;
 *   5. 响应长度会变化: header filter 中清除 Content-Length/ETag 并禁用
 *      Range; 模块注册在 HTTP_FILTER 段 headers filter 之后, 保证执行顺序
 *      为 copy -> trim -> ... -> gzip -> write, 即先压缩空白再 gzip。
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* trim 处理模式(由响应 Content-Type 决定) */
#define NGX_HTTP_TRIM_HTML  0
#define NGX_HTTP_TRIM_JS    1
#define NGX_HTTP_TRIM_CSS   2

/* r->buffered 中的空闲位(0x01/0x02/0x04 已被 ssi/sub/copy 占用):
 * 持有未发完的输出时置位, 保证写事件会被重新调度, 否则代理场景会卡死 */
#define NGX_HTTP_TRIM_BUFFERED  0x08


/* HTML 主状态机状态 */
enum {
    HTML_NORMAL = 0,        /* 普通文本: 折叠连续空白 */
    HTML_SPACE,             /* 已遇到空白, 待输出单个空格 */
    HTML_TAG_OPEN,          /* 刚读入 '<' */
    HTML_BANG,              /* 刚读入 '<!' */
    HTML_BANG_DASH,         /* 刚读入 '<!-' */
    HTML_TAG_NAME,          /* 正在读取标签名 */
    HTML_TAG,               /* 标签内部(属性区) */
    HTML_TAG_SPACE,         /* 标签内连续空白 */
    HTML_TAG_SQUOTE,        /* 单引号属性值: 原样保留 */
    HTML_TAG_DQUOTE,        /* 双引号属性值: 原样保留 */
    HTML_COMMENT_CHECK1,    /* "<!--" 后期望 '[' (条件注释探测) */
    HTML_COMMENT_CHECK2,    /* 期望 'i' */
    HTML_COMMENT_CHECK3,    /* 期望 'f' */
    HTML_COMMENT,           /* 注释正文 */
    HTML_COMMENT_DASH,      /* 注释中读入一个 '-' */
    HTML_COMMENT_DASH2,     /* 注释中读入 "--", 期望 '>' 结束 */
    HTML_RAW,               /* pre/textarea/未启用trim的script/style: 原样保留 */
    HTML_RAW_CLOSE,         /* RAW 区已匹配到闭合标签名, 校验分隔符 */
    HTML_SCRIPT,            /* <script> 内容: 交给 JS 子状态机 */
    HTML_SCRIPT_CLOSE,      /* 已匹配 "</script", 校验分隔符 */
    HTML_STYLE,             /* <style> 内容: 交给 CSS 子状态机 */
    HTML_STYLE_CLOSE        /* 已匹配 "</style", 校验分隔符 */
};

/* JS 子状态机状态 */
enum {
    JS_NORMAL = 0,          /* 普通代码 */
    JS_SLASH,               /* 读入 '/', 待定: 注释/正则/除号 */
    JS_LINE_COMMENT,        /* // 行注释: 丢弃, 但保留结尾换行(ASI) */
    JS_BLOCK_COMMENT,       /* 块注释正文 */
    JS_BLOCK_STAR,          /* 块注释中读入 '*', 期望 '/' 结束 */
    JS_SQUOTE,              /* '...' 字符串: 原样保留 */
    JS_DQUOTE,              /* "..." 字符串: 原样保留 */
    JS_TEMPLATE,            /* `...` 模板串: 原样保留(含换行) */
    JS_ESCAPE,              /* 字符串/字符类中的 '\' 转义 */
    JS_REGEX,               /* /.../ 正则字面量: 原样保留 */
    JS_REGEX_ESCAPE,        /* 正则中的 '\' 转义 */
    JS_REGEX_CLASS          /* 正则字符类 [...]: 内部 '/' 不是结束符 */
};

/* CSS 子状态机状态 */
enum {
    CSS_NORMAL = 0,         /* 普通规则 */
    CSS_SLASH,              /* 读入 '/', 待定是否块注释 */
    CSS_COMMENT,            /* 块注释正文 */
    CSS_COMMENT_STAR,       /* 注释中读入 '*', 期望 '/' 结束 */
    CSS_SQUOTE,             /* '...' 字符串: 原样保留 */
    CSS_DQUOTE,             /* "..." 字符串: 原样保留 */
    CSS_ESCAPE              /* 字符串中的 '\' 转义 */
};


/* 模块 location 配置 */
typedef struct {
    ngx_flag_t   trim;          /* HTML 压缩开关 */
    ngx_flag_t   trim_js;       /* JS 压缩开关 */
    ngx_flag_t   trim_css;      /* CSS 压缩开关 */
    ngx_array_t *types_keys;    /* trim_types 指令收集的 MIME 列表 */
    ngx_hash_t   types;         /* 合并后的 MIME -> 模式 查找哈希 */
} ngx_http_trim_loc_conf_t;


/* 每请求上下文: 全部状态机状态, 保证跨 buf 续接 */
typedef struct {
    ngx_uint_t   mode;          /* NGX_HTTP_TRIM_HTML/JS/CSS */
    ngx_uint_t   state;         /* HTML 主状态机当前状态 */
    ngx_uint_t   js_state;      /* JS 子状态机当前状态 */
    ngx_uint_t   css_state;     /* CSS 子状态机当前状态 */
    ngx_uint_t   next_state;    /* 标签 '>' 之后要进入的状态 */
    ngx_uint_t   saved_state;   /* 转义结束后要恢复的状态 */
    ngx_uint_t   closing;       /* 当前是闭合标签 </xxx> */
    ngx_uint_t   preserve;      /* 条件注释: 整段原样保留 */
    ngx_uint_t   trim_js;       /* 冗余保存开关, 供状态机使用 */
    ngx_uint_t   trim_css;

    ngx_uint_t   js_space;      /* JS: 上一个输出是空格(折叠连续空格) */
    ngx_uint_t   js_newline;    /* JS: 上一个输出是换行(折叠空行) */
    ngx_uint_t   js_plain_slash;/* JS: 强制 '/' 按普通字符处理(闭合标签探测中) */
    ngx_uint_t   js_prev;       /* JS: 上一个有效字符, 用于正则启发式 */
    ngx_uint_t   css_space;     /* CSS: 有 pending 空格 */
    ngx_uint_t   css_prev;      /* CSS: 上一个输出字符 */

    u_char      *out_pos;       /* 当前输出 buf 的写指针 */

    u_char       tag[16];       /* 正在读取的标签名(小写) */
    ngx_uint_t   tag_len;
    u_char       word[16];      /* JS: 最近一个标识符, 用于正则关键字判断 */
    ngx_uint_t   word_len;

    const char  *lookfor;       /* RAW/script/style 区的闭合标签, 如 "</pre" */
    ngx_uint_t   lookfor_len;
    ngx_uint_t   lookfor_pos;   /* 闭合标签已匹配长度 */

    ngx_chain_t *busy;          /* 已交给下游但尚未发完的输出 buf */
    ngx_chain_t *free;          /* 已发完可复用的 buf/链节点 */
} ngx_http_trim_ctx_t;


static ngx_int_t ngx_http_trim_header_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_trim_body_filter(ngx_http_request_t *r,
    ngx_chain_t *in);
static ngx_int_t ngx_http_trim_filter_init(ngx_conf_t *cf);
static void *ngx_http_trim_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_trim_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);

static void ngx_http_trim_html_char(ngx_http_trim_ctx_t *ctx, u_char c);
static void ngx_http_trim_js_char(ngx_http_trim_ctx_t *ctx, u_char c);
static void ngx_http_trim_css_char(ngx_http_trim_ctx_t *ctx, u_char c);


static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;
static ngx_http_output_body_filter_pt    ngx_http_next_body_filter;


/* JS 常见 MIME 类型(trim_js on 时自动加入) */
static ngx_str_t ngx_http_trim_js_types[] = {
    ngx_string("application/javascript"),
    ngx_string("text/javascript"),
    ngx_string("application/x-javascript"),
    ngx_null_string
};


static ngx_command_t ngx_http_trim_filter_commands[] = {

    { ngx_string("trim"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_trim_loc_conf_t, trim),
      NULL },

    { ngx_string("trim_js"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_trim_loc_conf_t, trim_js),
      NULL },

    { ngx_string("trim_css"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_trim_loc_conf_t, trim_css),
      NULL },

    { ngx_string("trim_types"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_types_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_trim_loc_conf_t, types_keys),
      &ngx_http_html_default_types[0] },

      ngx_null_command
};


static ngx_http_module_t ngx_http_trim_filter_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_trim_filter_init,             /* postconfiguration: 挂载过滤器 */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_trim_create_loc_conf,         /* create location configuration */
    ngx_http_trim_merge_loc_conf           /* merge location configuration */
};


ngx_module_t ngx_http_trim_filter_module = {
    NGX_MODULE_V1,
    &ngx_http_trim_filter_module_ctx,      /* module context */
    ngx_http_trim_filter_commands,         /* module directives */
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


/* 输出一个字符(输出只会变短, 缓冲区按输入大小+余量分配) */
static ngx_inline void
ngx_http_trim_emit(ngx_http_trim_ctx_t *ctx, u_char c)
{
    *ctx->out_pos++ = c;
}


static ngx_inline ngx_int_t
ngx_http_trim_is_space(u_char c)
{
    return (c == ' ' || c == '\t' || c == '\n' || c == '\r');
}


/*
 * JS 正则启发式: 判断当前 '/' 是否可能是正则字面量的开始。
 * 规则: 前一个有效字符是运算符/分隔符, 或前一个标识符是 return 等
 * 关键字时, '/' 视为正则; 否则视为除号。
 * 误判为正则时只是"原样输出、少压缩", 不会破坏代码; 反之则可能把
 * 正则里的 "//" 当注释删除, 所以这里宁可偏向正则。
 */
static ngx_int_t
ngx_http_trim_js_regex_ahead(ngx_http_trim_ctx_t *ctx)
{
    static const char *kw[] = {
        "return", "typeof", "instanceof", "in", "of", "new", "delete",
        "void", "throw", "case", "do", "else", "yield", "await", NULL
    };

    ngx_int_t  i;

    /* 闭合标签 "</script" 探测期间强制按普通字符处理 */
    if (ctx->js_plain_slash) {
        return 0;
    }

    /* 响应/脚本块开头 */
    if (ctx->js_prev == 0) {
        return 1;
    }

    /* 前一个词是关键字: 如 return /re/.test(x) */
    if (ctx->word_len > 0 && ctx->word_len < 15) {
        ctx->word[ctx->word_len] = '\0';
        for (i = 0; kw[i]; i++) {
            if (ngx_strcmp(ctx->word, kw[i]) == 0) {
                return 1;
            }
        }
    }

    switch (ctx->js_prev) {
    case '(': case ',': case '=': case ':': case '[': case '!':
    case '&': case '|': case '?': case '{': case '}': case ';':
    case '+': case '-': case '*': case '%': case '~': case '^':
    case '<': case '>':
        return 1;
    }

    return 0;
}


/*
 * JS 子状态机: 逐字符处理。
 * 压缩策略(保证 ASI 语义安全):
 *   - 连续空格/制表符折叠为一个空格, 行首缩进删除;
 *   - 连续换行折叠为一个换行(删空行), 单个换行必须保留;
 *   - '\r' 统一按换行处理(\r\n 折叠为一个 \n);
 *   - 行注释删除但保留结尾换行; 块注释替换为一个空格(token 分隔);
 *   - 字符串/模板串/正则字面量内容原样保留。
 */
static void
ngx_http_trim_js_char(ngx_http_trim_ctx_t *ctx, u_char c)
{
    for ( ;; ) {

        switch (ctx->js_state) {

        case JS_NORMAL:
            if (c == ' ' || c == '\t') {
                /* 行首缩进直接丢弃, 其余折叠为单个空格 */
                if (!ctx->js_space && !ctx->js_newline) {
                    ngx_http_trim_emit(ctx, ' ');
                    ctx->js_space = 1;
                }
                return;
            }

            if (c == '\n' || c == '\r') {
                /* 保留单个换行(ASI 依赖), 折叠空行 */
                if (!ctx->js_newline) {
                    ngx_http_trim_emit(ctx, '\n');
                    ctx->js_newline = 1;
                }
                ctx->js_space = 0;
                return;
            }

            if (c == '/') {
                /* 暂不输出, 等下一个字符判定注释/正则/除号;
                 * 注意不能重置空白折叠标志(尚未输出任何字符) */
                ctx->js_state = JS_SLASH;
                return;
            }

            ctx->js_space = 0;
            ctx->js_newline = 0;

            if (c == '\'' || c == '"' || c == '`') {
                ngx_http_trim_emit(ctx, c);
                ctx->js_state = (c == '\'') ? JS_SQUOTE
                                : (c == '"') ? JS_DQUOTE : JS_TEMPLATE;
                ctx->word_len = 0;
                return;
            }

            ngx_http_trim_emit(ctx, c);
            ctx->js_prev = c;

            /* 记录最近的标识符, 供正则关键字启发式使用 */
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '$')
            {
                if (ctx->word_len < 15) {
                    ctx->word[ctx->word_len++] = c;
                }

            } else {
                ctx->word_len = 0;
            }
            return;

        case JS_SLASH:
            if (c == '/') {
                ctx->js_state = JS_LINE_COMMENT;
                ctx->word_len = 0;
                return;
            }

            if (c == '*') {
                ctx->js_state = JS_BLOCK_COMMENT;
                ctx->word_len = 0;
                return;
            }

            if (ngx_http_trim_js_regex_ahead(ctx)) {
                /* 判定为正则字面量: 输出 '/' 后进入正则状态 */
                ngx_http_trim_emit(ctx, '/');
                ctx->js_space = 0;
                ctx->js_newline = 0;
                ctx->js_state = JS_REGEX;
                continue;
            }

            /* 普通除号: 输出 '/' 并重新处理当前字符 */
            ngx_http_trim_emit(ctx, '/');
            ctx->js_space = 0;
            ctx->js_newline = 0;
            ctx->js_prev = '/';
            ctx->word_len = 0;
            ctx->js_state = JS_NORMAL;
            continue;

        case JS_LINE_COMMENT:
            if (c == '\n' || c == '\r') {
                /* 注释删除, 但换行保留(防止 ASI 语义变化) */
                ctx->js_state = JS_NORMAL;
                continue;
            }
            return;

        case JS_BLOCK_COMMENT:
            if (c == '*') {
                ctx->js_state = JS_BLOCK_STAR;
            }
            return;

        case JS_BLOCK_STAR:
            if (c == '/') {
                /* 块注释是 token 分隔符, 补一个空格防止粘连 */
                if (!ctx->js_space && !ctx->js_newline) {
                    ngx_http_trim_emit(ctx, ' ');
                    ctx->js_space = 1;
                }
                ctx->js_state = JS_NORMAL;

            } else if (c != '*') {
                ctx->js_state = JS_BLOCK_COMMENT;
            }
            return;

        case JS_SQUOTE:
        case JS_DQUOTE:
        case JS_TEMPLATE:
            ngx_http_trim_emit(ctx, c);

            if (c == '\\') {
                ctx->saved_state = ctx->js_state;
                ctx->js_state = JS_ESCAPE;
                return;
            }

            if ((ctx->js_state == JS_SQUOTE && c == '\'')
                || (ctx->js_state == JS_DQUOTE && c == '"')
                || (ctx->js_state == JS_TEMPLATE && c == '`'))
            {
                /* 字符串结束: 引号作为"值"参与后续正则启发式 */
                ctx->js_prev = c;
                ctx->js_space = 0;
                ctx->js_newline = 0;
                ctx->word_len = 0;
                ctx->js_state = JS_NORMAL;
            }
            return;

        case JS_ESCAPE:
            ngx_http_trim_emit(ctx, c);
            ctx->js_state = ctx->saved_state;
            return;

        case JS_REGEX:
            ngx_http_trim_emit(ctx, c);

            if (c == '\\') {
                ctx->js_state = JS_REGEX_ESCAPE;

            } else if (c == '[') {
                ctx->js_state = JS_REGEX_CLASS;

            } else if (c == '/') {
                /* 正则结束, 后面是 flags; 整体视为一个"值" */
                ctx->js_prev = 'x';
                ctx->word_len = 0;
                ctx->js_state = JS_NORMAL;

            } else if (c == '\n' || c == '\r') {
                /* 正则不能跨行: 说明是误判, 安全回退到普通状态 */
                ctx->js_newline = 1;
                ctx->js_space = 0;
                ctx->js_state = JS_NORMAL;
            }
            return;

        case JS_REGEX_ESCAPE:
            ngx_http_trim_emit(ctx, c);
            ctx->js_state = JS_REGEX;
            return;

        case JS_REGEX_CLASS:
            ngx_http_trim_emit(ctx, c);

            if (c == '\\') {
                ctx->saved_state = JS_REGEX_CLASS;
                ctx->js_state = JS_ESCAPE;

            } else if (c == ']') {
                ctx->js_state = JS_REGEX;

            } else if (c == '\n' || c == '\r') {
                ctx->js_newline = 1;
                ctx->js_space = 0;
                ctx->js_state = JS_NORMAL;
            }
            return;
        }

        return;
    }
}


/*
 * CSS 子状态机: 逐字符处理。
 * CSS 中换行不敏感, 所有空白折叠为单个空格; 在 { } ; , > ) 等
 * 标点前后直接去掉空格。注意 '(' 前的空格不能删:
 * "@media screen and (max-width)" 删掉空格会变成非法的 "and("。
 */
static void
ngx_http_trim_css_char(ngx_http_trim_ctx_t *ctx, u_char c)
{
    for ( ;; ) {

        switch (ctx->css_state) {

        case CSS_NORMAL:
            if (ngx_http_trim_is_space(c)) {
                /* 记录 pending 空格, 等下一个有效字符决定是否输出 */
                ctx->css_space = 1;
                return;
            }

            if (c == '/') {
                /* 可能是注释开头, pending 空格先不输出 */
                ctx->css_state = CSS_SLASH;
                return;
            }

            if (ctx->css_space) {
                /* 标点前后的空格可以安全删除 */
                if (c != '{' && c != '}' && c != ';' && c != ','
                    && c != '>' && c != ')'
                    && ctx->css_prev != '{' && ctx->css_prev != '}'
                    && ctx->css_prev != ';' && ctx->css_prev != ','
                    && ctx->css_prev != ':' && ctx->css_prev != '('
                    && ctx->css_prev != '>' && ctx->css_prev != 0)
                {
                    ngx_http_trim_emit(ctx, ' ');
                }
                ctx->css_space = 0;
            }

            if (c == '\'' || c == '"') {
                ngx_http_trim_emit(ctx, c);
                ctx->css_prev = c;
                ctx->css_state = (c == '\'') ? CSS_SQUOTE : CSS_DQUOTE;
                return;
            }

            ngx_http_trim_emit(ctx, c);
            ctx->css_prev = c;
            return;

        case CSS_SLASH:
            if (c == '*') {
                ctx->css_state = CSS_COMMENT;
                return;
            }

            /* 不是注释(如 url 中的 http://): 输出 '/' 并重新处理 */
            if (ctx->css_space) {
                if (ctx->css_prev != '{' && ctx->css_prev != '}'
                    && ctx->css_prev != ';' && ctx->css_prev != ','
                    && ctx->css_prev != ':' && ctx->css_prev != '('
                    && ctx->css_prev != '>' && ctx->css_prev != 0)
                {
                    ngx_http_trim_emit(ctx, ' ');
                }
                ctx->css_space = 0;
            }
            ngx_http_trim_emit(ctx, '/');
            ctx->css_prev = '/';
            ctx->css_state = CSS_NORMAL;
            continue;

        case CSS_COMMENT:
            if (c == '*') {
                ctx->css_state = CSS_COMMENT_STAR;
            }
            return;

        case CSS_COMMENT_STAR:
            if (c == '/') {
                /* 注释按空白处理, 留一个 pending 空格防止 token 粘连 */
                ctx->css_space = 1;
                ctx->css_state = CSS_NORMAL;

            } else if (c != '*') {
                ctx->css_state = CSS_COMMENT;
            }
            return;

        case CSS_SQUOTE:
        case CSS_DQUOTE:
            ngx_http_trim_emit(ctx, c);

            if (c == '\\') {
                ctx->saved_state = ctx->css_state;
                ctx->css_state = CSS_ESCAPE;
                return;
            }

            if ((ctx->css_state == CSS_SQUOTE && c == '\'')
                || (ctx->css_state == CSS_DQUOTE && c == '"'))
            {
                ctx->css_prev = c;
                ctx->css_state = CSS_NORMAL;
            }
            return;

        case CSS_ESCAPE:
            ngx_http_trim_emit(ctx, c);
            ctx->css_state = ctx->saved_state;
            return;
        }

        return;
    }
}


/* 判断标签名并决定标签 '>' 之后进入的状态(RAW/SCRIPT/STYLE/NORMAL) */
static void
ngx_http_trim_tag_enter(ngx_http_trim_ctx_t *ctx)
{
    ctx->next_state = HTML_NORMAL;
    ctx->lookfor = NULL;
    ctx->lookfor_len = 0;
    ctx->lookfor_pos = 0;

    /* 闭合标签不改变区域状态 */
    if (ctx->closing) {
        return;
    }

    ctx->tag[ctx->tag_len] = '\0';

    /* pre/textarea 空白敏感: 内容原样保留, 只探测闭合标签 */
    if (ngx_strcmp(ctx->tag, "pre") == 0) {
        ctx->next_state = HTML_RAW;
        ctx->lookfor = "</pre";

    } else if (ngx_strcmp(ctx->tag, "textarea") == 0) {
        ctx->next_state = HTML_RAW;
        ctx->lookfor = "</textarea";

    } else if (ngx_strcmp(ctx->tag, "script") == 0) {
        /* 启用 trim_js 时内容走 JS 子状态机, 否则原样保留 */
        ctx->next_state = ctx->trim_js ? HTML_SCRIPT : HTML_RAW;
        ctx->lookfor = "</script";

        /* 每个 script 块都是独立的 JS 作用域, 重置子状态机 */
        ctx->js_state = JS_NORMAL;
        ctx->js_prev = 0;
        ctx->js_space = 0;
        ctx->js_newline = 0;
        ctx->js_plain_slash = 0;
        ctx->word_len = 0;

    } else if (ngx_strcmp(ctx->tag, "style") == 0) {
        ctx->next_state = ctx->trim_css ? HTML_STYLE : HTML_RAW;
        ctx->lookfor = "</style";

        ctx->css_state = CSS_NORMAL;
        ctx->css_prev = 0;
        ctx->css_space = 0;
    }

    if (ctx->lookfor) {
        ctx->lookfor_len = ngx_strlen(ctx->lookfor);
    }
}


/*
 * HTML 主状态机: 逐字符处理。
 *   - 普通文本/标签内空白折叠为单个空格;
 *   - 普通注释整体删除(注释本身不渲染), IE 条件注释原样保留;
 *   - pre/textarea 内容原样保留;
 *   - script/style 内容交给 JS/CSS 子状态机, 同时并行探测闭合标签
 *     (仅在子状态机处于"普通代码"状态时探测, 避免把字符串/注释里
 *     的 "</script>" 误判为真正的闭合标签)。
 */
static void
ngx_http_trim_html_char(ngx_http_trim_ctx_t *ctx, u_char c)
{
    u_char      lc;
    ngx_uint_t  matched;

    lc = (c >= 'A' && c <= 'Z') ? (c | 0x20) : c;

    for ( ;; ) {

        switch (ctx->state) {

        case HTML_NORMAL:
            if (ngx_http_trim_is_space(c)) {
                ctx->state = HTML_SPACE;
                return;
            }

            if (c == '<') {
                ctx->state = HTML_TAG_OPEN;
                return;
            }

            ngx_http_trim_emit(ctx, c);
            return;

        case HTML_SPACE:
            if (ngx_http_trim_is_space(c)) {
                return;
            }
            /* 连续空白只输出一个空格, 当前字符重新处理 */
            ngx_http_trim_emit(ctx, ' ');
            ctx->state = HTML_NORMAL;
            continue;

        case HTML_TAG_OPEN:
            ctx->closing = 0;
            ctx->tag_len = 0;

            if (c == '/') {
                ctx->closing = 1;
                ngx_http_trim_emit(ctx, '<');
                ngx_http_trim_emit(ctx, '/');
                ctx->state = HTML_TAG_NAME;
                return;
            }

            if (c == '!') {
                /* '<!' 可能是注释, 先暂存不输出 */
                ctx->state = HTML_BANG;
                return;
            }

            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                /* 确认是普通标签: 补输出暂存的 '<' */
                ngx_http_trim_emit(ctx, '<');
                ctx->state = HTML_TAG_NAME;
                continue;
            }

            /* 不是标签(如 "a < b"): '<' 按普通文本输出 */
            ngx_http_trim_emit(ctx, '<');
            ctx->state = HTML_NORMAL;
            continue;

        case HTML_BANG:
            if (c == '-') {
                ctx->state = HTML_BANG_DASH;
                return;
            }
            /* <!DOCTYPE ...>: 按标签处理, 内容保留、空白折叠 */
            ngx_http_trim_emit(ctx, '<');
            ngx_http_trim_emit(ctx, '!');
            ctx->next_state = HTML_NORMAL;
            ctx->state = HTML_TAG;
            continue;

        case HTML_BANG_DASH:
            if (c == '-') {
                /* 确认是 "<!--" 注释开头, 探测是否条件注释 */
                ctx->preserve = 0;
                ctx->state = HTML_COMMENT_CHECK1;
                return;
            }
            ngx_http_trim_emit(ctx, '<');
            ngx_http_trim_emit(ctx, '!');
            ngx_http_trim_emit(ctx, '-');
            ctx->next_state = HTML_NORMAL;
            ctx->state = HTML_TAG;
            continue;

        case HTML_TAG_NAME:
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '-')
            {
                if (ctx->tag_len < 15) {
                    ctx->tag[ctx->tag_len++] = lc;
                }
                ngx_http_trim_emit(ctx, c);
                return;
            }

            /* 标签名结束: 决定后续区域类型 */
            ngx_http_trim_tag_enter(ctx);

            if (c == '>') {
                ngx_http_trim_emit(ctx, '>');
                ctx->state = ctx->next_state;
                return;
            }

            if (ngx_http_trim_is_space(c)) {
                ngx_http_trim_emit(ctx, ' ');
                ctx->state = HTML_TAG_SPACE;
                return;
            }

            ngx_http_trim_emit(ctx, c);
            ctx->state = HTML_TAG;
            return;

        case HTML_TAG:
            if (c == '>') {
                ngx_http_trim_emit(ctx, '>');
                ctx->lookfor_pos = 0;
                ctx->state = ctx->next_state;
                return;
            }

            if (c == '"') {
                ngx_http_trim_emit(ctx, c);
                ctx->state = HTML_TAG_DQUOTE;
                return;
            }

            if (c == '\'') {
                ngx_http_trim_emit(ctx, c);
                ctx->state = HTML_TAG_SQUOTE;
                return;
            }

            if (ngx_http_trim_is_space(c)) {
                ngx_http_trim_emit(ctx, ' ');
                ctx->state = HTML_TAG_SPACE;
                return;
            }

            ngx_http_trim_emit(ctx, c);
            return;

        case HTML_TAG_SPACE:
            if (ngx_http_trim_is_space(c)) {
                return;
            }
            ctx->state = HTML_TAG;
            continue;

        case HTML_TAG_SQUOTE:
            ngx_http_trim_emit(ctx, c);
            if (c == '\'') {
                ctx->state = HTML_TAG;
            }
            return;

        case HTML_TAG_DQUOTE:
            ngx_http_trim_emit(ctx, c);
            if (c == '"') {
                ctx->state = HTML_TAG;
            }
            return;

        case HTML_COMMENT_CHECK1:
            if (c == '[') {
                ctx->state = HTML_COMMENT_CHECK2;
                return;
            }
            ctx->state = HTML_COMMENT;
            continue;

        case HTML_COMMENT_CHECK2:
            if (lc == 'i') {
                ctx->state = HTML_COMMENT_CHECK3;
                return;
            }
            ctx->state = HTML_COMMENT;
            continue;

        case HTML_COMMENT_CHECK3:
            if (lc == 'f') {
                /* "<!--[if": IE 条件注释, 整段原样保留 */
                ctx->preserve = 1;
                ngx_http_trim_emit(ctx, '<');
                ngx_http_trim_emit(ctx, '!');
                ngx_http_trim_emit(ctx, '-');
                ngx_http_trim_emit(ctx, '-');
                ngx_http_trim_emit(ctx, '[');
                ngx_http_trim_emit(ctx, 'i');
                ngx_http_trim_emit(ctx, 'f');
                ctx->state = HTML_COMMENT;
                return;
            }
            ctx->state = HTML_COMMENT;
            continue;

        case HTML_COMMENT:
            if (c == '-') {
                /* '-' 暂存: 可能是结束符 "-->" 的一部分 */
                ctx->state = HTML_COMMENT_DASH;
                return;
            }
            if (ctx->preserve) {
                ngx_http_trim_emit(ctx, c);
            }
            return;

        case HTML_COMMENT_DASH:
            if (c == '-') {
                ctx->state = HTML_COMMENT_DASH2;
                return;
            }
            if (ctx->preserve) {
                ngx_http_trim_emit(ctx, '-');
            }
            ctx->state = HTML_COMMENT;
            continue;

        case HTML_COMMENT_DASH2:
            if (c == '>') {
                /* 注释结束 "-->" */
                if (ctx->preserve) {
                    ngx_http_trim_emit(ctx, '-');
                    ngx_http_trim_emit(ctx, '-');
                    ngx_http_trim_emit(ctx, '>');
                }
                ctx->preserve = 0;
                ctx->state = HTML_NORMAL;
                return;
            }
            if (c == '-') {
                /* 连续多个 '-': 保持末尾两个, 多余的正常输出/丢弃 */
                if (ctx->preserve) {
                    ngx_http_trim_emit(ctx, '-');
                }
                return;
            }
            if (ctx->preserve) {
                ngx_http_trim_emit(ctx, '-');
                ngx_http_trim_emit(ctx, '-');
            }
            ctx->state = HTML_COMMENT;
            continue;

        case HTML_RAW:
            /* pre/textarea 等: 原样输出, 并行探测闭合标签 */
            ngx_http_trim_emit(ctx, c);

            if (lc == (u_char) ctx->lookfor[ctx->lookfor_pos]) {
                if (++ctx->lookfor_pos == ctx->lookfor_len) {
                    ctx->state = HTML_RAW_CLOSE;
                }

            } else {
                /* 失配: 当前字符可能是新闭合标签的 '<' */
                ctx->lookfor_pos = (lc == '<') ? 1 : 0;
            }
            return;

        case HTML_RAW_CLOSE:
            ngx_http_trim_emit(ctx, c);

            /* 标签名后必须是 '>'/空白/'/', 否则只是前缀(如 </prex) */
            if (c == '>' || ngx_http_trim_is_space(c) || c == '/') {
                ctx->lookfor_pos = 0;
                ctx->state = HTML_NORMAL;

            } else {
                ctx->lookfor_pos = (lc == '<') ? 1 : 0;
                ctx->state = HTML_RAW;
            }
            return;

        case HTML_SCRIPT:
        case HTML_STYLE:
            matched = 0;

            if (ctx->state == HTML_SCRIPT) {
                /* 仅在 JS 处于普通代码状态时探测 "</script" */
                if (ctx->js_state == JS_NORMAL || ctx->js_state == JS_SLASH) {
                    /* 探测期间禁用正则启发式, 保证 "</" 不被当作正则 */
                    ctx->js_plain_slash = (ctx->lookfor_pos > 0);

                    if (lc == (u_char) ctx->lookfor[ctx->lookfor_pos]) {
                        matched = (++ctx->lookfor_pos == ctx->lookfor_len);

                    } else {
                        ctx->lookfor_pos = (lc == '<') ? 1 : 0;
                    }
                }

                ngx_http_trim_js_char(ctx, c);

            } else {
                ctx->js_plain_slash = 0;

                if (ctx->css_state == CSS_NORMAL
                    || ctx->css_state == CSS_SLASH)
                {
                    if (lc == (u_char) ctx->lookfor[ctx->lookfor_pos]) {
                        matched = (++ctx->lookfor_pos == ctx->lookfor_len);

                    } else {
                        ctx->lookfor_pos = (lc == '<') ? 1 : 0;
                    }
                }

                ngx_http_trim_css_char(ctx, c);
            }

            if (matched) {
                ctx->state = (ctx->state == HTML_SCRIPT)
                             ? HTML_SCRIPT_CLOSE : HTML_STYLE_CLOSE;
            }
            return;

        case HTML_SCRIPT_CLOSE:
        case HTML_STYLE_CLOSE:
            ctx->js_plain_slash = 0;

            if (ctx->state == HTML_SCRIPT_CLOSE) {
                ngx_http_trim_js_char(ctx, c);
            } else {
                ngx_http_trim_css_char(ctx, c);
            }

            if (c == '>' || ngx_http_trim_is_space(c) || c == '/') {
                ctx->lookfor_pos = 0;
                ctx->state = HTML_NORMAL;

            } else {
                /* 只是前缀(如 </scriptx): 回到内容状态继续探测 */
                ctx->lookfor_pos = (lc == '<') ? 1 : 0;
                ctx->state = (ctx->state == HTML_SCRIPT_CLOSE)
                             ? HTML_SCRIPT : HTML_STYLE;
            }
            return;
        }

        return;
    }
}


/*
 * header filter: 判断响应是否需要 trim, 需要则创建状态机上下文。
 * 同时修正 HTTP 语义: 响应体长度会变化, 必须清除 Content-Length/ETag
 * 并禁用 Range(Range 基于原始字节偏移, 压缩后会错位)。
 */
static ngx_int_t
ngx_http_trim_header_filter(ngx_http_request_t *r)
{
    u_char                     low[128];
    size_t                     i, n;
    uintptr_t                  mode;
    ngx_http_trim_ctx_t       *ctx;
    ngx_http_trim_loc_conf_t  *conf;

    conf = ngx_http_get_module_loc_conf(r, ngx_http_trim_filter_module);

    /* 三个开关全关: 直接放行 */
    if (!conf->trim && !conf->trim_js && !conf->trim_css) {
        return ngx_http_next_header_filter(r);
    }

    /* 只处理 200 响应; HEAD 请求无响应体 */
    if (r->headers_out.status != NGX_HTTP_OK
        || r->header_only
        || r->headers_out.content_type.len == 0)
    {
        return ngx_http_next_header_filter(r);
    }

    /* 上游已压缩(gzip 等)的内容不能处理 */
    if (r->headers_out.content_encoding
        && r->headers_out.content_encoding->value.len)
    {
        return ngx_http_next_header_filter(r);
    }

    /* 取 "; charset=..." 之前的 MIME 部分并转小写后查哈希 */
    n = 0;
    for (i = 0; i < r->headers_out.content_type.len && n < sizeof(low); i++) {
        if (r->headers_out.content_type.data[i] == ';'
            || r->headers_out.content_type.data[i] == ' ')
        {
            break;
        }
        low[n++] = ngx_tolower(r->headers_out.content_type.data[i]);
    }

    mode = (uintptr_t) ngx_hash_find(&conf->types, ngx_hash_key(low, n),
                                     low, n);
    if (mode == 0) {
        return ngx_http_next_header_filter(r);
    }
    mode -= 1;

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_trim_ctx_t));
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    ctx->mode = mode;
    ctx->trim_js = conf->trim_js;
    ctx->trim_css = conf->trim_css;
    ctx->state = HTML_NORMAL;
    ctx->js_state = JS_NORMAL;
    ctx->css_state = CSS_NORMAL;

    ngx_http_set_ctx(r, ctx, ngx_http_trim_filter_module);

    /* 防御性要求内存 buf(正常由 copy filter 保证) */
    r->filter_need_in_memory = 1;

    /* 长度变化: 清 Content-Length, 后续由 chunked 编码传输 */
    ngx_http_clear_content_length(r);
    /* 内容已改变: 强 ETag 失效; 禁用 Range 防止字节偏移错位 */
    ngx_http_clear_etag(r);
    ngx_http_clear_accept_ranges(r);
    r->allow_ranges = 0;

    return ngx_http_next_header_filter(r);
}


/*
 * body filter: 逐 buf 逐字符调用状态机。
 * 输出只会变短不会变长, 每个输入 buf 对应一个
 * "输入大小 + 16" 的输出 buf(16 字节余量用于跨 buf 的
 * pending 字符一次性补输出, 如条件注释的 "<!--[if")。
 *
 * 流控采用 gzip filter 同款的 busy/free 链机制:
 *   - 处理完的输入 buf 必须标记 pos = last(已消费),
 *     否则上游 output_chain 会认为数据未被处理而卡死;
 *   - 下游未发完的输出挂在 busy 上, 下次先尝试冲刷,
 *     冲不完则返回 NGX_AGAIN 且不消费新输入, 避免慢客户端
 *     导致整个响应在内存中无限堆积。
 */
static ngx_int_t
ngx_http_trim_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    u_char               *p;
    size_t                size;
    ngx_int_t             rc;
    ngx_buf_t            *b, *nb;
    ngx_chain_t          *cl, *out, *tl, **ll;
    ngx_http_trim_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_trim_filter_module);

    if (ctx == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    if (ctx->busy) {
        /* 先冲刷下游积压的输出。
         * 两个坑:
         *   1) write filter 对小 buf 会攒到 postpone_output 才发送,
         *      需给积压 buf 置 flush 标志强制下发;
         *   2) postpone filter 在 in==NULL 且 c->buffered==0 时直接
         *      返回 OK 不下传, 所以不能只传 NULL, 必须构造一个
         *      flush 标记 buf 才能把积压数据真正冲出去 */
        for (cl = ctx->busy; cl; cl = cl->next) {
            cl->buf->flush = 1;
        }

        tl = ngx_alloc_chain_link(r->pool);
        nb = ngx_calloc_buf(r->pool);
        if (tl == NULL || nb == NULL) {
            return NGX_ERROR;
        }
        nb->flush = 1;
        nb->sync = 1;
        tl->buf = nb;
        tl->next = NULL;

        if (ngx_http_next_body_filter(r, tl) == NGX_ERROR) {
            return NGX_ERROR;
        }

        cl = NULL;
        ngx_chain_update_chains(r->pool, &ctx->free, &ctx->busy, &cl,
                                (ngx_buf_tag_t) &ngx_http_trim_filter_module);

        if (ctx->busy) {
            /* 仍发不完(客户端真慢): 不消费新输入, 上游稍后重试 */
            r->buffered |= NGX_HTTP_TRIM_BUFFERED;
            return NGX_AGAIN;
        }

        r->buffered &= ~NGX_HTTP_TRIM_BUFFERED;
    }

    if (in == NULL) {
        return ngx_http_next_body_filter(r, NULL);
    }

    out = NULL;
    ll = &out;

    for (cl = in; cl; cl = cl->next) {
        b = cl->buf;

        /* 非内存 buf(如 sendfile 文件 buf)或空 buf: 原样透传, 保留标志 */
        if (!ngx_buf_in_memory(b) || b->pos == b->last) {
            tl = ngx_alloc_chain_link(r->pool);
            if (tl == NULL) {
                return NGX_ERROR;
            }
            tl->buf = b;
            tl->next = NULL;
            *ll = tl;
            ll = &tl->next;
            continue;
        }

        size = b->last - b->pos;

        /* 优先复用已发完的 buf, 容量不够再分配新内存 */
        if (ctx->free) {
            tl = ctx->free;
            ctx->free = tl->next;
            nb = tl->buf;

            if ((size_t) (nb->end - nb->start) < size + 16) {
                nb->start = ngx_pnalloc(r->pool, size + 16);
                if (nb->start == NULL) {
                    return NGX_ERROR;
                }
                nb->end = nb->start + size + 16;
            }

        } else {
            tl = ngx_alloc_chain_link(r->pool);
            nb = ngx_calloc_buf(r->pool);
            if (tl == NULL || nb == NULL) {
                return NGX_ERROR;
            }

            nb->start = ngx_pnalloc(r->pool, size + 16);
            if (nb->start == NULL) {
                return NGX_ERROR;
            }
            nb->end = nb->start + size + 16;
            tl->buf = nb;
        }

        nb->pos = nb->start;
        nb->temporary = 1;
        nb->tag = (ngx_buf_tag_t) &ngx_http_trim_filter_module;
        ctx->out_pos = nb->start;

        /* 逐字符处理, 状态保存在 ctx 中, 跨 buf 自动续接 */
        for (p = b->pos; p < b->last; p++) {
            switch (ctx->mode) {
            case NGX_HTTP_TRIM_HTML:
                ngx_http_trim_html_char(ctx, *p);
                break;
            case NGX_HTTP_TRIM_JS:
                ctx->js_plain_slash = 0;
                ngx_http_trim_js_char(ctx, *p);
                break;
            default:
                ngx_http_trim_css_char(ctx, *p);
                break;
            }
        }

        nb->last = ctx->out_pos;

        /* 传递结束/刷新标志, 保证响应能正常收尾 */
        nb->last_buf = b->last_buf;
        nb->last_in_chain = b->last_in_chain;
        nb->flush = b->flush;
        nb->sync = b->sync;

        /* 关键: 标记输入 buf 已消费, 上游 output_chain 才会继续后续数据 */
        b->pos = b->last;

        /* 全部被压缩掉且无特殊标志: 回收 buf 供下次复用 */
        if (nb->pos == nb->last
            && !nb->last_buf && !nb->last_in_chain && !nb->flush && !nb->sync)
        {
            tl->next = ctx->free;
            ctx->free = tl;
            continue;
        }

        tl->next = NULL;
        *ll = tl;
        ll = &tl->next;
    }

    rc = ngx_http_next_body_filter(r, out);

    /* 已发完的进 free 供复用, 未发完的进 busy 下次继续冲刷 */
    ngx_chain_update_chains(r->pool, &ctx->free, &ctx->busy, &out,
                            (ngx_buf_tag_t) &ngx_http_trim_filter_module);

    if (ctx->busy) {
        r->buffered |= NGX_HTTP_TRIM_BUFFERED;
    } else {
        r->buffered &= ~NGX_HTTP_TRIM_BUFFERED;
    }

    return rc;
}


static void *
ngx_http_trim_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_trim_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_trim_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->trim = NGX_CONF_UNSET;
    conf->trim_js = NGX_CONF_UNSET;
    conf->trim_css = NGX_CONF_UNSET;

    return conf;
}


/* 向待建哈希表追加一个 MIME -> 模式 映射(重复的跳过) */
static ngx_int_t
ngx_http_trim_add_type(ngx_array_t *keys, ngx_str_t *type, uintptr_t mode)
{
    ngx_uint_t      i;
    ngx_hash_key_t *key;

    key = keys->elts;
    for (i = 0; i < keys->nelts; i++) {
        if (key[i].key.len == type->len
            && ngx_strncasecmp(key[i].key.data, type->data, type->len) == 0)
        {
            return NGX_OK;
        }
    }

    key = ngx_array_push(keys);
    if (key == NULL) {
        return NGX_ERROR;
    }

    key->key = *type;
    key->key_hash = ngx_hash_key(type->data, type->len);
    key->value = (void *) (mode + 1);

    return NGX_OK;
}


static char *
ngx_http_trim_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_trim_loc_conf_t  *prev = parent;
    ngx_http_trim_loc_conf_t  *conf = child;

    ngx_uint_t        i, j;
    ngx_array_t      *keys;
    ngx_hash_key_t   *tk;
    ngx_hash_init_t   hash;
    static ngx_str_t  html_type = ngx_string("text/html");
    static ngx_str_t  css_type = ngx_string("text/css");

    ngx_conf_merge_value(conf->trim, prev->trim, 0);
    ngx_conf_merge_value(conf->trim_js, prev->trim_js, 0);
    ngx_conf_merge_value(conf->trim_css, prev->trim_css, 0);

    if (conf->types_keys == NULL) {
        conf->types_keys = prev->types_keys;
    }

    if (!conf->trim && !conf->trim_js && !conf->trim_css) {
        return NGX_CONF_OK;
    }

    keys = ngx_array_create(cf->pool, 8, sizeof(ngx_hash_key_t));
    if (keys == NULL) {
        return NGX_CONF_ERROR;
    }

    /* trim_js/trim_css 开启时自动加入对应的常见 MIME 类型 */
    if (conf->trim_js) {
        for (i = 0; ngx_http_trim_js_types[i].len; i++) {
            if (ngx_http_trim_add_type(keys, &ngx_http_trim_js_types[i],
                                       NGX_HTTP_TRIM_JS) != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }
        }
    }

    if (conf->trim_css) {
        if (ngx_http_trim_add_type(keys, &css_type, NGX_HTTP_TRIM_CSS)
            != NGX_OK)
        {
            return NGX_CONF_ERROR;
        }
    }

    /* trim_types(默认 text/html)按 HTML 模式处理, 仅在 trim on 时生效 */
    if (conf->trim) {
        if (conf->types_keys == NULL) {
            if (ngx_http_trim_add_type(keys, &html_type, NGX_HTTP_TRIM_HTML)
                != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }

        } else {
            tk = conf->types_keys->elts;
            for (i = 0; i < conf->types_keys->nelts; i++) {
                /* 本模块用精确哈希查找, 不支持通配符 */
                for (j = 0; j < tk[i].key.len; j++) {
                    if (tk[i].key.data[j] == '*') {
                        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                           "trim_types does not support "
                                           "wildcards: \"%V\"", &tk[i].key);
                        return NGX_CONF_ERROR;
                    }
                }

                if (ngx_http_trim_add_type(keys, &tk[i].key,
                                           NGX_HTTP_TRIM_HTML) != NGX_OK)
                {
                    return NGX_CONF_ERROR;
                }
            }
        }
    }

    hash.hash = &conf->types;
    hash.key = ngx_hash_key;
    hash.max_size = 512;
    hash.bucket_size = ngx_align(64, ngx_cacheline_size);
    hash.name = "trim_types_hash";
    hash.pool = cf->pool;
    hash.temp_pool = NULL;

    if (ngx_hash_init(&hash, keys->elts, keys->nelts) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/*
 * 挂载过滤器。模块注册在 auto/modules 的 HTTP_FILTER 段
 * headers filter 之后, 因此 body 链执行顺序为:
 *   copy -> trim -> headers -> ... -> gzip -> ... -> write
 * 即 trim 先于 gzip 执行, 压缩掉空白后再 gzip, 传输体积最小。
 */
static ngx_int_t
ngx_http_trim_filter_init(ngx_conf_t *cf)
{
    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_trim_header_filter;

    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_trim_body_filter;

    return NGX_OK;
}