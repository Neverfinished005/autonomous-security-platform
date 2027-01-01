<?php
// Task 120 part 2 (D-135): what the follower knows about PHP's, Laravel's and Symfony's own calls.
declare(strict_types=1);

namespace Autosp\Flow;

final class Names
{
    public const SOURCES = ['_GET', '_POST', '_REQUEST', '_COOKIE'];
    public const SERVER = '/^(?:HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO|PHP_AUTH_\w+)$/';
    public const REQUEST_NAME = '/^(?:request|req|httprequest|serverrequest)$/i';
    public const REQUEST_CLASS = '/(?:^|\\\\)(?:Request|FormRequest|ServerRequest|ServerRequestInterface|RequestInterface|IncomingRequest)$/';
    public const REQUEST_TEXT = '/^(?:input|query|post|get|all|only|except|collect|string|str|cookie|header|json|getcontent|getparam|getparams|getparsedbody|getparsedbodyparam|getqueryparams|getqueryparam|getcookieparams|getcookieparam|getheaderline|getheader|getpost|getvar|getvalue|getvalues|getrawvalue|getstringparam|getquerystring|validated|validate|safe|toarray|getpayload|segment|segments|getstring|date|old|keys)$/i';
    public const REQUEST_NUMBER = '/^(?:integer|int|float|boolean|bool|getint|getboolean|getdigits|getalnum|getalpha|count|getintegerparam|getenum|enum)$|^(?:is|has|filled|missing|exists|expects|accepts|wants|any)/i';
    public const REQUEST_BAG = ['query', 'request', 'cookies', 'headers', 'attributes', 'server'];

    // Their result is made of their arguments, unchanged or in another order
    public const KEEP = 'trim ltrim rtrim chop strtolower strtoupper ucfirst ucwords lcfirst substr mb_substr mb_strtolower mb_strtoupper mb_convert_case mb_convert_encoding mb_strimwidth str_replace str_ireplace substr_replace preg_replace preg_replace_callback stripslashes stripcslashes addslashes addcslashes strrev strtr str_pad wordwrap chunk_split strval utf8_encode utf8_decode iconv nl2br strstr stristr strrchr mb_strstr array_merge array_merge_recursive array_replace array_filter array_values array_unique array_slice array_splice array_reverse array_diff array_diff_key array_intersect array_intersect_key array_combine array_chunk array_pad array_column array_fill_keys array_change_key_case str_split preg_split parse_url json_decode unserialize base64_decode strip_tags settype iterator_to_array array_walk mb_trim normalizer_normalize quotemeta lcg collect';
    public const DECODE = ['html_entity_decode' => 1, 'htmlspecialchars_decode' => 1, 'urldecode' => 1, 'rawurldecode' => 1];
    public const PICK = ['current' => 1, 'reset' => 1, 'end' => 1, 'next' => 1, 'prev' => 1, 'array_pop' => 1, 'array_shift' => 1, 'array_search' => 1, 'max' => 1, 'min' => 1, 'head' => 1, 'last' => 1, 'value' => 1];
    // Their result can't carry an attack
    public const SAFE = 'md5 sha1 hash hash_hmac crc32 bin2hex base64_encode password_hash uniqid random_bytes date gmdate date_create gettype get_class dechex hexdec decbin money_format number_format spl_object_hash csrf_token csrf_field method_field ip2long long2ip ctype_alpha http_response_code __ trans trans_choice route asset mix url action secure_url now today config env app auth session cache logger redirect abort abort_if abort_unless bcrypt encrypt str_slug';
    public const NUMBER = 'count sizeof intval floatval boolval doubleval strlen mb_strlen abs ceil floor round time mktime strtotime microtime filesize filemtime rand mt_rand random_int memory_get_usage sqrt pow array_sum array_product strpos stripos strrpos mb_strpos substr_count ord strcmp strcasecmp version_compare is_null is_array is_string is_int is_numeric is_bool is_object is_callable isset empty in_array array_key_exists key_exists function_exists method_exists class_exists file_exists is_file is_dir defined preg_match preg_match_all ctype_digit ctype_alnum str_contains str_starts_with str_ends_with checkdate levenshtein similar_text fdiv intdiv fmod';
    // They keep nothing a page or a query could show
    public const QUIET = 'header setcookie setrawcookie session_start error_log trigger_error var_dump print_r var_export dd dump unset ob_start ob_end_clean ob_end_flush ob_clean flush sleep usleep usort uasort uksort sort rsort asort arsort ksort krsort shuffle unlink mkdir fclose fwrite fopen file_put_contents mail info report event dispatch logger syslog define ini_set set_time_limit error_reporting assert json_encode serialize http_build_query exit die exec shell_exec system passthru proc_open popen escapeshellarg escapeshellcmd curl_setopt curl_init curl_exec array_push array_unshift ctype_space blank filled optional tap spl_autoload_register register_shutdown_function call_user_func call_user_func_array func_get_args file_get_contents file fgets fread readfile tempnam touch is_readable is_writable realpath';
    public const ESCAPER = '/^(?:e|h|esc|escape|escapehtml|esc_html|esc_attr|eschtml|html_escape|htmlescape|htmlencode|encodehtml|sanitizehtml|purify|clean|htmlspecialchars|htmlentities|entities|tohtmlescaped)$/i';
    public const SQL_QUOTE = '/^(?:quote|quotestring|quoteidentifier|quotename|quotesingleidentifier|escapestring|escapeidentifier|real_escape_string|mysqli_real_escape_string|mysql_real_escape_string|pg_escape_string|pg_escape_literal|pg_escape_identifier|backquote|escapemysqlwildcards|escapelikestring|wrap|wraptable|quoteinto|quotevalue)$/i';

    // First argument: a whole SQL statement
    public const SQL_CALL = '/^(?:query|exec|prepare|select|selectone|statement|unprepared|affectingstatement|scalar|cursor|multi_query|real_query|execute_query|executequery|executestatement|fetchallassociative|fetchassociative|fetchallnumeric|fetchnumeric|fetchone|fetchfirstcolumn|createquery|createnativequery|insert|update|delete|tryquery|queryascontroluser|fetchresult|fetchvalue|fetchsinglerow)$/i';
    public const SQL_FUNCTION = ['mysqli_query' => 1, 'mysqli_prepare' => 1, 'mysqli_multi_query' => 1, 'mysqli_real_query' => 1, 'mysql_query' => 0, 'pg_query' => -1, 'pg_prepare' => -1, 'pg_query_params' => 1, 'pg_send_query' => 1];
    // First argument: a part of a statement, as it is
    public const SQL_RAW = '/^(?:whereraw|orwhereraw|orderbyraw|groupbyraw|havingraw|orhavingraw|selectraw|fromraw)$/i';
    // Laravel's query builder: column, operator, and a value that is bound
    public const SQL_BOUND = '/^(?:where|orwhere|wherenot|orwherenot)$/i';
    // Doctrine's query builder: text is DQL. Laravel's methods of these names quote a name
    public const SQL_PART = '/^(?:where|andwhere|orwhere|having|andhaving|orhaving|orderby|addorderby|groupby|addgroupby|select|addselect|set|join|innerjoin|leftjoin)$/i';
    public const SQL_WORDS = '/\b(?:select|insert|update|delete|replace|where|from|values|order\s+by|group\s+by|join|having|limit|union|set|like|call|alter|create|drop|truncate|show|and|or|in)\b/i';
    public const HTML = '~</?(?:!doctype|a|abbr|b|body|br|button|code|dd|div|dl|dt|em|footer|form|h[1-6]|head|header|hr|html|i|iframe|img|input|label|li|link|meta|nav|ol|optgroup|option|p|pre|script|section|select|small|span|strong|style|sub|sup|svg|table|tbody|td|textarea|tfoot|th|thead|title|tr|tt|u|ul|video)\b~i';

    /** @var array<string, array<string, int>> */
    private static array $sets = [];

    public static function in(string $list, string $name): bool
    {
        self::$sets[$list] ??= array_flip(explode(' ', constant(self::class . "::$list")));
        return isset(self::$sets[$list][$name]);
    }
}
