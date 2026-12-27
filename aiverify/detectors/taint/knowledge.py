"""What the engine knows: sources, sinks, sanitisers and CWE numbers. Add a new API here first."""

from __future__ import annotations

import re


CLEAN, UNKNOWN, TAINTED = 0, 1, 2

CWE = {
    "EvalTainted": "CWE-95", "EvalUsage": "CWE-95",
    "ExecTainted": "CWE-95", "ExecUsage": "CWE-95",
    "CommandInjection": "CWE-78", "OSCommand": "CWE-78",
    "SQLInjection": "CWE-89", "SQLInjectionRisk": "CWE-89",
    "PathTraversal": "CWE-22", "PathTraversalRisk": "CWE-22",
    "UnsafeDeserialization": "CWE-502", "UnsafeDeserializationRisk": "CWE-502",
    "HardcodedSecret": "CWE-798", "MongoURI": "CWE-798",
    "EmptyExcept": "CWE-390", "BroadException": "CWE-396",
    "SSRF": "CWE-918", "SSRFRisk": "CWE-918",
    "TemplateInjection": "CWE-1336", "TemplateInjectionRisk": "CWE-1336",
    "XSS": "CWE-79", "XSSRisk": "CWE-79",
    "OpenRedirect": "CWE-601",
    "XXE": "CWE-611", "XXERisk": "CWE-611",
    "TarSlip": "CWE-22",
    "JWTNoVerify": "CWE-347",
    "TLSVerifyDisabled": "CWE-295",
    "WeakPasswordHash": "CWE-916",
    "InsecureRandom": "CWE-338",
    "ArgumentInjection": "CWE-88",
    "DebugMode": "CWE-489",
}


SOURCE_CALLS = {"input", "raw_input"}
SOURCE_METHODS = {"recv", "recvfrom", "recv_into", "get_json", "get_data"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers",
                 "view_args", "GET", "POST", "body", "query_params", "path_params", "stream",
                 # Django / aiohttp / Starlette spellings
                 "COOKIES", "META", "FILES", "match_info", "query", "rel_url", "query_string"}
# Methods on a request object that return client data (aiohttp/Starlette are async).
REQUEST_METHODS = {"post", "json", "text", "read", "body", "form", "get_json", "get_data"}
# Decorators that make a function an HTTP handler, so its parameters are client data.
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "head", "options",
                    "api_route", "websocket", "api_view", "view_config",
                    "whitelist"}  # @frappe.whitelist(): callable over HTTP
SOURCE_ATTRS = {("sys", "argv"), ("sys", "stdin")}

SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "complex",
    "shlex.quote", "pipes.quote", "quote", "os.path.basename", "basename",
    "html.escape", "escape", "markupsafe.escape",
    "flask.url_for", "url_for", "django.urls.reverse",  # always a URL of this site
    "re.escape", "secure_filename", "werkzeug.utils.secure_filename", "uuid.UUID",
    "json.dumps", "ipaddress.IPv4Address", "IPv4Address",
}

# Guard predicates that validate a value when they are true.
GUARD_METHODS = {"startswith", "endswith", "isdigit", "isdecimal", "isnumeric", "isalnum",
                 "isalpha", "isidentifier", "fullmatch", "match"}

# Calls whose result still identifies the input, so checking the result checks the input:
# `full = os.path.realpath(os.path.join(BASE, name))`, `parts = urlparse(url)`.
DERIVING_CALLS = {"abspath", "realpath", "normpath", "join", "resolve", "absolute", "joinpath",
                  "Path", "PurePath", "urlparse", "urlsplit", "safe_join"}
HOST_ATTRS = {"hostname", "netloc"}
# url.startswith("https://") says nothing about the server
SCHEME_ONLY = re.compile(r"^(?:https?|ftp)(?::/{0,2})?$")
SAFE_URL_CHECKS = {"url_has_allowed_host_and_scheme", "is_safe_url"}

SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
SHELL_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
               "commands.getoutput", "asyncio.create_subprocess_shell", "pty.spawn"}
# os.exec*/os.spawn*: the program is an argument (after the mode for spawn)
EXEC_FUNCS = {f"os.{n}": 0 for n in ("execl", "execle", "execlp", "execlpe", "execv", "execve",
                                      "execvp", "execvpe", "startfile", "posix_spawn")}
EXEC_FUNCS.update({f"os.{n}": 1 for n in ("spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
                                           "spawnve", "spawnvp", "spawnvpe")})
# Programs with options that run commands or write files (`git clone --upload-pack=...`,
# `tar --to-command`, `ssh -oProxyCommand`), so a value starting with "-" is an attack.
OPTION_PROGRAMS = {"git", "hg", "svn", "ssh", "scp", "sftp", "rsync", "tar", "zip", "find", "curl", "wget",
                   "man", "tcpdump", "sqlmap", "pip", "npm", "docker", "kubectl", "helm", "ffmpeg", "rpm",
                   "ansible-playbook", "psql", "pg_dump", "mysql", "mysqldump", "chromium", "chrome", "java",
                   "latex", "pdflatex", "xelatex", "gs", "convert", "magick", "pandoc", "gdb", "vim", "less"}
# `sandbox.execute(code)`, `tool.execute(args)`: not a database
NOT_A_DATABASE = re.compile(r"(?i)sandbox|report|task|job|action|plugin|handler|executor|runner|tool|kernel|interpreter|shell|command|workflow|pipeline")
# "https://host/..." or "{base}/...": the server is already decided
URL_HOST_DONE = re.compile(r"^(?:\w+://[^/?#]+|(?!\w+:/)[^/?#]+)[/?#]")
# is_safe_url(x), _validate_path(x), is_allowed(x): a check the project wrote for this purpose
NAMED_CHECK = re.compile(r"^_*(?:is|has|check|validate|verify)_(?:\w+_)?(?:safe|valid|allowed|permitted|trusted|"
                         r"whitelisted|allowlisted)(?:_\w+)?$|^_*(?:url_)?(?:is_)?safe_(?:for_)?(?:redirect|url|path)(?:_url)?$")
# Typed by the person who runs the program. They may name any file or URL they like, so that alone
# is not an attack (unlike a shell command or code built from it).
LOCAL_SOURCE = re.compile(r"^(?:sys\.argv|sys\.stdin|input\(\)|raw_input\(\))")
# Calls that end the request or the program by raising
NEVER_RETURN = {"abort", "exit", "_exit", "quit", "fail", "throw"}
NOT_AN_ENTRY = re.compile(r"^(?:tainted argument|_*[A-Z]\w*\.\w+)")  # says where data was kept, not where it came in
# Belongs to somebody who can already run commands here, so reaching a shell gains them nothing
OPERATOR_SOURCE = re.compile(r"^sys\.(?:argv|stdin)")
# frappe.get_doc("Terms", name), repo.find_by_id(key): the argument picks a stored value, it is not the value
LOOKUP = re.compile(r"^(?:get|find|fetch|lookup|retrieve|query|select)(?:_\w+)?$|^(?:first|one|scalar)(?:_\w+)?$")
# ... but these return (a part of) the text they are given, or data from the other side
NOT_A_LOOKUP = re.compile(r"^(?:re|regex|json|yaml|bs4|html|base64|codecs|string|textwrap|urllib|requests|httpx|aiohttp|urllib3)(?:\.|$)")
LOCAL_IS_NORMAL = {"PathTraversal", "SSRF"}
MAX_SOURCES = 8  # attacker entry points remembered per function parameter
# What a value may be safe for although an attacker chose it (see purposes.py). Suffixes of keys in the environment.
HOST, SITE, PATH, MARKUP = "\0host", "\0site", "\0path", "\0markup"
PURPOSES = (HOST, SITE, PATH, MARKUP)
SAFE_FOR = {
    HOST: re.compile(r"(?!)"),
    SITE: re.compile(r"^(?:_*(?:sanitize|safe|get_valid|get_safe)_\w*(?:url|redirect)\w*|get_absolute_url|reverse|reverse_lazy|url_for)$"),
    PATH: re.compile(r"^(?:safe_join|sanitize_filename|get_valid_filename)$"),  # leave the folder: impossible
    MARKUP: re.compile(r"^(?:clean_html|sanitize_html|conditional_escape|format_html|render_to_string)$"),
}
SAFE_PATH_METHODS = {"default_storage.path"}  # Django joins with safe_join()
# sa.select(users).where(...), users.insert().values(...): the library binds the values
QUERY_BUILDERS = {"select", "insert", "update", "delete", "select_from", "where", "join", "outerjoin", "order_by", "group_by",
                  "having", "returning", "filter_by", "on_conflict_do_update", "on_conflict_do_nothing"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "mogrify"}
SQL_FUNCS = {"pd.read_sql", "pd.read_sql_query", "pandas.read_sql", "pandas.read_sql_query",
             "read_sql", "read_sql_query", "RawSQL", "django.db.models.expressions.RawSQL",
             "sqlalchemy.text", "text"}
# Text that reads as an SQL statement (keywords upper case, or the text starts with one).
SQL_SHAPE_RE = re.compile(
    r"(^\s*(select|insert|update|delete|replace|merge|with)\b.*\b(from|into|set|where|values)\b)"
    r"|\b(SELECT\b.*\bFROM\b|INSERT\s+INTO\b|UPDATE\b.*\bSET\b|DELETE\s+FROM\b|WHERE\b.*[=<>]|"
    r"ORDER\s+BY\b|GROUP\s+BY\b|\bIN\s*\()", re.IGNORECASE | re.DOTALL)
SQL_UPPER_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|VALUES|ORDER BY)\b")
# argv[0] values that run their -c argument through a shell
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/usr/bin/bash",
          "/usr/bin/env", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
# Programs that start the program named in their arguments: ["sudo", "bash", "-c", script]
LAUNCHERS = {"sudo", "doas", "env", "nohup", "nice", "ionice", "time", "timeout", "setsid", "stdbuf", "busybox", "xargs", "chroot"}
DESERIALIZERS = {
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads",
    "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode",
    "shelve.open", "yaml.unsafe_load", "yaml.full_load", "joblib.load",
    "cloudpickle.loads", "cloudpickle.load", "pickle.Unpickler", "_pickle.Unpickler", "dill.Unpickler",
    "pandas.read_pickle", "pd.read_pickle", "jsonpickle.loads", "yaml.unsafe_load_all",
}
# (function, keyword) -> unsafe only when the keyword has this constant value
DESERIALIZERS_IF = {"numpy.load": ("allow_pickle", True), "np.load": ("allow_pickle", True)}
# (function, keyword) -> safe when the keyword has this constant value
DESERIALIZERS_UNLESS = {"torch.load": ("weights_only", True)}
# These evaluate their text argument with eval() internally.
HIDDEN_EVAL = {"sympy.sympify", "sympify", "sympy.parsing.sympy_parser.parse_expr", "parse_expr",
               "sympy.parse_expr", "numexpr.evaluate", "pandas.eval", "pd.eval"}
# Methods that put their arguments into the receiver.
MUTATORS = {"append", "extend", "insert", "add", "update", "appendleft", "setdefault", "extendleft", "put",
            "put_nowait"}
SCALAR_TYPES = {"int", "float", "bool", "UUID", "date", "datetime", "Decimal", "timedelta", "UUID4", "UUID1"}

SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
PATH_SINKS = {"open", "io.open", "codecs.open", "send_file", "flask.send_file", "os.remove",
              "os.unlink", "shutil.rmtree", "send_from_directory",
              "flask.send_from_directory"}

HTTP_CLIENT_FUNCS = {
    "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete",
    "requests.head", "requests.options", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.request",
    "urllib.request.urlopen", "urllib.request.Request", "urlopen", "urllib.urlopen",
    "urllib2.urlopen",
}
HTTP_CLIENTS = {"requests.Session", "requests.session", "requests.sessions.Session", "httpx.Client", "httpx.AsyncClient",
                "aiohttp.ClientSession"}
TEMPLATE_FUNCS = {"render_template_string", "flask.render_template_string", "jinja2.Template",
                  "mako.template.Template", "Environment.from_string"}
UNSAFE_MARKUP = {"Markup", "markupsafe.Markup", "flask.Markup", "mark_safe",
                 "django.utils.safestring.mark_safe", "SafeString"}
REDIRECT_FUNCS = {"redirect", "flask.redirect", "django.shortcuts.redirect",
                  "HttpResponseRedirect", "HttpResponsePermanentRedirect",
                  "django.http.HttpResponseRedirect", "RedirectResponse",
                  "fastapi.responses.RedirectResponse", "aiohttp.web.HTTPFound", "web.HTTPFound"}
XML_PARSERS = {"lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML",
               "etree.fromstring", "etree.parse", "etree.XML", "xml.dom.pulldom.parseString",
               "xml.sax.parseString"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}
RANDOM_FUNCS = {"random.random", "random.randint", "random.randrange", "random.choice",
                "random.choices", "random.sample", "random.getrandbits", "random.uniform"}
SECRETISH_NAME_RE = re.compile(r"(token|secret|passw|otp|nonce|salt|session|api_?key|reset|code)",
                               re.IGNORECASE)
PASSWORD_NAME_RE = re.compile(r"passw|pwd|passphrase", re.IGNORECASE)

SECRET_NAME_RE = re.compile(
    r"(passw(or)?d|passwd|passphrase|(^|_)pwd($|_)|(^|_)pass($|_)|secret|(^|_)tokens?($|_)"
    r"|api_?key|access_?key|private_?key|credential|(^|_)auth($|_|orization))",
    re.IGNORECASE)
SECRET_VALUE_RES = [
    re.compile(r"^(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^xox[abposr]-[A-Za-z0-9-]{10,}$"),
    re.compile(r"^Bearer\s+[A-Za-z0-9\-._~+/]{10,}=*$"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
MONGO_URI_RE = re.compile(r"mongodb(\+srv)?://[^:/\s]+:[^@/\s]+@")
LABEL_VALUE_RE = re.compile(r"[A-Z]+(?:[-_][A-Z0-9]+)*|[a-z]+(?:_[a-z]+)+")
# AUTH_TYPE = "ldap", TOKEN_HEADER = "X-Auth-Token", password_sql = "PASSWORD(%(password)s)": about a secret
ABOUT_A_SECRET = ("_FIELD", "_NAME", "_LABEL", "_PROMPT", "_URL", "_TYPE", "_SQL", "_HEADER", "_ALGORITHM", "_ENCODING", "_PLACEHOLDER", "_FROM", "_STATUS")
# "%(password)s", "<hidden>", "--------", "urn:ietf:...", "HS256"
FILLED_IN_LATER = re.compile(r".*%\(\w+\)s.*|<[^<>]*>|[\W_]+|urn:.*|(?:HS|RS|ES|PS)\d{3}|(?i:true|false|bearer)"
                             r"|\{\w+\}|https?://[^@\s]*|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}")
# Values that are clearly not secrets even when the name looks like one.
NOT_SECRET_VALUES = {"", "password", "passwd", "secret", "token", "api_key", "apikey",
                     "changeme", "none", "null", "xxx", "***", "<password>", "your-password"}


MODELLED = {*SHELL_FUNCS, *EXEC_FUNCS, *HTTP_CLIENT_FUNCS, *TEMPLATE_FUNCS, *UNSAFE_MARKUP, *REDIRECT_FUNCS,
            *XML_PARSERS, *HIDDEN_EVAL, *SQL_FUNCS, *PATH_SINKS, *DESERIALIZERS, *DESERIALIZERS_IF,
            *DESERIALIZERS_UNLESS, *SANITIZERS, "asyncio.create_subprocess_exec", "yaml.load"}
