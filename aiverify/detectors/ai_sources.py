"""Where AI models put data into a program.

Two kinds of values are treated as attacker-controlled, because anyone who can get text in
front of the model (a web page it reads, an e-mail, a document) can steer them with a
prompt injection:

* what a model or agent replies ("AI model output"), OWASP LLM05 Improper Output Handling;
* the arguments of functions a model may call: agent tools and MCP tools
  ("AI tool argument"), OWASP LLM06 Excessive Agency.
"""

import ast
from typing import Optional

MODEL_OUTPUT = "AI model output"
TOOL_ARGUMENT = "AI tool argument"

AI_PACKAGES = {
    "openai", "anthropic", "litellm", "ollama", "groq", "mistralai", "cohere", "together", "replicate",
    "google.generativeai", "google.genai", "vertexai", "transformers", "vllm", "llama_cpp",
    "llama_index", "crewai", "crewai_tools", "autogen", "autogen_agentchat", "autogen_core", "autogen_ext",
    "ag2", "smolagents", "pydantic_ai", "agents", "mcp", "fastmcp", "semantic_kernel", "dspy", "haystack",
    "instructor", "guidance", "marvin", "phi", "agno", "camel", "metagpt", "claude_agent_sdk", "strands",
}
AI_PREFIXES = ("langchain", "langgraph", "llama_index")

# Calls that return a model's reply whatever the client object is called.
REPLY_CHAINS = (
    ("chat", "completions", "create"), ("chat", "completions", "parse"), ("completions", "create"),
    ("responses", "create"), ("responses", "parse"), ("messages", "create"), ("models", "generate_content"),
)
REPLY_METHODS = {"generate_content", "generate_content_async", "create_chat_completion"}
REPLY_FUNCTIONS = {
    "litellm.completion", "litellm.acompletion", "litellm.text_completion", "ollama.chat", "ollama.generate",
    "agents.Runner.run", "agents.Runner.run_sync", "openai.ChatCompletion.create", "openai.Completion.create",
}
# Methods that return a reply when called on an object made by an AI library.
AI_OBJECT_METHODS = {
    "invoke", "ainvoke", "predict", "apredict", "run", "arun", "run_sync", "kickoff", "kickoff_async",
    "complete", "acomplete", "chat", "achat", "generate", "agenerate", "query", "aquery", "stream", "astream",
    "initiate_chat", "generate_reply", "a_generate_reply", "batch", "abatch", "batch_decode", "generate_text",
}
AI_OBJECT_NAMES = {"llm", "chat_model", "llm_client", "agent", "chain", "llm_chain", "agent_executor"}

TOOL_DECORATORS = {"tool", "tool_plain", "function_tool", "kernel_function", "ai_function", "ai_callable",
                   "register_for_llm", "beta_tool"}
TOOL_FACTORIES = {"Tool", "StructuredTool", "FunctionTool", "from_function", "from_defaults", "add_tool",
                  "function_tool", "register_function", "register_tool"}
TOOL_BASES = {"BaseTool", "BaseToolSpec", "Tool"}
TOOL_METHODS = {"_run", "_arun", "forward", "run", "execute", "call"}
# Parameters the framework fills in; the model cannot choose them.
CONTEXT_TYPES = {"Context", "RunContext", "RunContextWrapper", "ToolContext", "CallbackManagerForToolRun",
                 "AsyncCallbackManagerForToolRun", "RunnableConfig", "ToolRuntime"}
CONTEXT_NAMES = {"self", "cls", "ctx", "context", "run_context", "run_manager", "callbacks", "config"}


def is_ai_module(name: str) -> bool:
    top = name.split(".")[0]
    return top in AI_PACKAGES or top.startswith(AI_PREFIXES) or \
        any(name == p or name.startswith(p + ".") for p in AI_PACKAGES if "." in p)


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return ".".join(["?", *reversed(parts)]) if parts else ""


def _last(node) -> str:
    return _dotted(node.func if isinstance(node, ast.Call) else node).split(".")[-1]


class AISources:
    """The AI objects, model calls and agent tools of one file."""

    def __init__(self, tree: ast.AST):
        self.imported: dict[str, str] = {}  # local name -> qualified name, AI libraries only
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if is_ai_module(a.name):
                        self.imported[a.asname or a.name.split(".")[0]] = a.name if a.asname else \
                            a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    if is_ai_module(n.module) or is_ai_module(f"{n.module}.{a.name}"):
                        self.imported[a.asname or a.name] = f"{n.module}.{a.name}"
        self.active = bool(self.imported)
        self._settled = False
        self._replies: dict[int, bool] = {}  # id(call) -> answer; the tree outlives this object
        self.objects: set[str] = set()  # variables and attributes holding AI library objects
        self.tools: set[int] = set()    # id() of function definitions a model can call
        if self.active:
            self._find_objects(tree)
            self._find_tools(tree)
        self._settled = True

    def _from_ai(self, node) -> bool:
        """Is this expression built by, or out of, something from an AI library?"""
        if isinstance(node, ast.Await):
            return self._from_ai(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):  # prompt | llm | parser
            return self._from_ai(node.left) or self._from_ai(node.right)
        if isinstance(node, ast.Call):
            return self._from_ai(node.func)
        name = _dotted(node)
        return bool(name) and (name.split(".")[0] in self.imported or name in self.objects
                               or name.split(".")[0] in self.objects)

    def _find_objects(self, tree):
        for _ in range(3):  # a = OpenAI(); b = a.with_options(); chain = prompt | b
            before = len(self.objects)
            for n in ast.walk(tree):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    if isinstance(n.value, (ast.Call, ast.BinOp, ast.Await, ast.Attribute)) \
                            and self._from_ai(n.value) and not self.is_reply(n.value):
                        for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                            if _dotted(t):
                                self.objects.add(_dotted(t))
                elif isinstance(n, ast.arg) and n.annotation is not None:
                    if self._from_ai(n.annotation) and _last(n.annotation) not in CONTEXT_TYPES:
                        self.objects.add(n.arg)
            if len(self.objects) == before:
                return

    def _find_tools(self, tree):
        by_name = {}
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                by_name.setdefault(n.name, n)
                if any(_last(d) in TOOL_DECORATORS for d in n.decorator_list):
                    self.tools.add(id(n))
            elif isinstance(n, ast.ClassDef) and any(_last(b) in TOOL_BASES for b in n.bases):
                self.tools |= {id(m) for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                               and m.name in TOOL_METHODS}
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            passed = []
            if _last(n) in TOOL_FACTORIES:
                passed += [*n.args, *(k.value for k in n.keywords)]
            elif isinstance(n.func, ast.Call) and _last(n.func) in TOOL_DECORATORS:
                passed += n.args  # server.tool()(run_shell)
            for k in n.keywords:  # Agent(tools=[run_shell, search])
                if k.arg in ("tools", "functions", "function_map") and self._from_ai(n.func):
                    passed += getattr(k.value, "elts", None) or getattr(k.value, "values", None) or []
            for p in passed:
                name = _dotted(p).split(".")[-1]
                if name in by_name:
                    self.tools.add(id(by_name[name]))

    def is_reply(self, node) -> bool:
        """Does this call return what a model said?"""
        key = id(node)
        if not self._settled:  # still collecting the AI objects of this file
            return self._is_reply(node)
        if key not in self._replies:
            self._replies[key] = self._is_reply(node)
        return self._replies[key]

    def _is_reply(self, node) -> bool:
        if isinstance(node, ast.Await):
            return self.is_reply(node.value)
        if not isinstance(node, ast.Call):
            return False
        name = _dotted(node.func)
        if not name:
            return False
        parts = name.split(".")
        head = self.imported.get(parts[0])
        qualified = ".".join([head, *parts[1:]]) if head else name
        if qualified in REPLY_FUNCTIONS:
            return True
        has_model = any(k.arg in ("model", None) for k in node.keywords)
        for chain in REPLY_CHAINS:
            if tuple(parts[-len(chain):]) == chain and (self.active or has_model):
                return True
        if len(parts) > 1 and parts[-1] in REPLY_METHODS:
            return True
        if not self.active:
            return False
        if head and qualified == "transformers.pipeline":
            return False
        if len(parts) == 1:  # generator = pipeline("text-generation"); generator(prompt)
            return parts[0] in self.objects
        receiver = ".".join(parts[:-1])
        if parts[-1] in AI_OBJECT_METHODS:
            return receiver in self.objects or parts[-2] in AI_OBJECT_NAMES or \
                self._from_ai(node.func.value)
        return parts[-1] == "decode" and "tokenizer" in parts[-2]

    @staticmethod
    def model_chooses(arg: ast.arg) -> bool:
        """Can the model pick this tool parameter, or does the framework inject it?"""
        if arg.arg in CONTEXT_NAMES:
            return False
        names = {_last(n) for n in ast.walk(arg.annotation) if isinstance(n, (ast.Name, ast.Attribute))} \
            if arg.annotation is not None else set()
        return not names & CONTEXT_TYPES and not any(n.startswith("Injected") for n in names)


def owasp_llm(sources) -> Optional[str]:
    """OWASP Top 10 for LLM applications (2025) category, when only a model feeds the finding."""
    if not sources or not all(TOOL_ARGUMENT in s or MODEL_OUTPUT in s for s in sources):
        return None
    return "LLM05:2025 Improper Output Handling" if any(MODEL_OUTPUT in s for s in sources) \
        else "LLM06:2025 Excessive Agency"
