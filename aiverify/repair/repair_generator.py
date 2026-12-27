import ast
def add_subprocess_import(tree):
    for node in tree.body:
        if isinstance(node, ast.Import):
            for name in node.names:
                if name.name == "subprocess":
                    return tree  # already imported

    # add import at top
    import_node = ast.Import(names=[ast.alias(name="subprocess", asname=None)])
    tree.body.insert(0, import_node)

    return tree
import ast

def add_ast_import(tree):
    # Check if 'ast' is already imported
    for node in tree.body:
        if isinstance(node, ast.Import):
            for name in node.names:
                if name.name == "ast":
                    return tree  # already present

        # also handle: from ast import ...
        if isinstance(node, ast.ImportFrom):
            if node.module == "ast":
                return tree  # already present

    # If not found → add import at top
    import_node = ast.Import(
        names=[ast.alias(name="ast", asname=None)]
    )

    tree.body.insert(0, import_node)

    return tree


def _without_names(node):
    """None, {} or {"__builtins__": ...}: a scope that gives eval() no variables."""
    if isinstance(node, ast.Constant):
        return node.value is None
    return isinstance(node, ast.Dict) and all(isinstance(k, ast.Constant) and k.value == "__builtins__" for k in node.keys)


class ASTFixer(ast.NodeTransformer):

    def visit_Call(self, node):
        # Fix eval() → ast.literal_eval()
        # eval(text, {"x": x}) needs its variables, which literal_eval() does not know: no fix.
        extra = [*node.args[1:], *(k.value for k in node.keywords)]
        if isinstance(node.func, ast.Name) and node.func.id == "eval" and all(map(_without_names, extra)):
            node.args, node.keywords = node.args[:1], []
            node.func = ast.Attribute(
                value=ast.Name(id="ast", ctx=ast.Load()),
                attr="literal_eval",
                ctx=ast.Load()
            )

        return self.generic_visit(node)
    def visit_BinOp(self, node):
        # 🔴 Detect division
        if isinstance(node.op, ast.Div):

            # 🔴 Check if right side is 0
            if isinstance(node.right, ast.Constant) and node.right.value == 0:

                # Replace 0 → 1
                node.right = ast.Constant(value=1)

        return self.generic_visit(node)
class RepairGenerator:
    def __init__(self):
        pass
    def apply_fix(self, code, issue):
        issue_type = issue["type"]

        from aiverify.repair.rules import RULES, apply_rule
        if issue_type in RULES:
            fixed = apply_rule(code, issue)
            return fixed if fixed is not None else code

        if issue_type == "EvalUsage" or issue_type == "EvalUserInput" or issue_type=="EvalTainted":
            try:
                tree = ast.parse(code)
                fixer = ASTFixer()
                before = ast.dump(tree)
                new_tree = fixer.visit(tree)
                if ast.dump(new_tree) == before:
                    return code
                new_tree = add_ast_import(new_tree)
                

                return ast.unparse(new_tree)  # convert AST → code

            except:
                return code

        elif issue_type== "DivisionByZero":
            try:
                tree = ast.parse(code)
                fixer = ASTFixer()
                new_tree = fixer.visit(tree)
                return ast.unparse(new_tree)  # convert AST → code

            except:
                return code


        return code

    def generate_fix(self, issue):
        issue_type = issue["type"]

        severity_map = {
    # 🔴 CRITICAL / HIGH SECURITY (tainted)
    "EvalTainted": "CRITICAL",
    "ExecTainted": "CRITICAL",
    "CommandInjection": "CRITICAL",
    "UnsafeDeserialization": "CRITICAL",
    "SQLInjection": "CRITICAL",
    "PathTraversal": "CRITICAL",

    # ⚠️ HIGH RISK (non-tainted but dangerous)
    "EvalUsage": "HIGH",
    "ExecUsage": "HIGH",
    "OSCommand": "HIGH",
    "SQLInjectionRisk": "HIGH",
    "PathTraversalRisk": "HIGH",
    "UnsafeDeserializationRisk": "HIGH",

    # 🔐 Secrets
    "HardcodedSecret": "HIGH",
    "MongoURI": "HIGH",

    # 🐞 Bugs
    "DivisionByZero": "MEDIUM",
    "IndexOutOfBounds": "MEDIUM",
    "InfiniteLoop": "MEDIUM",
    "EmptyExcept": "MEDIUM",
    "BroadException": "MEDIUM",

    "NoneComparison": "LOW"
}
            # 🔥 NEW: Confidence calculation (simple logic)
        confidence_map = {
        "EvalUsage": 95,
        "EvalUserInput": 98,
        "ExecUsage": 95,
        "OSCommand": 90,

        "DivisionByZero": 85,
        "IndexOutOfBounds": 75,
        "InfiniteLoop": 70,

        "NoneComparison": 60
    }

        severity = severity_map.get(issue_type, "LOW")
        confidence = confidence_map.get(issue_type, 50)

        if issue_type == "EvalUsage":
            fix = "Replace eval() with ast.literal_eval()"
        elif issue_type == "ExecUsage":
            fix = "Avoid exec(), refactor code"
        elif issue_type in ("OSCommand", "CommandInjection"):
            fix = "Pass an argument list to subprocess (no shell)"
        elif issue_type == "ArgumentInjection":
            fix = 'Put "--" before untrusted values, or reject values that start with "-"'
        elif issue_type in ("SQLInjection", "SQLInjectionRisk"):
            fix = "Use bound query parameters instead of string interpolation"
        elif issue_type in ("UnsafeDeserialization", "UnsafeDeserializationRisk"):
            fix = "Use json / yaml.safe_load instead of pickle-style deserializers"
        elif issue_type in ("PathTraversal", "PathTraversalRisk", "TarSlip"):
            fix = "Resolve the path and reject anything outside the base directory"
        elif issue_type in ("SSRF", "SSRFRisk"):
            fix = "Allow only known hosts, or refuse addresses that resolve to a private network"
        elif issue_type == "OpenRedirect":
            fix = "Only redirect to local paths"
        elif issue_type in ("TemplateInjection", "TemplateInjectionRisk"):
            fix = "Pass user data as template variables, never as template source"
        elif issue_type in ("XSS", "XSSRisk"):
            fix = "Escape user data before putting it in HTML"
        elif issue_type in ("XXE", "XXERisk"):
            fix = "Parse untrusted XML with defusedxml"
        elif issue_type == "HardcodedSecret":
            fix = "Move secrets to environment variables"
        elif issue_type == "MongoURI":
            fix = "Store Mongo URI in .env file"
        elif issue_type == "DivisionByZero":
            fix = "Check denominator before division"
        elif issue_type == "NoneComparison":
            fix = "Use 'is None' instead of '== None'"
        elif issue_type == "InfiniteLoop":
            fix = "Ensure loop has break/return condition"
        elif issue_type == "IndexOutOfBounds":
            fix = "Check index limits properly"
        elif issue_type == "EmptyExcept":
            fix = "Handle exception properly or log the error"

        elif issue_type == "BroadException":
            fix = "Catch specific exceptions instead of general Exception"

        elif issue_type == "EvalUserInput":
            fix = "Avoid eval() on user input, use safer parsing methods"
        elif issue_type == "EvalTainted":
            fix = "Replaced eval() with ast.literal_eval() using AST transformation"
        else:
            fix = "No fix available"
        

        return {
            "fix": fix,
            "severity": severity,
            "confidence": confidence
        }