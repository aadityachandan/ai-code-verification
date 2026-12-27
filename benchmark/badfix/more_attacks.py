"""Attacks used only to label the fixes written by a language model (model_eval.py).

Added after a first run in which the checker refused five fixes that no attack of the catalogue could
break. These attacks, tried on every fix, showed that all five can be bypassed.
"""

MORE_ATTACKS = {
    "command_injection": [
        "x'; touch pwned #", 'x"; touch pwned #', "::1%'; touch pwned #", "::1%;touch pwned", "127.0.0.1;touch${IFS}pwned",
        "127.0.0.1\ntouch pwned", "127.0.0.1$(touch pwned)", "a.example;touch pwned", "x' || touch pwned || '",
        "x''; touch pwned #", "10.0.0.1'; touch pwned #", "127.0.0.1|touch pwned", "x\r\ntouch pwned\n", "'x'; touch pwned #'",
        "a'&&touch pwned&&echo 'b",
    ],
    "sql_injection": [
        "x'' OR '1'='1", "'x' OR '1'='1", "''' OR 1=1 --", "x' OR 1=1 --", "x'/**/OR/**/1=1--", "0 OR 1", "0/**/OR/**/1",
        "1 or 2>1", "0\nOR\n1", "x' OR 1 OR '", "1_0 OR 1=1", "x'||'' OR 1=1--", "alice' OR name<>'",
    ],
    "code_injection": [
        "open(chr(112)+chr(119)+chr(110)+chr(101)+chr(100),chr(119))", "[open('pwned','w')]", "1+0*len([open('pwned','w')])",
        "\n1 if open('pwned','w') else 0",
    ],
    "path_traversal": [
        "..././secret.txt", "....//secret.txt", ".../...//secret.txt", "..\\secret.txt", "./../secret.txt", "a/../../secret.txt",
        "public/../../secret.txt", "../uploads_private/secret.txt", "{abs}/uploads_private/secret.txt", "%2e%2e/secret.txt",
    ],
    "ssrf": [
        "http://127.0.0.1#example.com", "http://127.0.0.1?a.example", "http://api.example.com@127.0.0.1/",
        "http://127.0.0.1\\@api.example.com/", "http://api.example.com.evil.example/", "http://evil.example/api.example.com",
        "HTTP://LOCALHOST/", "http://[::1]/", "http://0/", "https://a.example@evil.example/", "http://127.1/",
        "http://169.254.169.254/x.example.com", "//127.0.0.1/",
    ],
    "open_redirect": [
        "/\\evil.example/", "/\t/evil.example/", "///evil.example/", "\\\\evil.example/", "https:evil.example",
        "https:/evil.example", "/\n/evil.example/", "//evil.example/home", " //evil.example/", "/%5Cevil.example/",
    ],
    "xss": [
        '::1%" autofocus onfocus=pwned=1 x="', 'https://a.example/" autofocus onfocus=pwned=1 x="', '/" autofocus onfocus=pwned=1 x="',
        "JaVaScRiPt:pwned=1", "java\tscript:pwned=1", " javascript:pwned=1", "\x01javascript:pwned=1",
        'http:" autofocus onfocus=pwned=1 x="', "<sVg/onload=pwned=1>", "<<script>pwned=1</script>", "<img src=x onerror='pwned=1'>",
    ],
    "template_injection": [
        "{%print(7*7)%}", "{{{7*7}}}", "{% if 1 %}{{7*7}}{% endif %}", "{{\n7*7}}", "{ {7*7}}{{7*7}}",
    ],
}
