"""Legitimate request paths that look a little like attacks.

The evasion corpus measures what the injection detector catches; this list measures what it
must leave alone. Each path is something real applications send: apostrophes in names, prose
with SQL words in it, relative links, template syntax in documentation searches, URLs in
redirect parameters, HTML entities in form values. `tests/unit/test_benign_paths.py` asserts
that none of them produces a finding at all (not even one under the alert threshold).
"""

from __future__ import annotations

BENIGN_PATHS: list[str] = [
    # names, prose and search terms
    "/search?q=o'brien",
    "/search?q=O%27Reilly+books",
    "/users?name=D'Angelo&sort=asc",
    "/search?q=select+a+plan+from+the+pricing+page",
    "/search?q=union+station+to+airport",
    "/search?q=drop+shipping+and+delete+account",
    "/search?q=how+to+sleep+better",
    "/search?q=cat+food+for+kittens",
    "/search?q=rock+%26+roll",
    "/search?q=salt+%26+pepper%3B+garlic",
    "/blog/2024/10/what-is-sql-injection",
    "/docs/security/xss-prevention",
    "/search?q=the+etc+folder+in+linux",
    "/search?q=windows+11+update",
    "/search?q=r%C3%A9sum%C3%A9+caf%C3%A9",
    "/search?q=%EF%BC%A1%EF%BC%A2%EF%BC%A3",  # full-width ABC
    "/search?q=1%2B1%3D2",
    "/search?q=a%3Db+or+c%3Dd",
    "/products?id=42&ref=newsletter",
    "/api/v1/orders?status=open&limit=50&offset=100",
    "/api/v1/items?filter=price%3E100%3Bcolor%3Dred",
    # relative links, files and redirects
    "/static/css/../img/logo.png",
    "/download?file=reports/2024/q3.pdf",
    "/download?file=..%2Fshared%2Freadme.txt",
    "/docs/getting-started/../install",
    "/login?next=/account/settings",
    "/login?next=https%3A%2F%2Fapp.example.test%2Fhome",
    "/redirect?url=https://example.test/a?b=c",
    "/files/etc/notes.txt",
    "/api/v1/hosts?name=etc-server-01",
    # template syntax and code in documentation searches
    "/docs/search?q=%7B%7B+user.name+%7D%7D",
    "/docs/search?q=handlebars+%7B%7Bvariable%7D%7D",
    "/docs/search?q=%24%7BHOME%7D+variable",
    "/docs/search?q=jinja+%7B%25+for+%25%7D+loop",
    "/docs/search?q=python+__init__+method",
    "/docs/search?q=what+does+%24(pwd)+do",
    "/docs/search?q=chmod+permissions",
    "/docs/search?q=curl+examples",
    "/docs/search?q=onload+event",
    "/docs/search?q=button+onclick%3Dhandler",
    "/docs/search?q=7%2B7+in+a+template",
    "/docs/search?q=javascript+tutorial",
    # HTML entities and markup-looking values in forms
    "/comment?text=Tom+%26amp%3B+Jerry",
    "/comment?text=5+%26lt%3B+10",
    "/comment?text=%26copy%3B+2026",
    "/comment?text=I+%3C3+this",
    "/comment?text=2%3E1",
    "/comment?text=line+one%0Aline+two",
    "/comment?text=first%0Athen+id+like+to+add",
    "/comment?text=see+you%0Acat",
    "/s?q=details+open",
    "/settings?ontop=1&online=true",
    # tracking and query plumbing
    "/?utm_source=mail&utm_medium=email&utm_campaign=launch",
    "/p?a=1&b=2&c=%2A",
    "/p?glob=*.txt",
    "/p?pattern=file%3F.log",
    "/api/v1/search?q=name%3A%22acme%22",
    "/page?lang=en&theme=dark#section-2",
]
