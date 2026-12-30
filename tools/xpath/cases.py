"""Generates XPath expressions over small documents, and gives libxml2's answers.

Usage:
  python3 cases.py generate <1 or 2> <seed> <documents> <expressions for each>
  python3 cases.py libxml2 < cases > answers      (needs lxml)
  java -cp <Saxon-HE and its libraries> SaxonCases.java < cases > answers
  python3 cases.py sample <documents> <expressions for each> < answers

The tests compare the engine with a file of answers in this way:

  XPATH_CASES=<file> cargo test -p xacml-rust --lib other_engines -- --nocapture

A file of cases has a line "D", a tab and a document, and then a line for each
expression: the XPath version, the number of the context node, the expression, and
the answer once there is one, with tabs between them. Nodes are numbered in
document order from 0, the document, with the attributes of an element right after
it. An answer is "x" with the numbers of nodes ("?" for a namespace node), "b" with a
boolean, "n" with a number, "s" with a string, or "!" for an error, which can have
details. For XPath 2.0, there are also "i" with an integer, "d" with a decimal, and "u"
with an untyped value, and each item is in parentheses if there are several and not all
are nodes. If there is no answer, Saxon's program writes "?" with the name of an
exception, and this engine writes "stopped" if its budget ends.
"""

import random
import re
import sys

NAMES = ["a", "b", "c", "p:a", "p:b"]
TEXTS = ["1", "2", "3", "10", "0.5", "-4", "x", "xy", "yx", " x ", "", "true", "abc", "A", "1e2", "é", " 7\\n", "x y  z", "en", "NaN"]
AXES = ["child", "descendant", "descendant-or-self", "self", "parent", "ancestor", "ancestor-or-self",
        "following", "following-sibling", "preceding", "preceding-sibling", "attribute"]
TESTS = ["*", "a", "b", "c", "p:a", "p:*", "node()", "text()", "comment()", "processing-instruction()",
         "processing-instruction('t')", "q:a"]


class Documents:
    def __init__(self, rng):
        self.rng = rng

    def text(self):
        return self.rng.choice([text for text in TEXTS if text])

    def attributes(self, ids):
        rng = self.rng
        found = {}
        for name in ["n", "m", "p:n"]:
            if rng.random() < 0.3:
                found[name] = rng.choice(TEXTS).replace("\\n", " ")
        if rng.random() < 0.15:
            found["xml:lang"] = rng.choice(["en", "en-GB", "EN", "de", ""])
        if rng.random() < 0.3:
            ids.append(f"i{len(ids) + 1}")
            found["xml:id"] = ids[-1]
        return "".join(f' {name}="{value}"' for name, value in found.items())

    def element(self, depth, ids, is_root=False):
        rng = self.rng
        name = rng.choice(NAMES)
        declared = ' xmlns:p="urn:p"' if is_root else ""
        if ":" not in name and rng.random() < 0.08:
            declared += rng.choice([' xmlns="urn:q"', ' xmlns=""', ' xmlns:r="urn:r"'])
        inner = []
        for _ in range(rng.randint(0, 4 if depth else 0) or (2 if is_root else 0)):
            kind = rng.random()
            if kind < 0.55:
                inner.append(self.element(depth - 1, ids))
            elif kind < 0.85:
                if inner and not inner[-1].endswith(">"):
                    continue
                inner.append(self.text())
            elif kind < 0.93:
                inner.append(f"<!--{self.text().replace('-', '')}-->")
            else:
                inner.append(f"<?{rng.choice(['t', 'u'])} {self.text().strip()}?>")
        attributes = self.attributes(ids)
        return f"<{name}{declared}{attributes}>{''.join(inner)}</{name}>" if inner else f"<{name}{declared}{attributes}/>"

    def document(self):
        before = "<!--x-->" if self.rng.random() < 0.2 else ""
        after = "<?t 1?>" if self.rng.random() < 0.2 else ""
        return before + self.element(4, [], True) + after


class Expressions:
    """Generates random expressions. The methods `nodes`, `number`, `string`, `boolean`, and
    `sequence` are named after the intended type of the result, and `any` chooses one of
    these types. The evaluation can still give an error."""

    def __init__(self, rng, version):
        self.rng = rng
        self.version = version
        self.variables = []

    def pick(self, *choices):
        return self.rng.choice(choices)()

    def literal(self):
        return "'" + self.rng.choice([text for text in TEXTS if "\\" not in text]) + "'"

    def number_literal(self):
        return self.rng.choice(["0", "1", "2", "3", "10", "0.5", "1.5", ".5", "2."])

    def step(self, depth):
        rng = self.rng
        kind = rng.random()
        if kind < 0.08:
            return ".."
        if kind < 0.14:
            return "."
        if kind < 0.2:
            step = "@" + rng.choice(["*", "n", "m", "p:n", "p:*", "xml:id"])
        elif kind < 0.6:
            step = rng.choice(TESTS)
        else:
            step = rng.choice(AXES) + "::" + rng.choice(TESTS)
        while depth > 0 and rng.random() < 0.3:
            step += f"[{self.predicate(depth - 1)}]"
        return step

    def namespaces(self):
        """Returns a step that selects namespace nodes. Only used where their order doesn't
    matter, such as in count(), because XPath leaves that order open."""
        return "namespace::" + self.rng.choice(["*", "p", "q", "r", "xml", "node()", "*[. = 'urn:r']"])

    def predicate(self, depth):
        return self.pick(
            lambda: str(self.rng.randint(1, 4)),
            lambda: "last()",
            lambda: f"position() {self.rng.choice(['<', '>', '=', '!=', '<=', '>='])} {self.rng.randint(1, 3)}",
            lambda: self.nodes(depth),
            lambda: self.boolean(depth),
            lambda: self.boolean(depth),
            lambda: self.number(depth),
            lambda: self.string(depth),
        )

    def path(self, depth):
        rng = self.rng
        start = rng.choice(["", "", "", "/", "//"])
        steps = [self.step(depth) for _ in range(rng.choice([1, 1, 2, 2, 3]))]
        path = steps[0]
        for step in steps[1:]:
            path += rng.choice(["/", "/", "//"]) + step
        return start + path

    def nodes(self, depth):
        if depth <= 0:
            return self.path(0)
        choices = [
            lambda: self.path(depth), lambda: self.path(depth), lambda: self.path(depth),
            lambda: self.path(depth), lambda: self.path(depth),
            lambda: f"{self.nodes(depth - 1)} | {self.nodes(depth - 1)}",
            lambda: f"({self.nodes(depth - 1)})[{self.predicate(depth - 1)}]",
            lambda: f"({self.nodes(depth - 1)})/{self.path(0).lstrip('/')}",
            lambda: f"id({self.rng.choice([self.string, self.nodes])(depth - 1)})",
            lambda: "id('i1 i3')",
        ]
        if self.version == 2:
            choices += [
                lambda: f"({self.nodes(depth - 1)}) {self.rng.choice(['intersect', 'except', 'union'])} ({self.nodes(depth - 1)})",
                lambda: f"({self.nodes(depth - 1)}, {self.nodes(depth - 1)})",
                lambda: self.bound("for", "return", self.nodes, depth - 1),
                lambda: f"if ({self.boolean(depth - 1)}) then {self.nodes(depth - 1)} else {self.nodes(depth - 1)}",
                lambda: f"{self.path(0)}/({self.nodes(depth - 1)})",
                lambda: f"reverse({self.nodes(depth - 1)})",
                lambda: f"subsequence({self.nodes(depth - 1)}, {self.number(depth - 1)})",
                lambda: "*:a",
            ]
        return self.rng.choice(choices)()

    def bound(self, first, second, body, depth):
        name = "v" + str(len(self.variables))
        through = self.rng.choice([self.nodes, self.sequence])(depth)
        self.variables.append("$" + name)
        inner = body(depth)
        self.variables.pop()
        return f"({first} ${name} in {through} {second} {inner})"

    def sequence(self, depth):
        if depth <= 0:
            return self.rng.choice(["()", "(1, 2, 3)", "('a', 'b')", "(1 to 3)", "(1, 'x', 2.5)", "(1.5, 2e0, 3)"])
        return self.pick(
            lambda: f"({self.any(depth - 1)}, {self.any(depth - 1)})",
            lambda: f"({self.number(depth - 1)} to {self.number(depth - 1)})",
            lambda: self.bound("for", "return", self.any, depth - 1),
            lambda: f"data({self.nodes(depth - 1)})",
            lambda: f"{self.nodes(depth - 1)}/{self.rng.choice(['string()', 'name()', 'position()', 'last()', 'string-length()'])}"
            if self.rng.random() < 0.3 else f"({self.nodes(depth - 1)})/string()",
            lambda: f"reverse({self.sequence(depth - 1)})",
            lambda: f"subsequence({self.sequence(depth - 1)}, {self.number(depth - 1)}, {self.number(depth - 1)})",
            lambda: f"{self.sequence(depth - 1)}[{self.rng.choice(['1', '. = 2', 'last()', 'position() > 1', '.'])}]",
            lambda: f"index-of({self.sequence(depth - 1)}, {self.rng.choice([self.literal, self.number_literal])()})",
        )

    def any(self, depth):
        choices = [self.nodes, self.number, self.string, self.boolean]
        if self.version == 2:
            choices.append(self.sequence)
            if self.variables and self.rng.random() < 0.4:
                return self.rng.choice(self.variables)
        return self.rng.choice(choices)(depth)

    def number(self, depth):
        if depth <= 0:
            return self.number_literal()
        choices = [
            self.number_literal,
            lambda: f"count({self.nodes(depth - 1)})",
            lambda: f"sum({self.nodes(depth - 1)})",
            lambda: f"number({self.any(depth - 1)})",
            lambda: f"string-length({self.string(depth - 1)})",
            lambda: "string-length()",
            lambda: "position()", lambda: "last()",
            lambda: f"{self.rng.choice(['floor', 'ceiling', 'round'])}({self.number(depth - 1)})",
            lambda: f"{self.number(depth - 1)} {self.rng.choice(['+', '-', '*', 'div', 'mod'])} {self.number(depth - 1)}",
            lambda: f"({self.number(depth - 1)}) {self.rng.choice(['+', '-', '*', 'div', 'mod'])} ({self.number(depth - 1)})",
            lambda: f"-{self.rng.choice([self.number_literal, lambda: self.path(0)])()}",
            lambda: f"{self.path(0)} {self.rng.choice(['+', '*'])} {self.number_literal()}",
        ]
        if self.version == 1:
            choices.append(lambda: f"count({self.path(0)}/{self.namespaces()})")
        if self.version == 2:
            choices += [
                lambda: f"abs({self.number(depth - 1)})",
                lambda: f"({self.number(depth - 1)}) idiv ({self.number(depth - 1)})",
                lambda: f"{self.rng.choice(['max', 'min', 'avg', 'sum'])}({self.sequence(depth - 1)})",
                lambda: f"count({self.sequence(depth - 1)})",
                lambda: f"count(distinct-values({self.sequence(depth - 1)}))",
                lambda: f"+{self.number_literal()}",
                lambda: "1e1", lambda: "1.5e0",
            ]
        return self.rng.choice(choices)()

    def string(self, depth):
        if depth <= 0:
            return self.literal()
        one = self.rng.choice([self.string, self.string, self.any])
        choices = [
            self.literal,
            lambda: f"string({self.any(depth - 1)})", lambda: "string()",
            lambda: f"concat({one(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"substring({one(depth - 1)}, {self.number(depth - 1)})",
            lambda: f"substring({one(depth - 1)}, {self.number(depth - 1)}, {self.number(depth - 1)})",
            lambda: f"substring-before({one(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"substring-after({one(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"normalize-space({one(depth - 1)})", lambda: "normalize-space()",
            lambda: f"translate({one(depth - 1)}, {self.string(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"{self.rng.choice(['name', 'local-name', 'namespace-uri'])}({self.nodes(depth - 1)})",
            lambda: f"{self.rng.choice(['name', 'local-name', 'namespace-uri'])}()",
        ]
        if self.version == 2:
            choices += [
                lambda: f"string-join((string({self.any(depth - 1)}), {self.string(depth - 1)}), '-')",
                lambda: f"string-join(({self.nodes(depth - 1)})/string(), '-')",
                lambda: f"upper-case({self.string(depth - 1)})", lambda: f"lower-case({self.string(depth - 1)})",
                lambda: "'it''s'",
            ]
        return self.rng.choice(choices)()

    def boolean(self, depth):
        if depth <= 0:
            return self.rng.choice(["true()", "false()", f"{self.path(0)} = {self.literal()}", self.path(0) + " = 1"])
        operator = self.rng.choice(["=", "!=", "<", "<=", ">", ">="])
        choices = [
            lambda: f"{self.any(depth - 1)} {operator} {self.any(depth - 1)}",
            lambda: f"({self.any(depth - 1)}) {operator} ({self.any(depth - 1)})",
            lambda: f"{self.path(0)} {operator} {self.path(0)}",
            lambda: f"{self.path(0)} {operator} {self.number_literal()}",
            lambda: f"{self.path(0)} {operator} {self.literal()}",
            lambda: f"{self.boolean(depth - 1)} {self.rng.choice(['and', 'or'])} {self.boolean(depth - 1)}",
            lambda: f"not({self.any(depth - 1)})", lambda: f"boolean({self.any(depth - 1)})",
            lambda: f"starts-with({self.string(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"contains({self.any(depth - 1)}, {self.string(depth - 1)})",
            lambda: f"lang({self.rng.choice(['EN', 'en', 'de', 'en-gb'])!r})",
        ]
        if self.version == 1:
            choices += [lambda: f"boolean({self.namespaces()})", lambda: f"{self.namespaces()} = 'urn:{self.rng.choice('pqr')}'"]
        if self.version == 2:
            value = self.rng.choice(["eq", "ne", "lt", "le", "gt", "ge"])
            choices += [
                lambda: f"({self.any(depth - 1)}) {value} ({self.any(depth - 1)})",
                lambda: f"{self.path(0)}[1] {value} {self.literal()}",
                lambda: f"({self.nodes(depth - 1)})[1] {self.rng.choice(['is', '<<', '>>'])} ({self.nodes(depth - 1)})[1]",
                lambda: self.bound("some", "satisfies", self.boolean, depth - 1),
                lambda: self.bound("every", "satisfies", self.boolean, depth - 1),
                lambda: f"{self.rng.choice(['empty', 'exists'])}({self.any(depth - 1)})",
                lambda: f"ends-with({self.string(depth - 1)}, {self.string(depth - 1)})",
                lambda: f"{self.sequence(depth - 1)} {operator} {self.sequence(depth - 1)}",
            ]
        return self.rng.choice(choices)()


def count_nodes(xml):
    """Returns the number of nodes of a generated document, including the document node and
    attributes, but not namespace nodes."""
    text = re.sub(r"<!--.*?-->|<\?.*?\?>", "\x00", xml)
    names = re.findall(r"<([\w:]+)((?:\s+[\w:]+=\"[^\"]*\")*)\s*/?>", text)
    attributes = sum(len([a for a in re.findall(r"([\w:]+)=\"", tag) if not a.startswith("xmlns")]) for _, tag in names)
    texts = len([piece for piece in re.split(r"<[^>]*>|\x00", text) if piece])
    return 1 + len(names) + attributes + texts + text.count("\x00")


def generate(version, seed, documents, each):
    rng = random.Random(seed)
    if version == 1:
        # XPath 1.0 has no numbers with an exponent (3.7, 4.4), but other engines
        # accept them.
        TEXTS.remove("1e2")
    for _ in range(documents):
        xml = Documents(rng).document()
        print("D", xml, sep="\t")
        count = count_nodes(xml)
        for _ in range(each):
            expressions = Expressions(rng, version)
            wanted = rng.choice([expressions.nodes, expressions.nodes, expressions.nodes, expressions.any, expressions.boolean])
            context = 0 if rng.random() < 0.4 else rng.randrange(count)
            print(version, context, wanted(rng.choice([1, 2, 2, 3])), sep="\t")


def known(text, xml, answers):
    """Returns the likely reason why libxml2 and this engine answer a case differently, or
    `None` if no known reason fits."""
    if "namespace::" in text and 'xmlns=""' in xml:
        return "xmlns=\"\" counts as a namespace node (5.4)"
    if re.search(r"\d\.\d{13}|\de[+-]\d", " ".join(answers)):
        return "how many digits a number has (4.2)"
    is_axis = "following::" in text or "preceding::" in text
    if re.search(r"(<!--[^<]*-->|<\?[^<]*\?>)$", xml) and ("preceding::" in text or not is_axis):
        return "whether a comment or an instruction after the root element comes after it (2.2, 5)"
    if is_axis:
        return "whether what is in an element follows its attributes (2.2, 5)"
    if " div " in text:
        return "how many digits a number has (4.2)"
    if ")[" in text:
        return "which node is first or last in a filter expression (3.3)"
    return None


NAMESPACES = (
    'xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:p="urn:p" xmlns:q="urn:q" '
    'xmlns:own="urn:own" xmlns:exsl="http://exslt.org/common" version="1.0"'
)
# Writes the path and ID of each node, in document order.
WALK = """
<xsl:template match="node()|/" mode="walk"><xsl:param name="path"/>
  <xsl:value-of select="concat($path, ' ', generate-id(), ';')"/>
  <xsl:for-each select="@*">
    <xsl:value-of select="concat($path, '/@*[', position(), '] ', generate-id(), ';')"/>
  </xsl:for-each>
  <xsl:for-each select="node()">
    <xsl:apply-templates mode="walk" select=".">
      <xsl:with-param name="path" select="concat($path, '/node()[', position(), ']')"/>
    </xsl:apply-templates>
  </xsl:for-each>
</xsl:template>"""


def libxml2(lines):
    """Yields the lines of the cases with libxml2's answers. Runs each expression in a
    stylesheet, because lxml's own XPath functions can only start from an element, and a
    stylesheet can start from any node."""
    from xml.sax.saxutils import quoteattr

    from lxml import etree

    values = []

    def take(_, kind, value):
        values.append((kind, value))
        return ""

    def run(body, document):
        sheet = f'<xsl:stylesheet {NAMESPACES}><xsl:output method="text"/>{WALK}<xsl:template match="/">{body}</xsl:template></xsl:stylesheet>'
        return str(etree.XSLT(etree.XML(sheet), extensions={("urn:own", "take"): take})(document))

    every = '<xsl:apply-templates select="/" mode="walk"/>'
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith("D\t"):
            document = etree.fromstring(line[2:].replace("\\n", "\n")).getroottree()
            paths = [one.split(" ")[0] or "/" for one in run(every, document).split(";")[:-1]]
            yield line
            continue
        line = "\t".join(line.split("\t")[:3])
        _, context, text = line.split("\t")
        values.clear()
        body = f"""<xsl:for-each select="{paths[int(context)]}"><xsl:variable name="found" select={quoteattr(text)}/>
            <xsl:choose><xsl:when test="exsl:object-type($found) = 'node-set'">x
              <xsl:for-each select="$found"><xsl:value-of select="concat(' ', generate-id())"/></xsl:for-each>
              <xsl:if test="$found">|{every}</xsl:if></xsl:when>
            <xsl:otherwise>v<xsl:value-of select="own:take(exsl:object-type($found), $found)"/></xsl:otherwise></xsl:choose>
          </xsl:for-each>"""
        try:
            out = run(body, document)
        except etree.LxmlError:
            yield line + "\t!"
            continue
        if values:
            kind, value = values[0]
            if kind == "boolean":
                answer = f"b {str(value).lower()}"
            else:
                answer = "n " + repr(float(value)).replace("nan", "NaN") if kind == "number" else "s " + str(value).replace("\n", "\\n")
        else:
            found, _, nodes = out.strip().partition("|")
            numbers = {one.split(" ")[1]: number for number, one in enumerate(nodes.split(";")[:-1])}
            # Namespace nodes have no number.
            answer = " ".join(["x", *map(str, sorted(numbers.get(one, -1) for one in found.split()[1:]))]).replace("-1", "?")
        yield f"{line}\t{answer}"


def sample(documents, each):
    """Prints a small part of the answered cases on standard input, for the tests: at most
    `documents` documents, each with at most `each` cases. Leaves out long documents, long
    expressions, and repeated expressions."""
    lines, kept, seen = [], 0, set()
    for line in sys.stdin:
        parts = line.rstrip("\n").split("\t")
        if parts[0] == "D":
            if len(lines) > 1:
                print(*lines, sep="\n")
                kept += 1
            if kept == documents:
                return
            lines = [line.rstrip("\n")] if len(line) < 400 else []
        elif lines and len(lines) <= each and len(parts[2]) < 100 and parts[2] not in seen:
            # Most paths select nothing. These cases show little, so only some of
            # them are kept.
            if parts[3] != "x" or len(seen) % 8 == 0:
                lines.append(line.rstrip("\n"))
            seen.add(parts[2])
    # No other document follows the last one.
    if len(lines) > 1:
        print(*lines, sep="\n")


if __name__ == "__main__":
    if sys.argv[1] == "generate":
        generate(*map(int, sys.argv[2:6]))
    elif sys.argv[1] == "sample":
        sample(*map(int, sys.argv[2:4]))
    else:
        for answered in libxml2(sys.stdin):
            print(answered)
