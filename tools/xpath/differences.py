"""Sorts the cases of cases.py that engines answer differently, by cause.

Usage:
  python3 differences.py <1 or 2> < cases

The environment variables XPATH_OWN and XPATH_SAXON are the commands that read cases
and write them with the answers of this engine and of Saxon. For XPath 1.0, the
program also gets libxml2's answers.

If this engine and Saxon differ, the program makes the expression smaller for as long
as it finds a shorter one with the same difference. It then evaluates the operands
separately to find the cause. It prints examples of the differences without a known
cause, and exits with 1 if there is one between this engine and Saxon.
"""

import collections
import os
import re
import subprocess
import sys

import cases

TOKEN = re.compile(
    r"\s*('(?:[^']|'')*'|\$\w+|\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?|\.\.|::|//|<=|>=|!=|<<|>>"
    r"|[A-Za-z_*][\w-]*:[A-Za-z_*][\w-]*|\*:[\w-]+|[\w:]*\*|[A-Za-z_][\w.-]*|[-+*/()\[\],|=<>@.$])"
)
GENERAL = ("=", "!=", "<", "<=", ">", ">=")
OPERATORS = [
    ("or",), ("and",), (*GENERAL, "eq", "ne", "lt", "le", "gt", "ge", "is", "<<", ">>"), ("to",), ("+", "-"),
    ("*", "div", "mod", "idiv"), ("|", "union"), ("intersect", "except"),
]


class Node:
    """A part of an expression: its kind, its start and end in the text, the parts in it, and
    the name of its operator, function, or node test."""

    def __init__(self, kind, start, end, parts, name=""):
        self.kind, self.start, self.end, self.parts, self.name = kind, start, end, parts, name


class Parser:
    def __init__(self, text):
        self.tokens, at, self.at = [], 0, 0
        while at < len(text) and text[at:].strip():
            found = TOKEN.match(text, at)
            self.tokens.append((found[1], found.start(1), found.end(1)))
            at = found.end()

    def next(self, ahead=0):
        return self.tokens[self.at + ahead][0] if self.at + ahead < len(self.tokens) else ""

    def take(self, wanted=None):
        token = self.next()
        if wanted and token != wanted:
            raise SyntaxError(f"{token} and not {wanted}")
        self.at += 1
        return token

    def start(self):
        return self.tokens[self.at][1] if self.at < len(self.tokens) else 0

    def end(self):
        return self.tokens[self.at - 1][2]

    def expression(self):
        start, parts = self.start(), [self.single()]
        while self.next() == ",":
            self.take()
            parts.append(self.single())
        return parts[0] if len(parts) == 1 else Node("sequence", start, self.end(), parts)

    def single(self):
        start, word = self.start(), self.next()
        if word in ("for", "some", "every") and self.next(1).startswith("$"):
            self.take(), self.take(), self.take("in")
            parts = [self.single()]
            self.take()
            parts.append(self.single())
            return Node("each", start, self.end(), parts, word)
        if word == "if" and self.next(1) == "(":
            self.take(), self.take()
            parts = [self.expression()]
            self.take(")"), self.take("then")
            parts.append(self.single())
            self.take("else")
            parts.append(self.single())
            return Node("if", start, self.end(), parts)
        return self.binary(0)

    def binary(self, level):
        if level == len(OPERATORS):
            return self.unary()
        start, first = self.start(), self.binary(level + 1)
        while self.next() in OPERATORS[level]:
            operator = self.take()
            first = Node("operator", start, 0, [first, self.binary(level + 1)], operator)
            first.end = self.end()
        return first

    def unary(self):
        if self.next() not in ("-", "+"):
            return self.path()
        start = self.start()
        self.take()
        operand = self.unary()
        return Node("sign", start, self.end(), [operand])

    def path(self):
        start, parts = self.start(), []
        if self.next() in ("/", "//"):
            word = self.next(1)
            if self.take() == "/" and not (word[:1].isalpha() or word[:1] in (".", "@", "(", "*")):
                return Node("path", start, self.end(), [])
        parts.append(self.step())
        while self.next() in ("/", "//"):
            self.take()
            parts.append(self.step())
        if len(parts) == 1 and parts[0].start == start and parts[0].kind != "step":
            return parts[0]
        return Node("path", start, self.end(), parts)

    def step(self):
        start, word, kind, name, parts = self.start(), self.next(), "step", "", []
        if word == "(":
            self.take()
            kind = "group"
            if self.next() != ")":
                parts.append(self.expression())
            self.take(")")
        elif word[:1] in ("'", "$") or word[:1].isdigit() or word[:1] == "." and word[1:2].isdigit():
            self.take()
            kind = "atom"
        elif word in (".", ".."):
            self.take()
        else:
            if word == "@":
                self.take()
            elif self.next(1) == "::":
                self.take(), self.take()
            name = self.take()
            if self.next() == "(":
                is_test = name in ("node", "text", "comment", "processing-instruction")
                kind = "step" if is_test else "call"
                self.take()
                while self.next() != ")":
                    parts.append(self.single())
                    if self.next() == ",":
                        self.take()
                self.take(")")
                if is_test:
                    parts = []
        while self.next() == "[":
            before = self.start()
            self.take()
            inner = self.expression()
            self.take("]")
            parts.append(Node("predicate", before, self.end(), [inner]))
        return Node(kind, start, self.end(), parts, name)


def parse(text):
    parser = Parser(text)
    found = parser.expression()
    if parser.at < len(parser.tokens):
        raise SyntaxError(text)
    return found


def within(node):
    yield node
    for part in node.parts:
        yield from within(part)


def smaller(text, version):
    """Returns shorter variants of an expression, the shortest first. In each, one part is
    removed, or replaced by a part of itself or by a simple expression."""
    root, found = parse(text), set()
    atoms = ["1", "'x'", "a", "true()", ".", "//a", "'1'", *(["()", "(1, 2)"] if version == "2" else [])]

    def put(node, other):
        if len(other) < node.end - node.start:
            found.add((text[:node.start] + other + text[node.end:]).strip())

    for node in within(root):
        if node.kind == "predicate":
            put(node, "")
            continue
        for atom in atoms:
            put(node, atom)
        for part in within(node):
            if part is not node and part.kind != "predicate":
                inner = text[part.start:part.end]
                is_whole = node is root or part.kind not in ("operator", "sequence", "each", "if", "sign")
                put(node, inner if is_whole else f"({inner})")
        if node.kind == "path":
            for index, step in enumerate(node.parts):
                start, end = step.start, step.end
                if index + 1 < len(node.parts):
                    end = node.parts[index + 1].start
                elif index:
                    start = node.parts[index - 1].end
                found.add((text[:start] + text[end:]).strip())
            if text[node.start] == "/" and node.parts:
                put(node, text[node.parts[0].start:node.end])
    return sorted(found - {""}, key=lambda text: (len(text), text))


# ---- the engines ---------------------------------------------------------------


def lines_of(text):
    """Yields the document and the fields of each case in the text."""
    xml = ""
    for line in text.splitlines():
        if line.startswith("D\t"):
            xml = line[2:]
        elif re.match(r"[12]\t\d+\t", line):
            yield xml, *line.split("\t")


def ask(version, wanted):
    """Returns the answers to each case, which is (document, context node, expression): that
    of this engine, that of Saxon, and for XPath 1.0 that of libxml2."""
    documents = {}
    for xml, context, text in wanted:
        documents.setdefault(xml, {})[context, text] = None
    lines = []
    for xml, those in documents.items():
        lines += ["D\t" + xml, *(f"{version}\t{context}\t{text}" for context, text in those)]
    given = "\n".join(lines) + "\n"

    def run(command):
        done = subprocess.run(command, shell=True, input=given, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, encoding="utf-8")
        return [case[-1] for case in lines_of(done.stdout)]

    order = [(xml, context, text) for xml, those in documents.items() for context, text in those]
    answers = [run(os.environ["XPATH_OWN"]), run(os.environ["XPATH_SAXON"])]
    if version == "1":
        answers.append([case[-1] for case in lines_of("\n".join(cases.libxml2(given.splitlines())))])
    if any(len(answer) != len(order) for answer in answers):
        sys.exit("an engine left out cases")
    return dict(zip(order, zip(*answers)))


# This engine's answer if its step budget ended.
STOPPED = "stopped"


def alike(answer):
    """Returns an answer as a list of normalized items for comparison. Leaves out the messages of
    errors, the digits of a decimal after the 15th decimal place, and the difference between
    the types integer and decimal."""
    if answer[0] in "!?":
        return [answer[0]]

    def part(text):
        kind, _, rest = text.partition(" ")
        if kind == "n":
            return f"n {float(rest.replace('INF', 'inf'))!r}"
        if kind in ("i", "d") and rest:
            whole, _, fraction = rest.partition(".")
            return f"d {whole}.{fraction[:15]}" if fraction else f"d {whole}"
        return text

    # Only an answer of several items has parentheses around each item. An answer of one
    # item starts with the letter of its kind.
    items = answer[1:-1].split(")(") if answer[0] == "(" else [answer]
    return [part(text) for text in items]


def difference(answers):
    """Returns how this engine differs from Saxon, or `None` if they agree. The result has
    this engine's error, "stopped" or "value", Saxon's error or "value", and a list that says
    whether libxml2 agrees with this engine. The list is empty if libxml2 wasn't asked."""
    own, saxon = answers[:2]
    if alike(own) == alike(saxon):
        return None
    ours = re.sub(r"\d+", "_", own) if own[0] == "!" else own if own == STOPPED else "value"
    return ours, saxon.split(" ")[0] if saxon[0] in "!?" else "value", [alike(own) == alike(one) for one in answers[2:]]


def reduce(version, found):
    """Returns the smallest cases found that differ in the same way as the given ones, and
    the answers to all cases that were asked."""
    now, known, ended = list(found), dict(found), set()
    ways = [difference(found[case]) for case in now]
    while len(ended) < len(now):
        plans = [
            [] if index in ended else [(xml, context, text) for text in smaller(whole, version)[:150]]
            for index, (xml, context, whole) in enumerate(now)
        ]
        new = dict.fromkeys(case for plan in plans for case in plan if case not in known)
        if new:
            known.update(ask(version, new))
        for index, plan in enumerate(plans):
            better = next((case for case in plan if difference(known[case]) == ways[index]), None)
            if better:
                now[index] = better
            else:
                ended.add(index)
        print(f"{len(new)} asked, {len(now) - len(ended)} still get smaller", file=sys.stderr)
    return now, known


# ---- the causes ----------------------------------------------------------------


CHAINED = "a = b = c without parentheses (1.0: 3.4)"
BOOLEAN = "a boolean with <, <=, > or >= (1.0: 3.4)"
SUM = "sum() of a text that is no number (1.0: 4.4)"
NO_NODES = "a path that can select nothing, such as @a/b, as a number or a string (1.0: 4.2, 4.4)"
IDS = "id() of a number (1.0: 4.1)"
EMPTY_TEXT = "contains(a, '') (1.0: 4.2; functions 7.5.1)"
INFINITY = "the text of an infinity or of the negative zero (1.0: 4.2)"
DIGITS = "how many digits a quotient of xs:decimal has (functions 6.2)"
FRACTION = "substring() from a position that is no integer (1.0: 4.2)"
TWICE = "a node selected twice, or not in document order (1.0: 3.3; 2.0: 3.2)"
QUANTIFIED = "some or every that gives nodes and no boolean (2.0: 3.9)"
UNREACHED = "an error where there is nothing to evaluate it for, or in what is not chosen (2.0: 2.3.1, 2.3.4)"
NOTHING = "an error in the type of an operand or an argument that is empty (2.0: 2.3.1, 3.1.5, 3.4, 3.5)"
OTHER = "an error in an operand beside one that is empty (2.0: 3.1.5, 3.3.1, 3.4, 3.5.1)"
LOGICAL = "an error in one operand of and or or (2.0: 3.6)"
PAIRS = "an error in one pair of values of =, <, and the like (2.0: 3.5.2)"
UNNEEDED = "an error in what the result does not need, as in exists((1, 1 div 0)) (2.0: 2.3.4, 3.1.5)"
DECIMAL = "a whole xs:decimal such as 2 div 2 where an xs:integer is needed (2.0: 3.3.1; functions 6.2.4)"
NAN = "NaN compared with a number (functions 6.3)"
NO_ANSWER = "no answer from the engine"


class Asks(Exception):
    """Raised when a cause depends on a case that the engines haven't answered yet."""


class Values:
    """The answers of this engine and Saxon to the parts of an expression, each evaluated
    separately from the same context node."""

    def __init__(self, known, xml, context):
        self.known, self.xml, self.context = known, xml, context

    def at(self, context):
        return Values(self.known, self.xml, context)

    def both(self, text):
        case = self.xml, self.context, text
        if case not in self.known:
            raise Asks(case)
        return self.known[case][:2]

    def own(self, text):
        return self.both(text)[0]

    def is_empty(self, text):
        return self.own(text) == "x"

    def differ(self, text):
        own, saxon = self.both(text)
        return alike(own) != alike(saxon)


def are_near(own, saxon):
    """Returns whether two answers are written differently, but their numbers differ by at most
    1e-15 of the first."""
    try:
        first, second = float(own.split()[1]), float(saxon.split()[1])
    except (IndexError, ValueError):
        return False
    return own != saxon and abs(first - second) <= 1e-15 * abs(first)


def operands(node):
    return [part for part in node.parts if part.kind not in ("predicate", "step")]


def cause_1(text, value):
    own, saxon = value.both(text)
    if saxon[0] == "?":
        return NO_ANSWER
    if own == STOPPED:
        return None
    if "needs parentheses" in saxon:
        return CHAINED
    if saxon.startswith("!FORG") and "sum(" in text:
        return SUM
    if "XPDY0002" in saxon and any(
        part.kind == "predicate" and value.is_empty(text[node.start:part.start])
        for node in within(parse(text)) for part in node.parts
    ):
        return UNREACHED
    if "XPTY0004" in saxon:
        if "id(" in text and re.search("(xs:integer|xs:double) cannot be converted|Required type is xs:string", saxon):
            return IDS
        return NO_NODES if re.search(r"An item of type (xs:error|\(?[a-z-]+\()", saxon) else None
    if own[0] == "x" and set(own.split()) == set(saxon.split()):
        return TWICE
    if own.replace("Infinity", "INF") == saxon.replace("-0", "0"):
        return INFINITY
    for node in within(parse(text)):
        whole = [text[part.start:part.end] for part in node.parts if part.kind != "predicate"]
        if node.kind == "operator" and node.name in GENERAL[2:] and any(value.own(part)[0] == "b" for part in whole):
            return BOOLEAN
        if node.kind == "call" and node.name == "contains" and value.own(whole[1]) in ("s ", "x"):
            return EMPTY_TEXT
        if node.kind == "call" and node.name == "substring" and re.search(r"\.\d|div", whole[1]):
            return FRACTION
    return None


def reached(text, node, value):
    """Returns the cause if this engine has a value and Saxon has an error, or `None` if it's unknown."""
    begun = [(text[node.start:part.start], part.parts) for part in node.parts if part.kind == "predicate"]
    # The path `/` has no steps.
    if node.kind == "path" and node.parts:
        for index, step in enumerate(node.parts):
            begun += [(text[node.start:part.start], part.parts) for part in step.parts if part.kind == "predicate"]
            after = [part for part in node.parts[index + 1:index + 2] if part.kind != "step"]
            begun.append((text[node.start:step.end], after))
        begun.pop()
    if any(value.is_empty(before) for before, _ in begun):
        return UNREACHED
    whole = operands(node)[:1] if node.kind in ("path", "each") else operands(node)
    if node.kind == "each" and value.is_empty(text[whole[0].start:whole[0].end]):
        return UNREACHED
    if node.kind == "if" and not value.differ(text[whole[0].start:whole[0].end]):
        return UNREACHED
    for part in whole:
        if (part.start, part.end) != (node.start, node.end) and value.differ(text[part.start:part.end]):
            return reached(text, part, value)
    if node.name in ("and", "or"):
        return LOGICAL
    if node.kind != "path" and any(value.is_empty(text[part.start:part.end]) for part in operands(node)):
        return NOTHING
    if node.name in GENERAL and value.own(text[node.start:node.end]) == "b true":
        return PAIRS
    # These parts are evaluated for each node that was found. The engines can agree
    # on a part even if they differ on the whole, so the second attempt includes
    # every part.
    found = [
        (inner, value.at(at)) for before, parts in begun for inner in parts
        for at in value.own(before).split()[1:] if value.own(before)[0] == "x"
    ]
    for inner, there in found:
        if there.differ(text[inner.start:inner.end]):
            return reached(text, inner, there)
    causes = (reached(text, inner, there) for inner, there in found)
    return next((cause for cause in causes if cause), None)


def raised(text, node, value):
    """Returns the cause if this engine has an error and Saxon has a value, or `None` if it's unknown."""
    whole = operands(node)
    failed = [part for part in whole if value.own(text[part.start:part.end])[0] == "!"]
    for part in failed:
        if value.differ(text[part.start:part.end]):
            return raised(text, part, value)
    if node.name in ("and", "or"):
        return LOGICAL
    others = [text[part.start:part.end] for part in whole if part not in failed]
    if node.kind == "operator" and any(value.is_empty(part) for part in others):
        return OTHER
    if node.name in GENERAL:
        return PAIRS
    if node.name == "to" and not failed:
        return DECIMAL
    return UNNEEDED if node.kind != "operator" or node.name in ("|", "union", "intersect", "except") else None


def cause_2(text, value):
    own, saxon = value.both(text)
    root = parse(text)
    if saxon[0] == "?":
        return NO_ANSWER
    if own == STOPPED:
        return None
    if own[0] == "!":
        return raised(text, root, value)
    if saxon[0] == "!":
        return reached(text, root, value)
    if own[0] == "x" and set(own.split()) == set(saxon.split()):
        return TWICE
    if root.name in ("some", "every") and own[0] == "b" and saxon[0] == "x":
        return QUANTIFIED
    for node in within(root):
        whole = [text[part.start:part.end] for part in node.parts if part.kind != "predicate"]
        if node.kind == "call" and node.name == "contains" and value.own(whole[1]) in ("s ", "x"):
            return EMPTY_TEXT
        if node.name in GENERAL and any(value.own(f"string({part})") == "s NaN" for part in whole):
            return NAN
        if node.name == "div" and are_near(*value.both(text[node.start:node.end])):
            return DIGITS
    return None


def causes_of(version, reduced, known):
    """Returns the cause of each reduced case, or `None` if it's unknown. Asks the engines for
    the parts of the expressions that are needed to find it."""
    found, find = [None] * len(reduced), cause_1 if version == "1" else cause_2
    left = list(range(len(reduced)))
    while left:
        asked = {}
        for index in left:
            xml, context, text = reduced[index]
            try:
                found[index] = find(text, Values(known, xml, context))
            except Asks as ask_for:
                asked[index] = ask_for.args[0]
        if asked:
            known.update(ask(version, dict.fromkeys(asked.values())))
        left = list(asked)
    return found


def main(version):
    given = [case for case in lines_of(sys.stdin.read())]
    answers = ask(version, [(xml, context, text) for xml, _, context, text, *_ in given])
    print(f"{len(answers)} cases")
    if version == "1":
        apart = [case for case, (own, _, libxml2) in answers.items() if alike(own) != alike(libxml2)]
        sorts = collections.Counter(cases.known(text, xml, answers[xml, context, text]) for xml, context, text in apart)
        print(f"{len(apart)} differ from libxml2")
        for sort, count in sorts.most_common():
            print(f"  {count:5} {sort or 'NO CAUSE FOUND'}")
        for xml, context, text in apart:
            if not cases.known(text, xml, answers[xml, context, text]):
                print("       ", text, answers[xml, context, text], context, xml)
    found = {case: each for case, each in answers.items() if difference(each)}
    print(f"{len(found)} differ from Saxon")
    if version == "1":
        same = sum(alike(own) == alike(libxml2) for own, _, libxml2 in found.values())
        print(f"libxml2 answers {same} of them as this engine does")
    reduced, known = reduce(version, found)
    causes = collections.defaultdict(list)
    for case, (xml, context, text), cause in zip(found, reduced, causes_of(version, reduced, known)):
        own, saxon = known[xml, context, text][:2]
        causes[cause].append((len(text), text, own, saxon, xml, context, case))
    for cause, those in sorted(causes.items(), key=lambda one: -len(one[1])):
        print(f"  {len(those):5} {cause or 'NO CAUSE FOUND'}")
        ways = collections.Counter(
            ("nodes" if own.startswith("x ") else own[0], saxon[0]) for _, _, own, saxon, *_ in those)
        print("        " + ", ".join(f"{count} {own} for {saxon}" for (own, saxon), count in ways.most_common()))
        selecting = sum(found[case][0].startswith("x ") and found[case][1][0] == "!" for *_, case in those)
        print(f"        {selecting} select a node where Saxon has an error")
        for _, text, own, saxon, xml, context, _ in sorted(those)[: 40 if cause is None else 3]:
            print(f"        {text}  is {own}, not {saxon[:150]}, from {context} of {xml[:200]}")
    if os.environ.get("XPATH_ALL"):
        with open(os.environ["XPATH_ALL"], "w", encoding="utf-8") as out:
            for cause, those in causes.items():
                for _, text, own, saxon, xml, context, case in those:
                    print(cause, case[2], *found[case][:2], text, own, saxon, context, xml, sep="\t", file=out)
    sys.exit(None in causes)


if __name__ == "__main__":
    main(sys.argv[1])
