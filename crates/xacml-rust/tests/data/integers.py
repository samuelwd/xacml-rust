"""What Python's integers give for the functions of core spec A.3 over xs:integer.

    python3 -I integers.py > integers.txt

A line has two numbers, then their sum, difference, product, quotient and
remainder, how they compare (-1, 0, 1), and the first as a double. An
argument D*N is the digits D, N times. A result of more than 40 characters is
the FNV-1a hash of its text, with its length. An error is a "-".
"""

import random

MAX = 10**4096


def text(number):
    if number is None or abs(number) >= MAX:
        return "-"
    whole = digits(number)
    if len(whole) <= 40:
        return whole
    total = 0xCBF29CE484222325
    for byte in whole.encode():
        total = (total ^ byte) * 0x100000001B3 % 2**64
    return f"#{total:x}/{len(whole)}"


def digits(number):
    """str(), which has a limit of its own for long ones."""
    parts, sign, number = [], "-" if number < 0 else "", abs(number)
    while number >= 10**1000:
        number, low = divmod(number, 10**1000)
        parts.append(f"{low:01000}")
    return sign + str(number) + "".join(reversed(parts))


def read(written):
    piece, _, count = written.partition("*")
    sign, piece = (-1, piece[1:]) if piece[0] == "-" else (1, piece)
    number = 0
    for _ in range(int(count or 1)):
        number = number * 10 ** len(piece) + int(piece)
    return sign * number


def divide(a, b):
    """Cut off at the decimal point, where Python takes the lower one."""
    if b == 0:
        return None, None
    quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
    return quotient, a - b * quotient


def double(a):
    try:
        return repr(float(a))
    except OverflowError:
        return "INF" if a > 0 else "-INF"


def main():
    chance = random.Random(20261224)
    edges = [0, 1, -1, 2, 10, 2**31, 2**32, 2**53 + 1, 2**53 + 3, 3037000500, -3037000500]
    edges += [sign * (2**power + more) for power in (63, 64, 128) for sign in (1, -1) for more in (-1, 0, 1)]
    # Half way between two doubles, and a little past it; and by the largest.
    edges += [2**80 + 2**27, 2**80 + 3 * 2**27, 2**80 + 2**27 + 1]
    largest = (2**53 - 1) * 2**971
    edges += [largest, largest + 2**970 - 1, largest + 2**970, -largest - 2**970]
    pairs = [(str(a), str(chance.choice(edges))) for a in edges for _ in range(3)]
    for _ in range(100):
        pair = [chance.choice((1, -1)) * chance.getrandbits(chance.choice((8, 40, 63, 64, 65, 120, 200))) for _ in "ab"]
        pairs.append((str(pair[0]), str(pair[1])))
    # Those that divide with nothing left, and so nearly.
    for _ in range(20):
        a, b = chance.getrandbits(100), -chance.getrandbits(70)
        pairs += [(str(a * b), str(b)), (str(a * b - 1), str(a))]
    pairs += [("9*4096", "1"), ("9*4096", "-1"), ("-9*4096", "1"), ("9*4096", "9*4096"), ("9*4096", "9*2048")]
    pairs += [("9*2048", "9*2048"), ("9*2048", "9*2049"), ("-123456789*455", "987654321*200"), ("7*400", "-3*399")]
    for a, b in dict.fromkeys(pairs):
        x, y = read(a), read(b)
        found = [x + y, x - y, x * y, *divide(x, y)]
        print(a, b, *map(text, found), (x > y) - (x < y), double(x))


main()
