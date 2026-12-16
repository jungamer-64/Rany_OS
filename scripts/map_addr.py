#!/usr/bin/env python3
"""
Map a kernel VMA address to a symbol using kernel.map file.
Usage: python scripts/map_addr.py <hex_addr>
"""
import re
import sys


# rust-lld prints VMA, LMA, size (hex) and alignment (decimal). The final
# separator plus 16-space indent identifies Symbol, not Out or In, rows.
_SYMBOL_ROW = re.compile(
    r"[ \t]*([0-9a-fA-F]+)[ \t]+[0-9a-fA-F]+[ \t]+"
    r"([0-9a-fA-F]+)[ \t]+[0-9]+ {17}(\S.*)"
)


def lookup(lines, addr):
    """Return the containing and nearest-at-or-before symbols as (start, size, name)."""
    containing = nearest = None
    for line in lines:
        row = _SYMBOL_ROW.fullmatch(line.rstrip("\r\n"))
        if row is None:
            continue
        start = int(row[1], 16)
        if start > addr:
            continue
        size = int(row[2], 16)
        symbol = (start, size, row[3])
        if nearest is None or start > nearest[0]:
            nearest = symbol
        # Prefer the closest containing start, then the shorter range.
        # Keep the first row for equal ranges; zero-size labels are nearest only.
        if addr < start + size and (
            containing is None or (start, -size) > (containing[0], -containing[1])
        ):
            containing = symbol
    return containing, nearest


def main():
    if len(sys.argv) < 2:
        print('Usage: map_addr.py <hex_addr>')
        return 1

    addr = int(sys.argv[1], 16)
    with open('kernel.map', 'r', encoding='utf-8', errors='ignore') as f:
        containing, nearest = lookup(f, addr)

    if containing is not None:
        start, size, name = containing
        print(f'Address {addr:#x} is inside symbol range {start:#x}-{start + size:#x}: {name}')
    elif nearest is not None:
        start, _, name = nearest
        print(f'Closest symbol start <= addr: start={start:#x} line: {name}')
    else:
        print('No matching symbol found in kernel.map')
    return 0


if __name__ == '__main__':
    sys.exit(main())
