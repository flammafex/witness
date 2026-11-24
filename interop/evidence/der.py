#!/usr/bin/env python3
"""Tiny DER helper for the evidence handoff test. Not a validator.

Usage:
  der.py tokens RECORD              print SHA-256 of each archive timestamp token
  der.py flip-bytes RECORD HEX OUT  copy RECORD, flipping the first occurrence of HEX
  der.py flip-gentime RECORD OUT    copy RECORD, changing the newest token's genTime
"""
import hashlib
import sys


def tlv(data, offset):
    """Return (tag, header_length, content_length) at offset."""
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag numbers are not used in evidence records")
    first = data[offset + 1]
    if first < 0x80:
        return tag, 2, first
    count = first & 0x7F
    if count == 0 or count > 4:
        raise ValueError("unsupported length")
    length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
    return tag, 2 + count, length


def children(data, offset):
    tag, header, length = tlv(data, offset)
    if not tag & 0x20:
        raise ValueError("expected a constructed value")
    cursor, end = offset + header, offset + header + length
    items = []
    while cursor < end:
        child_tag, child_header, child_length = tlv(data, cursor)
        items.append((cursor, child_header + child_length))
        cursor += child_header + child_length
    if cursor != end:
        raise ValueError("bad length")
    return items


def tokens(data):
    record = children(data, 0)
    sequence_offset, _ = record[-1]  # archiveTimeStampSequence
    chains = children(data, sequence_offset)
    if len(chains) != 1:
        raise ValueError("expected one chain")
    result = []
    for ats_offset, _ in children(data, chains[0][0]):
        token_offset, token_length = children(data, ats_offset)[-1]
        result.append(data[token_offset : token_offset + token_length])
    return result


def main():
    command, path = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    if command == "tokens":
        for token in tokens(data):
            print(hashlib.sha256(token).hexdigest())
    elif command == "flip-bytes":
        needle = bytes.fromhex(sys.argv[3])
        index = data.find(needle)
        if index < 0:
            sys.exit("bytes not found")
        changed = bytearray(data)
        changed[index + len(needle) - 1] ^= 0x01
        open(sys.argv[4], "wb").write(changed)
    elif command == "flip-gentime":
        newest = tokens(data)[-1]
        start = data.rfind(newest)
        index = newest.rfind(b"\x18\x0f")
        if index < 0:
            sys.exit("genTime not found")
        digit = start + index + 2 + 13  # last seconds digit of YYYYMMDDHHMMSSZ
        changed = bytearray(data)
        changed[digit] = ord("0") + (changed[digit] - ord("0") + 1) % 10
        open(sys.argv[3], "wb").write(changed)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
