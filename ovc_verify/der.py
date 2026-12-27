"""Reads DER, the binary form of what is in a certificate.

DER is a row of items. Each has a tag that says what it is, its length, and its content, which may be a row of items again.
The `cryptography` package reads the usual extensions of a certificate. It hands us the three that matter for calls as bytes.
"""
SEQUENCE, UTF8_TEXT, ASCII_TEXT = 0x30, 0x0C, 0x16


def choice(number):
    """The tag of an item that stands for option [number] of several."""
    return 0xA0 + number


def items(content):
    """[(tag, content)] for a row of items. Raises ValueError if the bytes do not end where an item ends."""
    found, at = [], 0
    while at < len(content):
        tag, length = content[at:at + 2]  # a ValueError if only one byte is left
        at += 2
        if length >= 0x80:  # a long item: these bits say how many bytes its length takes
            size = length - 0x80
            length = int.from_bytes(content[at:at + size], "big")
            at += size
        if at + length > len(content):
            raise ValueError("the last item is cut short")
        found.append((tag, content[at:at + length]))
        at += length
    return found


def contents(row, tag):
    """The content of each item in a row in which every item must have this tag."""
    found = items(row)
    if any(each != tag for each, _ in found):
        raise ValueError("an item is not of the kind expected")
    return [content for _, content in found]


def only(row, tag):
    """The content of the one item that these bytes hold."""
    [content] = contents(row, tag)
    return content
