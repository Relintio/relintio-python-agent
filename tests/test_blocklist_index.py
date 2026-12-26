"""The blocked ranges are looked up through an index now. They must still decide
the same way.

The list used to be walked on every request, building a network object for each
entry as it went. It is prepared once per ruleset instead, which changes how the
answer is reached and nothing else, so this holds the index against the
comparison it replaced over the cases where the two could plausibly disagree:
the first and last address of a range, a range holding one address, a range
holding all of them, both address families, and entries that are not ranges.
"""

from ultimateprotector_agent.utils import build_cidr_index, cidr_index_match, cidr_match

RANGES = [
    "10.20.30.0/24",
    "192.0.2.128/25",
    "203.0.113.7/32",
    "198.51.100.0/30",
    "172.16.0.0/12",
    "0.0.0.0/0",
    "2001:db8:abcd::/48",
    "2001:db8:abcd:1234::/64",
    "2001:db8::1/128",
    "fe80::/10",
    # Not ranges. Each of these was skipped before and must still be skipped.
    "junk",
    "junk/24",
    "",
    "999.1.1.1/24",
    "1.2.3/24",
    "10.0.0.0/abc",
    "10.0.0.0/33",
    "2001:db8::/129",
    "10.0.0.0/-1",
]

PROBES = [
    "10.20.29.255", "10.20.30.0", "10.20.30.1", "10.20.30.255", "10.20.31.0",
    "192.0.2.127", "192.0.2.128", "192.0.2.255", "192.0.3.0",
    "198.51.100.0", "198.51.100.3", "198.51.100.4",
    "203.0.113.6", "203.0.113.7", "203.0.113.8",
    "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
    "0.0.0.0", "255.255.255.255", "127.0.0.1",
    "2001:db8:abcd::", "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", "2001:db8:abce::",
    "2001:db8:abcd:1234::", "2001:db8:abcd:1234:ffff:ffff:ffff:ffff",
    "2001:db8:abcd:1235::",
    "2001:db8::1", "2001:db8::2",
    "fe80::1", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::1",
    "::", "::1",
    "not-an-address", "",
]


def walk_ranges(ip, ranges):
    """The lookup exactly as it was performed before the index existed."""
    for entry in ranges:
        if isinstance(entry, str) and entry and cidr_match(ip, entry):
            return True
    return False


def test_index_decides_every_range_the_same_way():
    index = build_cidr_index(RANGES)

    for ip in PROBES:
        assert cidr_index_match(index, ip) == walk_ranges(ip, RANGES), ip


def test_each_range_on_its_own_decides_the_same_way():
    # One range at a time as well as all of them together, so a disagreement
    # cannot be hidden by some other range in the list matching first.
    for entry in RANGES:
        index = build_cidr_index([entry])
        for ip in PROBES:
            assert cidr_index_match(index, ip) == walk_ranges(ip, [entry]), (ip, entry)


def test_a_range_written_around_a_host_address_still_covers_its_network():
    # ip_network(..., strict=False) is what the comparison used, so 10.0.0.5/24
    # is the 10.0.0.0/24 network and has to stay that way.
    index = build_cidr_index(["10.0.0.5/24"])

    assert cidr_index_match(index, "10.0.0.0")
    assert cidr_index_match(index, "10.0.0.255")
    assert not cidr_index_match(index, "10.0.1.0")


def test_an_empty_or_absent_list_matches_nothing():
    assert cidr_index_match(build_cidr_index([]), "10.20.30.5") is False
    assert cidr_index_match(build_cidr_index(None), "10.20.30.5") is False
    assert cidr_index_match(None, "10.20.30.5") is False


def test_the_index_answers_a_large_list_without_walking_it():
    # Size is the reason this exists, so it is checked against a list large
    # enough that walking it would be the cost being removed.
    many = [
        "{}.{}.{}.0/24".format(10 + (i % 200), (i >> 8) & 255, i & 255)
        for i in range(5000)
    ]
    many.append("203.0.113.0/24")

    index = build_cidr_index(many)

    assert cidr_index_match(index, "203.0.113.9")
    assert cidr_index_match(index, "198.18.0.1") == walk_ranges("198.18.0.1", many)
    # one group per distinct prefix length, not one per range
    assert len(index[4]) <= 33
