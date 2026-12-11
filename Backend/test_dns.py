"""DNS dissection tests.

These cover both in-memory Scapy packets (qdcount/ancount are often None) and
packets parsed from bytes, where the counts are populated.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, UDP

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analyzer.dissection import dissect_packet  # noqa: E402


def analyze(packet):
    info = dissect_packet(packet)
    assert "dns" in info
    return info["dns"]


@pytest.mark.parametrize(
    "packet",
    [
        DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com")),
        Ether()
        / IP()
        / UDP()
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com")),
    ],
)
def test_query_with_one_question(packet):
    dns = analyze(packet)
    assert dns["type"] == "Query"
    assert dns["transaction_id"] == 0x1234
    assert dns["questions"] == [
        {"domain": "example.com", "record_type": 1}
    ]
    assert dns["answers"] == []


def test_query_with_multiple_questions():
    packet = DNS(
        rd=1,
        qd=[
            DNSQR(qname="a.com"),
            DNSQR(qname="b.com", qtype="AAAA"),
        ],
    )

    dns = analyze(packet)
    assert [q["domain"] for q in dns["questions"]] == ["a.com", "b.com"]
    assert dns["questions"][0]["record_type"] == 1
    assert dns["questions"][1]["record_type"] == 28


def test_response_with_multiple_answers():
    packet = (
        Ether()
        / IP()
        / UDP()
        / DNS(
            id=7,
            qr=1,
            qd=DNSQR(qname="example.com"),
            an=[
                DNSRR(rrname="example.com", type="A", rdata="93.184.216.34"),
                DNSRR(rrname="example.com", type="AAAA", rdata="2606:2800::1"),
            ],
        )
    )

    dns = analyze(packet)
    assert dns["type"] == "Response"
    assert dns["transaction_id"] == 7
    assert len(dns["questions"]) == 1
    assert len(dns["answers"]) == 2
    assert dns["answers"][0] == {
        "name": "example.com",
        "record_type": 1,
        "data": "93.184.216.34",
    }
    assert dns["answers"][1]["record_type"] == 28


def test_parsed_packet_with_multiple_questions():
    raw = bytes(
        Ether()
        / IP()
        / UDP()
        / DNS(
            rd=1,
            qd=[DNSQR(qname="a.com"), DNSQR(qname="b.com")],
        )
    )

    dns = analyze(Ether(raw))
    assert [q["domain"] for q in dns["questions"]] == ["a.com", "b.com"]


@pytest.mark.parametrize(
    "packet",
    [
        # A real DNS header with qdcount=0 and ancount=0.
        DNS(bytes.fromhex("123481800000000000000000")),
        # An explicitly empty question section in memory.
        DNS(qr=1, qd=[]),
    ],
)
def test_response_without_question_section(packet):
    dns = analyze(packet)
    assert dns["questions"] == []
    assert dns["answers"] == []


def test_answer_without_question_section():
    packet = DNS(
        qr=1,
        qd=[],
        an=DNSRR(rrname="x.com", type="A", rdata="9.9.9.9"),
    )

    dns = analyze(packet)
    assert dns["questions"] == []
    assert dns["answers"] == [
        {"name": "x.com", "record_type": 1, "data": "9.9.9.9"}
    ]


def test_missing_answer_information():
    dns = analyze(DNS(rd=1, qd=DNSQR(qname="example.com")))
    assert dns["answers"] == []


def test_empty_fields_do_not_crash():
    packet = DNS(
        qd=[DNSQR(qname=b"")],
        an=[DNSRR()],
    )

    dns = analyze(packet)
    assert dns["questions"] == []
    assert dns["answers"] == []
