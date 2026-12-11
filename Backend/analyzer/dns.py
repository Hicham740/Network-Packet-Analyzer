
from scapy.all import DNS, DNSQR, DNSRR


def _iter_entries(section, entry_type):
    """Yield DNS entries from a Scapy section.

    Scapy stores questions/answers in a list-like object, but older versions
    may use a chained single entry. qdcount/ancount can be None for packets
    built in memory instead of parsed from bytes, so the entries themselves
    are the source of truth.
    """
    if section is None:
        return

    pending = list(section) if isinstance(section, (list, tuple)) else [section]
    seen = set()

    while pending:
        entry = pending.pop(0)
        if entry is None or id(entry) in seen:
            continue

        seen.add(id(entry))

        if not isinstance(entry, entry_type):
            continue

        yield entry

        payload = getattr(entry, "payload", None)
        if isinstance(payload, entry_type):
            pending.append(payload)


def _decode_name(value):
    if value is None:
        return ""

    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).decode(errors="replace")
    else:
        text = str(value)

    return text.rstrip(".")


def analyze_dns(packet):

    # Check if the packet contains DNS
    if not packet.haslayer(DNS):
        return None

    dns = packet[DNS]

    # Determine whether it's a query or response
    if dns.qr == 0:
        dns_type = "Query"
    else:
        dns_type = "Response"

    # Prepare the result
    result = {
        "type": dns_type,
        "transaction_id": dns.id,
        "questions": [],
        "answers": []
    }

    # Extract DNS questions. qdcount may be None for manually built packets,
    # so iterate the actual DNSQR entries instead of relying on the count.
    try:
        for question in _iter_entries(dns.qd, DNSQR):
            try:
                domain = _decode_name(getattr(question, "qname", None))
                if not domain:
                    continue

                result["questions"].append({
                    "domain": domain,
                    "record_type": getattr(question, "qtype", None)
                })
            except Exception:
                continue
    except Exception:
        pass

    # Extract DNS answers. ancount may be None for manually built packets.
    try:
        for answer in _iter_entries(dns.an, DNSRR):
            try:
                name = _decode_name(getattr(answer, "rrname", None))
                rdata = getattr(answer, "rdata", None)
                data = "" if rdata is None else str(rdata)

                if not name:
                    continue

                result["answers"].append({
                    "name": name,
                    "record_type": getattr(answer, "type", None),
                    "data": data
                })
            except Exception:
                continue
    except Exception:
        pass

    return result
