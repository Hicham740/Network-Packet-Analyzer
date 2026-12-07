
from scapy.all import DNS, DNSQR, DNSRR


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

    # Extract DNS questions
    if dns.qdcount and packet.haslayer(DNSQR):

        questions = dns.qd

        for i in range(dns.qdcount):
            question = questions[i]

            result["questions"].append({
                "domain": question.qname.decode(
                    errors="replace"
                ).rstrip("."),
                "record_type": question.qtype
            })

    # Extract DNS answers
    if dns.ancount and packet.haslayer(DNSRR):

        answers = dns.an

        for i in range(dns.ancount):
            answer = answers[i]

            result["answers"].append({
                "name": answer.rrname.decode(
                    errors="replace"
                ).rstrip("."),
                "record_type": answer.type,
                "data": str(answer.rdata)
            })

    return result
