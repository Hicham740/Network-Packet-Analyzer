
def display_packet(packet_number, packet_info):
    print("\n" + "=" * 50)
    print(f" PACKET #{packet_number}")
    print("=" * 50)

    if not packet_info:
        print("No protocol information found.")
        return

    for protocol, fields in packet_info.items():
        print(f"\n[{protocol.upper()}]")

        for field, value in fields.items():

            # Handle lists, such as DNS questions and answers
            if isinstance(value, list):
                print(f"  {field.replace('_', ' ').title()}:")

                if not value:
                    print("    No information available")
                    continue

                for item in value:
                    if isinstance(item, dict):
                        for key, val in item.items():
                            print(f"    {key.replace('_', ' ').title()}: {val}")
                    else:
                        print(f"    {item}")

            else:
                print(f"  {field.replace('_', ' ').title()}: {value}")

    print("\n" + "-" * 50)
