"""Feature-extraction tests (pure Python -- no sklearn required)."""

from detection.ml.features import (
    FEATURE_NAMES,
    FeatureExtractor,
    features_to_vector,
)

from packet_builders import arp_packet, tcp_packet, udp_packet


def test_window_rollover_emits_completed_window_features():
    extractor = FeatureExtractor(window_seconds=10.0)
    # Window 1 (t=1000..): 3 packets, one of them a SYN initiator.
    assert extractor.add(tcp_packet(dport=443, sport=40001, flags="S", ts=1000.0)) is None
    assert extractor.add(tcp_packet(dport=443, sport=40001, flags="PA", ts=1001.0)) is None
    assert extractor.add(udp_packet(dport=53, sport=40002, ts=1002.0)) is None
    # First packet at/after start+window finishes window 1.
    features = extractor.add(tcp_packet(dport=80, sport=40003, flags="S", ts=1010.0))

    assert features is not None
    assert features["packet_count"] == 3
    assert features["packet_rate"] == 3 / 10.0
    assert features["tcp_count"] == 2
    assert features["udp_count"] == 1
    assert features["syn_count"] == 1  # only the SYN-without-ACK counts
    assert features["unique_dst_ports"] == 2  # {443, 53}
    assert features["unique_src_ports"] == 2  # {40001, 40002}
    assert features["total_bytes"] > 0
    assert features["avg_packet_size"] == features["total_bytes"] / 3


def test_syn_ack_is_not_counted_as_connection_initiation():
    extractor = FeatureExtractor(window_seconds=10.0)
    extractor.add(
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=40001, flags="SA", ts=1000.0)
    )
    features = extractor.flush()
    assert features["syn_count"] == 0
    assert features["connection_frequency"] == 0.0


def test_arp_and_other_packets_are_counted_without_ports():
    extractor = FeatureExtractor(window_seconds=10.0)
    extractor.add(arp_packet(ts=1000.0))
    features = extractor.flush()
    assert features["arp_count"] == 1
    assert features["unique_dst_ports"] == 0
    assert features["unique_src_ips"] == 0  # no IP layer on ARP frames here


def test_flush_on_empty_window_returns_none():
    assert FeatureExtractor(window_seconds=5.0).flush() is None


def test_invalid_packets_do_not_crash_extraction():
    """Broken frames count as 'other' with zero bytes instead of raising."""

    class BadPacket:
        time = 1000.0

        def haslayer(self, *_args):
            raise RuntimeError("nope")

        def __len__(self):
            raise RuntimeError("nope")

    extractor = FeatureExtractor(window_seconds=10.0)
    assert extractor.add(BadPacket()) is None
    features = extractor.flush()
    assert features["other_count"] == 1
    assert features["total_bytes"] == 0


def test_features_to_vector_aligns_with_feature_names():
    extractor = FeatureExtractor(window_seconds=10.0)
    extractor.add(tcp_packet(dport=443, ts=1000.0))
    vector = features_to_vector(extractor.flush())
    assert len(vector) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in vector)


def test_features_to_vector_missing_keys_become_zero():
    vector = features_to_vector({})
    assert vector == [0.0] * len(FEATURE_NAMES)
