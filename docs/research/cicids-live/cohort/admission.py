"""Candidate admission only: labels, handshake and numeric parity still need checks.

Version source-admission-v2. A range must include the legacy producer's prior
120-second state. A one-second edge guard does not establish that history.
"""

CONTEXT_US = 120_000_000
EDGE_US = 1_000_000


def candidate(flow, first_us, last_us, capture_start=False):
    if len(flow) < 2:
        return False
    first, last = flow[0], flow[-1]
    # Ignore ECN bits, but never accept an ACK/FIN/RST as an initial SYN.
    initial_syn = first['flags'] & 0x17 == 2
    context = first_us if capture_start else first_us + CONTEXT_US
    return (initial_syn and bool(last['flags'] & 1)
            and first['time'] >= context and last['time'] <= last_us - EDGE_US)


def legacy_segments(packets):
    """Single-tuple forensic replay of inspected legacy FlowGenerator.addPacket.

    New SYNs and RSTs do not reset a legacy segment. A first packet with FIN
    creates a segment; only a subsequent FIN closes it. Timeout takes precedence.
    This is deliberately not a general TCP connection tracker.
    """
    active = []
    for packet in packets:
        if active and packet['time'] < active[-1]['time']:
            raise ValueError('per-tuple time regression')
        if active and packet['time'] - active[0]['time'] > CONTEXT_US:
            yield 'timeout', active
            active = []
        if not active:
            active = [packet]
        else:
            active.append(packet)
            if packet['flags'] & 1:
                yield 'first_fin', active
                active = []
    if active:
        yield 'range_end', active
