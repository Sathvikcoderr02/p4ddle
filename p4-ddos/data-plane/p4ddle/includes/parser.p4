parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {
 
    state start {
// Move parser control to `parse_ethernet` state.
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
// If selector matches `0x800`, jump to `parse_ipv4`.
            0x800: parse_ipv4;
// If no case matches, stop parsing and accept packet.
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);

// Store `standard_metadata.ingress_global_timestamp` into metadata field `meta.ingress_timestamp`.
        meta.ingress_timestamp=standard_metadata.ingress_global_timestamp;
// Store `hdr.ipv4.totalLen` into metadata field `meta.packet_length`.
        meta.packet_length=hdr.ipv4.totalLen;
// Store `hdr.ipv4.fragOffset++hdr.ipv4.flags` into metadata field `meta.ip_flags`.
        meta.ip_flags=hdr.ipv4.fragOffset++hdr.ipv4.flags;
// Store `16w0` into metadata field `meta.tcp_len`.
        meta.tcp_len=16w0;
// Store `32w0` into metadata field `meta.tcp_ack`.
        meta.tcp_ack=32w0;
// Store `9w0` into metadata field `meta.tcp_flags`.
        meta.tcp_flags=9w0;
// Store `16w0` into metadata field `meta.tcp_window_size`.
        meta.tcp_window_size=16w0;
// Store `16w0` into metadata field `meta.udp_len`.
        meta.udp_len=16w0;
// Store `8w0` into metadata field `meta.icmp_type`.
        meta.icmp_type=8w0;

// Store `16w0` into metadata field `meta.srcPort`.
        meta.srcPort=16w0;
// Store `16w0` into metadata field `meta.dstPort`.
        meta.dstPort=16w0;
// Store `hdr.ipv4.srcAddr` into metadata field `meta.srcAddr`.
        meta.srcAddr=hdr.ipv4.srcAddr;
// Store `hdr.ipv4.dstAddr` into metadata field `meta.dstAddr`.
        meta.dstAddr=hdr.ipv4.dstAddr;
// Store `hdr.ipv4.protocol` into metadata field `meta.ipProtocol`.
        meta.ipProtocol=hdr.ipv4.protocol;

        transition select(hdr.ipv4.protocol) {
// If selector matches `8w0x1`, jump to `parse_icmp`.
            8w0x1: parse_icmp;
// If selector matches `8w0x6`, jump to `parse_tcp`.
            8w0x6: parse_tcp;
// If selector matches `8w0x11`, jump to `parse_udp`.
            8w0x11: parse_udp;
// If no case matches, stop parsing and accept packet.
            default: accept;
        }
    }

    state parse_icmp {
        packet.extract(hdr.icmp);
// Store `hdr.icmp.type` into metadata field `meta.icmp_type`.
        meta.icmp_type=hdr.icmp.type;

// Move parser control to `accept` state.
        transition accept;
    }
    
    state parse_tcp {
       packet.extract(hdr.tcp);

       bit<16> ip_header_len = ((bit<16>) hdr.ipv4.ihl) << 2; // x * 32 / 8 --> 1World=32 bit, but i need bytes
       bit<16> tcp_header_len = ((bit<16>) hdr.tcp.dataOffset) << 2; // x * 32 / 8 --> 1World=32 bit, but i need bytes
// Store `hdr.ipv4.totalLen - ip_header_len - tcp_header_len` into metadata field `meta.tcp_len`.
       meta.tcp_len=hdr.ipv4.totalLen - ip_header_len - tcp_header_len;

// Store `hdr.tcp.ackNo` into metadata field `meta.tcp_ack`.
       meta.tcp_ack=hdr.tcp.ackNo;
// Store `hdr.tcp.tcp_flags` into metadata field `meta.tcp_flags`.
       meta.tcp_flags=hdr.tcp.tcp_flags;
// Store `hdr.tcp.window` into metadata field `meta.tcp_window_size`.
       meta.tcp_window_size=hdr.tcp.window;

// Store `hdr.tcp.srcPort` into metadata field `meta.srcPort`.
       meta.srcPort=hdr.tcp.srcPort;
// Store `hdr.tcp.dstPort` into metadata field `meta.dstPort`.
       meta.dstPort=hdr.tcp.dstPort;

// Move parser control to `accept` state.
       transition accept;
    }

    state parse_udp {
       packet.extract(hdr.udp);
// Store `hdr.udp.udplen` into metadata field `meta.udp_len`.
       meta.udp_len=hdr.udp.udplen;
// Store `hdr.udp.srcPort` into metadata field `meta.srcPort`.
       meta.srcPort=hdr.udp.srcPort;
// Store `hdr.udp.dstPort` into metadata field `meta.dstPort`.
       meta.dstPort=hdr.udp.dstPort;
// Move parser control to `accept` state.
       transition accept;
    }

}
