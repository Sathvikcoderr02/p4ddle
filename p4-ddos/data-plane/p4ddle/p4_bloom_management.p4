/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

#define PACKETS 16384
#define PACKET_COUNTER_WIDTH 14

const bit<32> BLOOM_SIZE=32w32768;

//up to 1 packet over 16
#define SAMPLING_COUNTER_WIDTH 4

typedef bit<9>  egressSpec_t;

#include "includes/headers.p4"

#include "includes/registers.p4"

#include "includes/parser.p4"

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {   
    apply {  }
}

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    action drop() {
// Mark packet to be dropped at egress.
        mark_to_drop(standard_metadata);
    }
    
    action set_output_port(egressSpec_t port) {
// Set switch standard metadata `standard_metadata.egress_spec` to `port`.
        standard_metadata.egress_spec = port;
    }
    
    table change_switch_output_port{ // set switch egress port like a learning bridge algorithm (more bridge less learning)
        key = {
           hdr.ethernet.dstAddr: exact;
        }
        actions = {
            set_output_port;
            drop;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }
    
    apply {
        
        bit<1> block_new_features;
        bit<1> block_of_registers_value;
        bit<PACKET_COUNTER_WIDTH> packet_counter_value;
        bit<SAMPLING_COUNTER_WIDTH> sampling_counter_value;
        bit<SAMPLING_COUNTER_WIDTH> sampling_treshold_value;
        bit<8> counter0_value;
        bit<8> counter1_value;
        bit<8> counter2_value;
        bit<8> counter3_value;
        bit<8> min_counter_value;
    
        bit<64> tmp2;
// Execute this logic step.
        num_packets.read(tmp2,0);
// Execute this logic step.
        if (tmp2 == 0){
// Call `log_msg` for this processing step.
            log_msg("log_flow: 0,0,0,0,0,0");
        }
// Execute this logic step.
        num_packets.write(0,tmp2+1);

// Execute this logic step.
        if (hdr.ipv4.isValid()) {
            
// Execute this logic step.
            change_switch_output_port.apply(); // apply "learning bridge"         

// Execute this logic step.
        sampling_treshold.read(sampling_treshold_value,0);
// Execute this logic step.
        sampling_counter.read(sampling_counter_value,0);
// Assign `sampling_counter_value+1` to `sampling_counter_value`.
        sampling_counter_value=sampling_counter_value+1;
// Execute this logic step.
        sampling_counter.write(0, sampling_counter_value);

// Execute this logic step.
        if(sampling_counter_value == sampling_treshold_value) {

// Execute this logic step.
                sampling_counter.write(0, 0); // Reset sampling counter
// Execute this logic step.
                block_of_registers.read(block_of_registers_value,0);

// Call `hash` to process packet-related calculation.
                hash(meta.index_fwd, HashAlgorithm.crc32, 32w0, {meta.srcAddr, meta.srcPort, meta.dstAddr, meta.dstPort, meta.ipProtocol}, BLOOM_SIZE);
// Call `hash` to process packet-related calculation.
                hash(meta.index_bwd, HashAlgorithm.crc32, 32w0, {meta.dstAddr, meta.dstPort, meta.srcAddr, meta.srcPort, meta.ipProtocol}, BLOOM_SIZE);
// Call `hash` to process packet-related calculation.
                hash(meta.index_fwd_short, HashAlgorithm.crc32, 32w0, {meta.srcAddr, meta.srcPort, meta.dstAddr, meta.dstPort}, BLOOM_SIZE);
// Call `hash` to process packet-related calculation.
                hash(meta.index_bwd_short, HashAlgorithm.crc32, 32w0, {meta.dstAddr, meta.dstPort, meta.srcAddr, meta.srcPort}, BLOOM_SIZE);

// Execute this logic step.
                if (block_of_registers_value == 0) {

// Execute this logic step.
                    flow_counter0.read(counter0_value, meta.index_fwd);
// Execute this logic step.
                    flow_counter0.read(counter1_value, meta.index_bwd);
// Execute this logic step.
                    flow_counter0.read(counter2_value, meta.index_fwd_short);
// Execute this logic step.
                    flow_counter0.read(counter3_value, meta.index_bwd_short);

// Execute this logic step.
                    if (counter0_value < counter1_value && counter0_value < counter2_value && counter0_value < counter3_value) {
// Assign `counter0_value; // variable1 is smallest` to `min_counter_value`.
                        min_counter_value = counter0_value; // variable1 is smallest
// Execute this logic step.
                    } else if (counter1_value < counter2_value && counter1_value < counter3_value) {
// Assign `counter1_value; // variable2 is smallest` to `min_counter_value`.
                        min_counter_value = counter1_value; // variable2 is smallest
// Execute this logic step.
                    } else if (counter2_value < counter3_value) {
// Assign `counter2_value; // variable3 is smallest` to `min_counter_value`.
                        min_counter_value = counter2_value; // variable3 is smallest
// Execute this logic step.
                    } else {
// Assign `counter3_value; // variable4 is smallest` to `min_counter_value`.
                        min_counter_value = counter3_value; // variable4 is smallest
                    }

                    bit<64> rc;
// Execute this logic step.
                    round_counter.read(rc,0);
// Call `log_msg` for this processing step.
                    log_msg("log_flow: {},{},{},{},{},{}",{meta.srcAddr,meta.srcPort, meta.dstAddr, meta.dstPort, meta.ipProtocol, rc});

// Execute this logic step.
                    if(min_counter_value < 4){
// Execute this logic step.
                        packet_counter0.read(packet_counter_value,0);
// Execute this logic step.
                        packet_counter0.write(0, packet_counter_value+1);
                        bit<64> pim;
// Execute this logic step.
                        process_in_memory0.read(pim,0);
// Execute this logic step.
                        process_in_memory0.write(0,pim+1);
// Execute this logic step.
                        time0.write((bit<32>)packet_counter_value, meta.ingress_timestamp); //feature
// Execute this logic step.
                        packet_length0.write((bit<32>)packet_counter_value, meta.packet_length); //feature
// Execute this logic step.
                        ip_flags0.write((bit<32>) packet_counter_value, meta.ip_flags); //feature
// Execute this logic step.
                        tcp_len0.write((bit<32>) packet_counter_value, meta.tcp_len); //feature
// Execute this logic step.
                        tcp_ack0.write((bit<32>) packet_counter_value, meta.tcp_ack); //feature
// Execute this logic step.
                        tcp_flags0.write((bit<32>) packet_counter_value, meta.tcp_flags); //feature
// Execute this logic step.
                        tcp_window_size0.write((bit<32>)packet_counter_value, meta.tcp_window_size); //feature
// Execute this logic step.
                        udp_len0.write((bit<32>) packet_counter_value, meta.udp_len); //feature
// Execute this logic step.
                        icmp_type0.write((bit<32>) packet_counter_value, meta.icmp_type); //feature 
// Execute this logic step.
                        dst_port0.write((bit<32>) packet_counter_value, meta.dstPort); // lucid_pkt_id
// Execute this logic step.
                        src_port0.write((bit<32>) packet_counter_value, meta.srcPort); // lucid_pkt_id
// Execute this logic step.
                        src_ip0.write((bit<32>) packet_counter_value, hdr.ipv4.srcAddr); // lucid_pkt_id
// Execute this logic step.
                        dst_ip0.write((bit<32>) packet_counter_value, hdr.ipv4.dstAddr); // ludic_pkt_id
// Execute this logic step.
                        ip_upper_protocol0.write((bit<32>) packet_counter_value, hdr.ipv4.protocol); // lucid_pkt_id
// Execute this logic step.
                    } else {
                        bit<64> ifb;
// Execute this logic step.
                        ignored_by_fulled_bloom0.read(ifb,0);
// Execute this logic step.
                        ignored_by_fulled_bloom0.write(0,ifb+1);
                    }

                    bit<64> tmp;
// Execute this logic step.
                    not_foldable_counter0.read(tmp,0);
// Execute this logic step.
                    not_foldable_counter0.write(0,tmp+1);

// Execute this logic step.
                    flow_counter0.write(meta.index_fwd,counter0_value+1);
// Execute this logic step.
                    flow_counter0.write(meta.index_bwd,counter1_value+1);
// Execute this logic step.
                    flow_counter0.write(meta.index_fwd_short,counter2_value+1);
// Execute this logic step.
                    flow_counter0.write(meta.index_bwd_short,counter3_value+1);

// Execute this logic step.
                } // end block 0
// Execute this logic step.
                else {

// Execute this logic step.
                    flow_counter1.read(counter0_value, meta.index_fwd);
// Execute this logic step.
                    flow_counter1.read(counter1_value, meta.index_bwd);
// Execute this logic step.
                    flow_counter1.read(counter2_value, meta.index_fwd_short);
// Execute this logic step.
                    flow_counter1.read(counter3_value, meta.index_bwd_short);

// Execute this logic step.
                    if (counter0_value < counter1_value && counter0_value < counter2_value && counter0_value < counter3_value) {
// Assign `counter0_value; // variable1 is smallest` to `min_counter_value`.
                        min_counter_value = counter0_value; // variable1 is smallest
// Execute this logic step.
                    } else if (counter1_value < counter2_value && counter1_value < counter3_value) {
// Assign `counter1_value; // variable2 is smallest` to `min_counter_value`.
                        min_counter_value = counter1_value; // variable2 is smallest
// Execute this logic step.
                    } else if (counter2_value < counter3_value) {
// Assign `counter2_value; // variable3 is smallest` to `min_counter_value`.
                        min_counter_value = counter2_value; // variable3 is smallest
// Execute this logic step.
                    } else {
// Assign `counter3_value; // variable4 is smallest` to `min_counter_value`.
                        min_counter_value = counter3_value; // variable4 is smallest
                    }

                    bit<64> rc;
// Execute this logic step.
                    round_counter.read(rc,0);
// Call `log_msg` for this processing step.
                    log_msg("log_flow: {},{},{},{},{},{}",{meta.srcAddr,meta.srcPort, meta.dstAddr, meta.dstPort, meta.ipProtocol, rc});

// Execute this logic step.
                    if(min_counter_value < 4){
// Execute this logic step.
                        packet_counter1.read(packet_counter_value,0);
// Execute this logic step.
                        packet_counter1.write(0, packet_counter_value+1);
                        bit<64> pim;
// Execute this logic step.
                        process_in_memory1.read(pim,0);
// Execute this logic step.
                        process_in_memory1.write(0,pim+1);
// Execute this logic step.
                        time1.write((bit<32>)packet_counter_value, meta.ingress_timestamp); //feature
// Execute this logic step.
                        packet_length1.write((bit<32>)packet_counter_value, meta.packet_length); //feature
// Execute this logic step.
                        ip_flags1.write((bit<32>) packet_counter_value, meta.ip_flags); //feature
// Execute this logic step.
                        tcp_len1.write((bit<32>) packet_counter_value, meta.tcp_len); //feature
// Execute this logic step.
                        tcp_ack1.write((bit<32>) packet_counter_value, meta.tcp_ack); //feature
// Execute this logic step.
                        tcp_flags1.write((bit<32>) packet_counter_value, meta.tcp_flags); //feature
// Execute this logic step.
                        tcp_window_size1.write((bit<32>)packet_counter_value, meta.tcp_window_size); //feature
// Execute this logic step.
                        udp_len1.write((bit<32>) packet_counter_value, meta.udp_len); //feature
// Execute this logic step.
                        icmp_type1.write((bit<32>) packet_counter_value, meta.icmp_type); //feature 
// Execute this logic step.
                        dst_port1.write((bit<32>) packet_counter_value, meta.dstPort); // lucid_pkt_id
// Execute this logic step.
                        src_port1.write((bit<32>) packet_counter_value, meta.srcPort); // lucid_pkt_id
// Execute this logic step.
                        src_ip1.write((bit<32>) packet_counter_value, hdr.ipv4.srcAddr); // lucid_pkt_id
// Execute this logic step.
                        dst_ip1.write((bit<32>) packet_counter_value, hdr.ipv4.dstAddr); // ludic_pkt_id
// Execute this logic step.
                        ip_upper_protocol1.write((bit<32>) packet_counter_value, hdr.ipv4.protocol); // lucid_pkt_id
// Execute this logic step.
                    } else {
                        bit<64> ifb;
// Execute this logic step.
                        ignored_by_fulled_bloom1.read(ifb,0);
// Execute this logic step.
                        ignored_by_fulled_bloom1.write(0,ifb+1);
                    }

                    bit<64> tmp;
// Execute this logic step.
                    not_foldable_counter1.read(tmp,0);
// Execute this logic step.
                    not_foldable_counter1.write(0,tmp+1);

// Execute this logic step.
                    flow_counter1.write(meta.index_fwd,counter0_value+1);
// Execute this logic step.
                    flow_counter1.write(meta.index_bwd,counter1_value+1);
// Execute this logic step.
                    flow_counter1.write(meta.index_fwd_short,counter2_value+1);
// Execute this logic step.
                    flow_counter1.write(meta.index_bwd_short,counter3_value+1);

// Execute this logic step.
                } // end block 1
// Execute this logic step.
            } // end sampling
// Execute this logic step.
        }// valid ipv4_address
// Execute this logic step.
    }// apply
// Execute this logic step.
}// MyIngress

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { 
       
    }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers  hdr, inout metadata meta) {
     apply {
// Execute this logic step.
	update_checksum(
// Execute this logic step.
	    hdr.ipv4.isValid(),
// Execute this logic step.
            { hdr.ipv4.version,
// Execute this logic step.
	      hdr.ipv4.ihl,
// Execute this logic step.
              hdr.ipv4.diffserv,
// Execute this logic step.
              hdr.ipv4.totalLen,
// Execute this logic step.
              hdr.ipv4.identification,
// Execute this logic step.
              hdr.ipv4.flags,
// Execute this logic step.
              hdr.ipv4.fragOffset,
// Execute this logic step.
              hdr.ipv4.ttl,
// Execute this logic step.
              hdr.ipv4.protocol,
// Execute this logic step.
              hdr.ipv4.srcAddr,
// Execute this logic step.
              hdr.ipv4.dstAddr },
// Execute this logic step.
            hdr.ipv4.hdrChecksum,
// Execute this logic step.
            HashAlgorithm.csum16);
    } 
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
// Execute this logic step.
        packet.emit(hdr.ethernet);
// Execute this logic step.
        packet.emit(hdr.ipv4);
// Execute this logic step.
        packet.emit(hdr.icmp);
// Execute this logic step.
        packet.emit(hdr.udp);
// Execute this logic step.
        packet.emit(hdr.tcp);
        
    }
}

/*************************************************************************
***********************  S W I T C H  *******************************
*************************************************************************/

// Execute this logic step.
V1Switch(
// Execute this logic step.
MyParser(),
// Execute this logic step.
MyVerifyChecksum(),
// Execute this logic step.
MyIngress(),
// Execute this logic step.
MyEgress(),
// Execute this logic step.
MyComputeChecksum(),
// Call `MyDeparser` for this processing step.
MyDeparser()
// Execute this logic step.
) main;
