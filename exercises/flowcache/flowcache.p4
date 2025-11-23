// SPDX-License-Identifier: Apache-2.0
/* -*- P4_16 -*- */

#include <core.p4>
#include <v1model.p4>


typedef bit<9>  egressSpec_t;
typedef bit<9>  PortId_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

const bit<16> TYPE_IPV4 = 0x800;


typedef bit<16> PortIdToController_t;

// There is nothing magic about the clone session id value of 57 to
// BMv2.  I simply picked a constant value somewhat arbitrarily. Many
// other values would also work, as long as the controller configures
// the clone session id to send a copy of the packet to the CPU_PORT.
const int CPU_PORT_CLONE_SESSION_ID = 57;

const int FL_PACKET_IN = 1;

const bit<32> NUMBER_OF_HOSTS = 4;

#define CPU_PORT 510

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

header ethernet_h {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_h {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

// Note on the names of the controller_header header types:

// packet_out and packet_in are named here from the perspective of the
// controller, and that is how these messages are named in the
// P4Runtime API specification as well.

// Thus packet_out is a packet sent out of the controller to the
// switch, which becomes a packet received by the switch on port
// CPU_PORT.

// A packet sent by the switch to port CPU_PORT becomes a PacketIn
// message to the controller.

// When running with simple_switch_grpc, you must provide the
// following command line option to enable the ability for the
// software switch to receive and send such messages: --cpu-port 510

enum bit<8> ControllerOpcode_t {
    NO_OP                    = 0,
    SEND_TO_PORT_IN_OPERAND0 = 1
}

enum bit<8> PuntReason_t {
    FLOW_UNKNOWN        = 1,
    UNRECOGNIZED_OPCODE = 2
}

@controller_header("packet_out")
header packet_out_header_h {
    /* TODO: Add packet-out fields */
    ControllerOpcode_t   opcode;
    bit<8>  reserved1;
    bit<32> operand0;
}

@controller_header("packet_in")
header packet_in_header_h {
    /* TODO: Add packet-in fields */
    PortIdToController_t input_port;
    PuntReason_t         punt_reason;
    ControllerOpcode_t   opcode;
}

struct metadata_t {
    @field_list(FL_PACKET_IN)
    PortId_t             ingress_port;
    @field_list(FL_PACKET_IN)
    PuntReason_t         punt_reason;
    @field_list(FL_PACKET_IN)
    ControllerOpcode_t   opcode;
}

struct headers_t {
    packet_in_header_h  packet_in;
    packet_out_header_h packet_out;
    ethernet_h ethernet;
    ipv4_h     ipv4;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                  out headers_t hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t standard_metadata)
{
    state start {
        transition check_for_cpu_port;
    }
    state check_for_cpu_port {
        transition select (standard_metadata.ingress_port) {
            CPU_PORT: parse_controller_packet_out_header;
            default: parse_ethernet;
        }
    }
    state parse_controller_packet_out_header {
        packet.extract(hdr.packet_out);
        transition accept;
    }
    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select (hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }
    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/
control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        verify_checksum(hdr.ipv4.isValid() && hdr.ipv4.ihl == 5,
            { hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum, HashAlgorithm.csum16);
    }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyIngress(inout headers_t hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t standard_metadata){

    counter(NUMBER_OF_HOSTS, CounterType.packets_and_bytes) ingressPktOutCounter;

    action send_to_controller_with_details(
        PuntReason_t       punt_reason,
        ControllerOpcode_t opcode)
    {
        standard_metadata.egress_spec = CPU_PORT;
        meta.ingress_port = standard_metadata.ingress_port;
        meta.punt_reason = punt_reason;
        meta.opcode = opcode;
    }
    action send_copy_to_controller(
        PuntReason_t       punt_reason,
        ControllerOpcode_t opcode)
    {
        clone_preserving_field_list(CloneType.I2E, CPU_PORT_CLONE_SESSION_ID, FL_PACKET_IN);
        meta.ingress_port = standard_metadata.ingress_port;
        meta.punt_reason = punt_reason;
        meta.opcode = opcode;
    }
    action drop_packet() {
        mark_to_drop(standard_metadata);
    }
    action cached_action (
        PortId_t port,
        bit<1> decrement_ttl,
        bit<6> new_dscp,
        macAddr_t dst_eth_addr)
    {
        standard_metadata.egress_spec = port;
        hdr.ipv4.ttl = (decrement_ttl == 1) ? (hdr.ipv4.ttl |-| 1) : hdr.ipv4.ttl;
        hdr.ipv4.diffserv[7:2] = new_dscp;
        hdr.ethernet.dstAddr = dst_eth_addr;
    }
    action flow_unknown () {
        send_copy_to_controller(PuntReason_t.FLOW_UNKNOWN,
            ControllerOpcode_t.NO_OP);
        drop_packet();
    }
    table flow_cache {
        key = {
            hdr.ipv4.protocol : exact;
            hdr.ipv4.srcAddr : exact;
            hdr.ipv4.dstAddr : exact;
        }
        actions = {
            cached_action;
            drop_packet;
            flow_unknown;
        }
        /* TODO: Add support timeout */
        support_timeout = true;
        default_action = flow_unknown();
        size = 65536;
    }

    apply {
        if (hdr.packet_out.isValid()) {
            // Process packet from controller
            ingressPktOutCounter.count((bit<32>)hdr.ipv4.dstAddr[5:0]);
            switch (hdr.packet_out.opcode) {
                ControllerOpcode_t.SEND_TO_PORT_IN_OPERAND0: {
                    standard_metadata.egress_spec = (PortId_t) hdr.packet_out.operand0;
                    hdr.packet_out.setInvalid();
                }
                default: {
                    send_to_controller_with_details(
                        PuntReason_t.UNRECOGNIZED_OPCODE,
                        hdr.packet_out.opcode);
                    hdr.packet_out.setInvalid();
                }
            }
        } else if (hdr.ipv4.isValid()) {
            flow_cache.apply();
        } else {
            // This is a toy demo.  It drops all packets that are not
            // IPv4, nor PacketOut packets from the controller.
            drop_packet();
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers_t hdr,
                 inout metadata_t meta,
                 inout standard_metadata_t standard_metadata){

    counter(NUMBER_OF_HOSTS, CounterType.packets_and_bytes) egressPktInCounter;

    action prepend_packet_in_hdr (
        PuntReason_t punt_reason,
        PortId_t ingress_port)
    {
        hdr.packet_in.setValid();
        hdr.packet_in.input_port = (PortIdToController_t) ingress_port;
        hdr.packet_in.punt_reason = punt_reason;
        hdr.packet_in.opcode = ControllerOpcode_t.NO_OP;
        egressPktInCounter.count((bit<32>)hdr.ipv4.dstAddr[5:0]);
    }
    apply {
        if (standard_metadata.egress_port == CPU_PORT) {
            prepend_packet_in_hdr(meta.punt_reason, meta.ingress_port);
        } else {
            // Allow the packet to go out without further processing.
        }
    }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
     apply {
        update_checksum(
        hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.packet_in);
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
    }
}

/*************************************************************************
***********************  S W I T C H  *******************************
*************************************************************************/

V1Switch(
MyParser(),
MyVerifyChecksum(),
MyIngress(),
MyEgress(),
MyComputeChecksum(),
MyDeparser()
) main;


// // SPDX-License-Identifier: Apache-2.0
// /* -*- P4_16 -*- */

// // Include core and v1model standard libraries
// #include <core.p4>
// #include <v1model.p4>

// // ----------------------------------------------------------------------
// // Typedefs for convenience and readability
// // ----------------------------------------------------------------------

// typedef bit<9>  egressSpec_t;     // 9-bit field for egress port
// typedef bit<9>  PortId_t;         // Port identifier
// typedef bit<48> macAddr_t;        // MAC address
// typedef bit<32> ip4Addr_t;        // IPv4 address (32 bits)

// const bit<16> TYPE_IPV4 = 0x800;  // EtherType for IPv4

// // Controller port identification metadata
// typedef bit<16> PortIdToController_t;

// // A clone session ID used to send mirrored packet copies to CPU_PORT
// const int CPU_PORT_CLONE_SESSION_ID = 57;

// // Used in @field_list annotation for metadata copied during cloning
// const int FL_PACKET_IN = 1;

// // Number of hosts (used for counter array size)
// const bit<32> NUMBER_OF_HOSTS = 4;

// // CPU port used by simple_switch + controller
// #define CPU_PORT 510

// // ----------------------------------------------------------------------
// // HEADER DEFINITIONS
// // ----------------------------------------------------------------------

// header ethernet_h {
//     macAddr_t dstAddr;      // Destination MAC address
//     macAddr_t srcAddr;      // Source MAC address
//     bit<16>   etherType;    // EtherType field
// }

// header ipv4_h {
//     bit<4>    version;
//     bit<4>    ihl;
//     bit<8>    diffserv;     // DSCP + ECN
//     bit<16>   totalLen;
//     bit<16>   identification;
//     bit<3>    flags;
//     bit<13>   fragOffset;
//     bit<8>    ttl;          // Time To Live
//     bit<8>    protocol;     // Upper-layer protocol (TCP, ICMP, etc.)
//     bit<16>   hdrChecksum;
//     ip4Addr_t srcAddr;      // Source IP
//     ip4Addr_t dstAddr;      // Destination IP
// }

// // ----------------------------------------------------------------------
// // Controller <-> Switch communication headers
// // These are required for PacketIn / PacketOut support.
// // ----------------------------------------------------------------------

// // packet_out = controller → switch
// // packet_in  = switch → controller

// enum bit<8> ControllerOpcode_t {
//     NO_OP                    = 0,
//     SEND_TO_PORT_IN_OPERAND0 = 1
// }

// enum bit<8> PuntReason_t {
//     FLOW_UNKNOWN        = 1,   // Switch does not have matching entry → send to controller
//     UNRECOGNIZED_OPCODE = 2    // Bad opcode in PacketOut
// }

// // Header injected by controller → switch
// @controller_header("packet_out")
// header packet_out_header_h {
//     ControllerOpcode_t   opcode;
//     bit<8>  reserved1;
//     bit<32> operand0;     // Typically the output port specified by controller
// }

// // Header inserted by switch → controller
// @controller_header("packet_in")
// header packet_in_header_h {
//     PortIdToController_t input_port;  // Ingress port
//     PuntReason_t         punt_reason; // Why packet was punted to controller
//     ControllerOpcode_t   opcode;      // Echo back opcode information
// }

// // ----------------------------------------------------------------------
// // METADATA STRUCTURE
// // ----------------------------------------------------------------------
// // meta = internal metadata used by switch pipeline only

// struct metadata_t {
//     @field_list(FL_PACKET_IN)
//     PortId_t             ingress_port;

//     @field_list(FL_PACKET_IN)
//     PuntReason_t         punt_reason;

//     @field_list(FL_PACKET_IN)
//     ControllerOpcode_t   opcode;
// }

// // ----------------------------------------------------------------------
// // HEADERS STRUCT (packet + control-plane headers)
// // ----------------------------------------------------------------------

// struct headers_t {
//     packet_in_header_h  packet_in;   // Optional: present only if coming from CPU_PORT
//     packet_out_header_h packet_out;  // Optional: present only if coming from controller
//     ethernet_h ethernet;
//     ipv4_h     ipv4;
// }

// /*************************************************************************
// *********************** P A R S E R  ***********************************
// *************************************************************************/

// parser MyParser(packet_in packet,                 // Input bitstream
//                   out headers_t hdr,              // Output parsed headers
//                   inout metadata_t meta,          // User-defined metadata
//                   inout standard_metadata_t standard_metadata)  // Switch metadata
// {
//     // -----------------------------
//     // Start state of parser
//     // -----------------------------
//     state start {
//         // First thing: check whether packet is from CPU or from wire
//         transition check_for_cpu_port;
//     }

//     // ------------------------------------------
//     // Distinguish controller PacketOut vs normal
//     // ------------------------------------------
//     state check_for_cpu_port {
//         // Look at ingress port:
//         //   If packet arrives on CPU_PORT → it's from controller
//         //   Else → it's a normal data-plane packet
//         transition select (standard_metadata.ingress_port) {
//             CPU_PORT: parse_controller_packet_out_header;  // Controller → switch packet
//             default:  parse_ethernet;                      // Regular traffic
//         }
//     }

//     // -----------------------------------------------------
//     // Parse controller's PacketOut header (optional header)
//     // -----------------------------------------------------
//     state parse_controller_packet_out_header {
//         packet.extract(hdr.packet_out);    // Extract PacketOut header
//         transition accept;                 // No more headers for PacketOut packets
//     }

//     // ------------------------
//     // Parse Ethernet header
//     // ------------------------
//     state parse_ethernet {
//         packet.extract(hdr.ethernet);      // Extract Ethernet
//         transition select (hdr.ethernet.etherType) {
//             TYPE_IPV4: parse_ipv4;         // If EtherType is IPv4 → parse IPv4
//             default: accept;               // Any other type → stop parsing
//         }
//     }

//     // ------------------------
//     // Parse IPv4 header
//     // ------------------------
//     state parse_ipv4 {
//         packet.extract(hdr.ipv4);          // Extract IPv4 header
//         transition accept;                 // Stop parsing after IPv4
//     }
// }

// /*************************************************************************
// ************   C H E C K S U M    V E R I F I C A T I O N   *************
// *************************************************************************/

// control MyVerifyChecksum(inout headers_t hdr,        // Parsed packet headers
//                          inout metadata_t meta,      // Custom metadata
//                          inout standard_metadata_t standard_metadata)
// {
//     apply {
//         // verify_checksum(condition, data_fields, checksum_field, algorithm)
//         //
//         // This checks IPv4 header correctness **before** pipeline processing.
//         // The condition checks:
//         //   - IPv4 header must be valid
//         //   - IHL must be 5 (meaning no IPv4 options)
//         //
//         // If the computed checksum does NOT match hdr.ipv4.hdrChecksum,
//         // the packet is marked with checksum error (standard_metadata.checksum_error)
//         // and ingress pipeline may drop it depending on switch behavior.

//         verify_checksum(
//             hdr.ipv4.isValid() && hdr.ipv4.ihl == 5,  // Only verify if IPv4 header exists & is standard size

//             {
//                 // Fields used for checksum calculation, in correct IPv4 order:
//                 hdr.ipv4.version,
//                 hdr.ipv4.ihl,
//                 hdr.ipv4.diffserv,
//                 hdr.ipv4.totalLen,
//                 hdr.ipv4.identification,
//                 hdr.ipv4.flags,
//                 hdr.ipv4.fragOffset,
//                 hdr.ipv4.ttl,
//                 hdr.ipv4.protocol,
//                 hdr.ipv4.srcAddr,
//                 hdr.ipv4.dstAddr
//             },

//             hdr.ipv4.hdrChecksum,         // The checksum expected in the packet
//             HashAlgorithm.csum16          // Standard 16-bit one's complement checksum
//         );
//     }
// }

// /*************************************************************************
// **************  I N G R E S S   P R O C E S S I N G   *******************
// *************************************************************************/

// control MyIngress(inout headers_t hdr,
//                   inout metadata_t meta,
//                   inout standard_metadata_t standard_metadata){

//     // Per-host counters (packets + bytes). SIZE = NUMBER_OF_HOSTS.
//     // The controller/helper code in Python reads these counters by index.
//     counter(NUMBER_OF_HOSTS, CounterType.packets_and_bytes) ingressPktOutCounter;

//     // -----------------------------------------------------------------
//     // Actions
//     // -----------------------------------------------------------------

//     action send_to_controller_with_details(
//         PuntReason_t       punt_reason,
//         ControllerOpcode_t opcode)
//     {
//         // Send the packet to CPU_PORT (egress_spec) so controller receives it.
//         standard_metadata.egress_spec = CPU_PORT;

//         // Populate internal metadata fields so egress can build PacketIn header.
//         meta.ingress_port = standard_metadata.ingress_port;
//         meta.punt_reason = punt_reason;
//         meta.opcode = opcode;
//     }

//     action send_copy_to_controller(
//         PuntReason_t       punt_reason,
//         ControllerOpcode_t opcode)
//     {
//         /* 
//          Create a clone of the packet and send it to CPU_PORT using clone
//          session CPU_PORT_CLONE_SESSION_ID. The clone_preserving_field_list
//          call instructs the switch to copy fields listed by FL_PACKET_IN
//          into the cloned packet's metadata so the controller receives them.
//         */
//         clone_preserving_field_list(CloneType.I2E, CPU_PORT_CLONE_SESSION_ID, FL_PACKET_IN);

//         // Copy the ingress port and punt reason into metadata to be used by egress.
//         meta.ingress_port = standard_metadata.ingress_port;
//         meta.punt_reason = punt_reason;
//         meta.opcode = opcode;
//     }

//     action drop_packet() {
//         // Mark packet to be dropped by the pipeline
//         mark_to_drop(standard_metadata);
//     }

//     action cached_action (
//         PortId_t port,
//         bit<1> decrement_ttl,
//         bit<6> new_dscp,
//         macAddr_t dst_eth_addr)
//     {
//         /*
//          This action implements the cached forwarding behavior:
//          - set the egress port
//          - optionally decrement the IPv4 TTL
//          - write the new DSCP bits into diffserv[7:2]
//          - rewrite destination MAC
//         */

//         // Forward the packet out of the port chosen by controller when entry was installed.
//         standard_metadata.egress_spec = port;

//         // Decrement TTL if flag set (use P4 'subtract' operator' |-|' to ensure wrap semantics)
//         hdr.ipv4.ttl = (decrement_ttl == 1) ? (hdr.ipv4.ttl |-| 1) : hdr.ipv4.ttl;

//         // Replace DSCP (upper 6 bits of diffserv) with new_dscp
//         hdr.ipv4.diffserv[7:2] = new_dscp;

//         // Overwrite destination MAC with provided value
//         hdr.ethernet.dstAddr = dst_eth_addr;
//     }

//     action flow_unknown () {
//         /*
//          Default behavior when no flow matches (cache miss):
//          - clone a copy to controller (so controller gets packet + metadata)
//          - drop the original packet in the data plane to avoid forwarding it twice
//         */
//         send_copy_to_controller(PuntReason_t.FLOW_UNKNOWN, ControllerOpcode_t.NO_OP);
//         drop_packet();
//     }

//     // -----------------------------------------------------------------
//     // Table: flow_cache
//     // -----------------------------------------------------------------
//     table flow_cache {
//         key = {
//             // Match on protocol, source IP, destination IP — exact matches only.
//             hdr.ipv4.protocol : exact;
//             hdr.ipv4.srcAddr : exact;
//             hdr.ipv4.dstAddr : exact;
//         }
//         actions = {
//             cached_action;   // fast path: rewrite + forward based on cached action params
//             drop_packet;     // explicit drop action available
//             flow_unknown;    // fallback (also set as default_action below)
//         }
//         /* The P4 program signals it supports timeouts for entries (BMv2 will provide IdleTimeout notifications). */
//         support_timeout = true;

//         // If no explicit entry matches, run flow_unknown() — causes a PacketIn clone to controller.
//         default_action = flow_unknown();

//         // Large table size to permit many cached entries
//         size = 65536;
//     }

//     // -----------------------------------------------------------------
//     // Ingress apply block: main flow of logic per-packet
//     // -----------------------------------------------------------------
//     apply {
//         // If packet contains a packet_out header, it originated from the controller.
//         // The controller may instruct the switch to forward the packet (operand0) or use other opcodes.
//         if (hdr.packet_out.isValid()) {
//             // Count this PacketOut-to-IPv4 destination index in ingress counter.
//             // Uses lower 6 bits of ipv4.dstAddr as index — consistent with controller code.
//             ingressPktOutCounter.count((bit<32>)hdr.ipv4.dstAddr[5:0]);

//             // Handle controller opcode
//             switch (hdr.packet_out.opcode) {
//                 // Controller requested "SEND_TO_PORT_IN_OPERAND0": forward the controller-supplied payload.
//                 ControllerOpcode_t.SEND_TO_PORT_IN_OPERAND0: {
//                     // Use operand0 as destination port and send the packet out.
//                     standard_metadata.egress_spec = (PortId_t) hdr.packet_out.operand0;

//                     // Invalidate the packet_out header so it isn't reprocessed.
//                     hdr.packet_out.setInvalid();
//                 }
//                 default: {
//                     // Unknown opcode: inform controller by sending the packet to CPU with UNRECOGNIZED_OPCODE
//                     send_to_controller_with_details(
//                         PuntReason_t.UNRECOGNIZED_OPCODE,
//                         hdr.packet_out.opcode);

//                     // Clear packet_out header after handling
//                     hdr.packet_out.setInvalid();
//                 }
//             }
//         } else if (hdr.ipv4.isValid()) {
//             // Normal IPv4 packet: consult flow_cache table. If a cached entry exists, cached_action runs.
//             // Otherwise the default flow_unknown() runs (clone to controller + drop).
//             flow_cache.apply();
//         } else {
//             // Not a controller PacketOut and not IPv4 — drop (toy demo behavior).
//             drop_packet();
//         }
//     }
// }

// /*************************************************************************
// ****************  E G R E S S   P R O C E S S I N G   *******************
// *************************************************************************/

// control MyEgress(inout headers_t hdr,
//                  inout metadata_t meta,
//                  inout standard_metadata_t standard_metadata){

//     // Per-host counter (packets and bytes)
//     // Egress counters count packets going OUT of switch toward CPU_PORT
//     counter(NUMBER_OF_HOSTS, CounterType.packets_and_bytes) egressPktInCounter;

//     // ---------------------------------------------------------------
//     // Action: prepend_packet_in_hdr
//     // ---------------------------------------------------------------
//     action prepend_packet_in_hdr (
//         PuntReason_t punt_reason,   // Why packet was sent to controller
//         PortId_t ingress_port)      // Port the packet originally arrived on
//     {
//         /*
//          This action makes the packet suitable for sending to the controller:
//          - It makes hdr.packet_in valid (this becomes the first header emitted)
//          - Writes controller-visible metadata (input_port, punt_reason, opcode)
//          - Updates counter using lower bits of dstAddr
//         */

//         hdr.packet_in.setValid();          // Add packet_in header at the front
//         hdr.packet_in.input_port = (PortIdToController_t) ingress_port;
//         hdr.packet_in.punt_reason = punt_reason;
//         hdr.packet_in.opcode = ControllerOpcode_t.NO_OP;

//         // Update counter using last bits of IPv4 address (consistent with ingress counters)
//         egressPktInCounter.count((bit<32>)hdr.ipv4.dstAddr[5:0]);
//     }

//     // ---------------------------------------------------------------
//     // Egress pipeline apply block
//     // ---------------------------------------------------------------
//     apply {
//         /*
//          The switch distinguishes whether the packet is going to the CPU port.
//          CPU_PORT = 510
//          If so, we need to build a PacketIn header so the controller receives:
//             - ingress_port
//             - punt_reason
//             - opcode
//          as well as the original payload.
//         */

//         if (standard_metadata.egress_port == CPU_PORT) {
//             // Packet destined for controller → prepend PacketIn header
//             prepend_packet_in_hdr(meta.punt_reason, meta.ingress_port);
//         } else {
//             // Normal packet. No additional egress processing is needed.
//         }
//     }
// }

// /*************************************************************************
// *************   C H E C K S U M    C O M P U T A T I O N   **************
// *************************************************************************/

// control MyComputeChecksum(inout headers_t hdr,
//                           inout metadata_t meta)
// {
//      apply {
//         /*
//          update_checksum(condition, data_fields, checksum_field, algorithm)
         
//          This recomputes the IPv4 header checksum AFTER ingress/egress
//          processing (TTL decrement, DSCP rewrite, etc).

//          Important:
//          - Only recompute if IPv4 is valid.
//          - Uses the RFC-compliant 16-bit one's complement checksum.
//         */

//         update_checksum(
//             hdr.ipv4.isValid(),      // Recompute only if IPv4 header exists

//             {   // Fields included in checksum (standard IPv4 header)
//                 hdr.ipv4.version,
//                 hdr.ipv4.ihl,
//                 hdr.ipv4.diffserv,
//                 hdr.ipv4.totalLen,
//                 hdr.ipv4.identification,
//                 hdr.ipv4.flags,
//                 hdr.ipv4.fragOffset,
//                 hdr.ipv4.ttl,
//                 hdr.ipv4.protocol,
//                 hdr.ipv4.srcAddr,
//                 hdr.ipv4.dstAddr
//             },

//             hdr.ipv4.hdrChecksum,    // Replace previous checksum value
//             HashAlgorithm.csum16     // IPv4 checksum algorithm
//         );
//     }
// }

// /*************************************************************************
// ***********************  D E P A R S E R  *******************************
// *************************************************************************/

// control MyDeparser(packet_out packet,
//                    in headers_t hdr)
// {
//     apply {
//         /*
//          Emit headers in the correct order to reconstruct final packet:

//          1. packet_in header (only valid when packet is going to CPU)
//          2. Ethernet header
//          3. IPv4 header
         
//          Note:
//          packet_out header is NEVER emitted into outgoing packets.
//          It is used only as an input header from the controller.
//         */

//         packet.emit(hdr.packet_in);   // May be invalid → ignored automatically
//         packet.emit(hdr.ethernet);
//         packet.emit(hdr.ipv4);
//     }
// }

// /*************************************************************************
// ***********************  S W I T C H  *******************************
// *************************************************************************/

// V1Switch(
//     MyParser(),            // Packet parser
//     MyVerifyChecksum(),    // Verify incoming checksums
//     MyIngress(),           // Ingress pipeline (flow_cache)
//     MyEgress(),            // Egress pipeline (prepend PacketIn)
//     MyComputeChecksum(),   // Recompute checksum after modifications
//     MyDeparser()           // Output packet construction
// ) main;
