#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import argparse
import os
import sys
import asyncio
import traceback
import time
import ipaddress
import pprint

from collections import Counter
from datetime import datetime, timedelta
from scapy.all import *

import grpc

# Import P4Runtime lib from parent utils dir
# Probably there's a better way of doing this.
sys.path.append(
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 '../../utils/'))
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from p4runtime_lib.switch import ShutdownAllSwitchConnections
import p4runtime_sh.p4runtime as shp4rt

NSEC_PER_SEC = 1000 * 1000 * 1000

global_data = {}

global_data['CPU_PORT'] = 510
global_data['CPU_PORT_CLONE_SESSION_ID'] = 57
global_data['NUM_PORTS'] = 3
global_data['index'] = 0
global_data["10.0.1.1"] = "08:00:00:00:01:11"
global_data["10.0.2.2"] = "08:00:00:00:02:22"
global_data["10.0.3.3"] = "08:00:00:00:03:33"

## The notification database keeps track of the received idle notifications and triggers the deletion of stale flow rules.
notif_db = {}

# The lookup table is defined to simplify reachability and provide connectivity
# among hosts. In a real-world scenario, however, you should use an algorithm
# to solve this problem more effectively.

lookup_table = {
    "s1": {
        "10.0.1.1": 1,
        "10.0.2.2": 2,
        "10.0.3.3": 3
    },
    "s2": {
        "10.0.2.2": 1,
        "10.0.1.1": 2,
        "10.0.3.3": 3
    },
    "s3": {
        "10.0.3.3": 1,
        "10.0.1.1": 2,
        "10.0.2.2": 3
    }
}

def ipv4ToInt(addr):
    """Take an argument 'addr' containing an IPv4 address written as a
    string in dotted decimal notation, e.g. '10.1.2.3', and convert it
    to an integer."""
    bytes_ = [int(b, 10) for b in addr.split('.')]
    assert len(bytes_) == 4
    # Note: The bytes() call below will throw exception if any
    # elements of bytes_ is outside of the range [0, 255]], so no need
    # to add a separate check for that here.
    return int.from_bytes(bytes(bytes_), byteorder='big')

def intToIpv4(n):
    """Take an argument 'n' containing a 32-bit IPv4 address as an
    integer in the range [0, 2^32-1], and return a string in dotted
    decimal notation."""
    return "%d.%d.%d.%d" % ((n >> 24) & 0xff,
                            (n >> 16) & 0xff,
                            (n >> 8) & 0xff,
                            n & 0xff)

def flowCacheEntryToDebugStr(table_entry, include_action=False):
    # TODO: The match fields are hardcoded to specific indices to retrieve specific parameters, such as hdr.ipv4.srcAddr and its value.
    src_ip = intToIpv4(int.from_bytes(table_entry.match[1].exact.value, byteorder='big'))
    dst_ip = intToIpv4(int.from_bytes(table_entry.match[2].exact.value, byteorder='big'))
    proto = int.from_bytes(table_entry.match[0].exact.value, byteorder='big')
    return ("(SA=%s, DA=%s, proto=%d)"
            "" % (src_ip, dst_ip, proto))

def decodePacketInMetadata(pktin_info, packet):
    pktin_field_to_val = {}
    for md in packet.metadata:
        md_id_int = md.metadata_id
        md_val_int = int.from_bytes(md.value, byteorder='big')
        assert md_id_int in pktin_info
        md_field_info = pktin_info[md_id_int]
        pktin_field_to_val[md_field_info['name']] = md_val_int
    ret = {'metadata': pktin_field_to_val,
           'payload': packet.payload}
    print("decodePacketInMetadata: ret=%s" % (ret))
    return ret

def serializableEnumDict(p4info_data, name):
    type_info = p4info_data.type_info
    name_to_int = {}
    int_to_name = {}
    for member in type_info.serializable_enums[name].members:
        name = member.name
        int_val = int.from_bytes(member.value, byteorder='big')
        name_to_int[name] = int_val
        int_to_name[int_val] = name
    print("serializableEnumDict: name='%s' name_to_int=%s int_to_name=%s"
                  "" % (name, name_to_int, int_to_name))
    return name_to_int, int_to_name

def decodePacketInMetadata(pktin_info, packet):
    pktin_field_to_val = {}
    for md in packet.metadata:
        md_id_int = md.metadata_id
        md_val_int = int.from_bytes(md.value, byteorder='big')
        assert md_id_int in pktin_info
        md_field_info = pktin_info[md_id_int]
        pktin_field_to_val[md_field_info['name']] = md_val_int
    ret = {'metadata': pktin_field_to_val,
           'payload': packet.payload}
    print("decodePacketInMetadata: ret=%s" % (ret))
    return ret

def getObj(p4info_obj_map, obj_type, name):
    key = (obj_type, name)
    return p4info_obj_map.get(key, None)

def controllerPacketMetadataDictKeyId(p4info_obj_map, name):
    cpm_info = getObj(p4info_obj_map, "controller_packet_metadata", name)
    assert cpm_info != None
    ret = {}
    for md in cpm_info.metadata:
        id = md.id
        ret[md.id] = {'id': md.id, 'name': md.name, 'bitwidth': md.bitwidth}
    return ret


def makeP4infoObjMap(p4info_data):
    p4info_obj_map = {}
    suffix_count = Counter()
    for obj_type in ["tables", "action_profiles", "actions", "counters",
                     "direct_counters", "controller_packet_metadata"]:
        for obj in getattr(p4info_data, obj_type):
            pre = obj.preamble
            suffix = None
            for s in reversed(pre.name.split(".")):
                suffix = s if suffix is None else s + "." + suffix
                key = (obj_type, suffix)
                p4info_obj_map[key] = obj
                suffix_count[key] += 1
    for key, c in list(suffix_count.items()):
        if c > 1:
            del p4info_obj_map[key]
    return p4info_obj_map

def writeCloneSession(sw, clone_session_id, replicas):
    # Size 0 bmv2 does not support truncation for clones, issue behavioral-model #996
    clone_entry = global_data['p4info_helper'].buildCloneSessionEntry(clone_session_id, replicas, 0)
    sw.WritePREEntry(clone_entry)

def addFlowRule( ingress_sw, src_ip_addr, dst_ip_addr, protocol, port, new_dscp, decrement_ttl_bool, dst_eth_addr):
    """
    Install flow rule in flow cache table

    :param ingress_sw: The ingress switch connection.
    :param protocol: The IP protocol to match in the ingress rule.
    :param src_ip_addr: The source IP address to match in the ingress rule.
    :param dst_ip_addr: The destination IP address to match in the ingress rule.
    :param port: The output port to which the packet will be forwarded.
    :param decrement_ttl: The updated TTL value for the IP.
    :param new_dscp: The new DSCP value for the IP.
    :param dst_eth_addr: the destination Ethernet address to write in the rule
    """

    if decrement_ttl_bool:
        x = 1
    else:
        x = 0

    table_entry = global_data['p4info_helper'].buildTableEntry(
        table_name="MyIngress.flow_cache",
        match_fields={
            "hdr.ipv4.protocol": protocol,
            "hdr.ipv4.srcAddr": src_ip_addr,
            "hdr.ipv4.dstAddr": dst_ip_addr
        },
        action_name="MyIngress.cached_action",
        action_params={
            "port":           port,
            "decrement_ttl":  x,
            "new_dscp":       new_dscp,
            "dst_eth_addr":   dst_eth_addr
        },
        # TODO: Add idle timeout
        idle_timeout_ns = 3 * NSEC_PER_SEC
        )
    ingress_sw.WriteTableEntry(table_entry)

def createFlowRule(notif):
    # TODO: This function generates a flow entry to trigger deletion. 
    # The match fields are populated using values retrieved from the IDLE notification.
    # Hardcoded values are configured to extract specific parameters, such as hdr.ipv4.protocol, from the IDLE notification.
    table_entry = global_data['p4info_helper'].buildTableEntry(
        table_name="MyIngress.flow_cache",
        match_fields={
            "hdr.ipv4.protocol": int.from_bytes(notif["idle"].table_entry[0].match[0].exact.value,byteorder='big'),
            "hdr.ipv4.srcAddr": int(ipaddress.IPv4Address(notif["idle"].table_entry[0].match[1].exact.value)),
            "hdr.ipv4.dstAddr": int(ipaddress.IPv4Address(notif["idle"].table_entry[0].match[2].exact.value))
        },
    )
    return table_entry

def deleteFlowRule(sw, table_entry):
    sw.DeleteTableEntry(table_entry)
    print("Deleted flow_cache entry on %s. %s"
          "" % (sw.name, flowCacheEntryToDebugStr(table_entry)))

def addNotification(sw_name, flow_rule):
    # Add notification to notification DB
    notification = {
        "timestamp": datetime.now(),
        "flow_rule": flow_rule,
    }
    notif_db[sw_name].append(notification)

def checkFlowRule(sw_name, flow_rule):
    # Checks if a flow rule is already in the notification DB
    # to avoid storing multiple notifications for the same flow rule
    if sw_name not in notif_db:
        return False

    for notif in notif_db[sw_name]:
        if notif["flow_rule"] == flow_rule:
            return True
        
    return False

def isExpired(timestamp, timeout):
    return datetime.now() - timestamp > timedelta(seconds=timeout)

def cleanExpiredNotifiction(sw_name, timeout=5):
    # Removes expired notifications 
    if sw_name not in notif_db:
        return False
    # Filter the notifications to remove expired ones
    notif_db[sw_name] = [
        notif for notif in notif_db[sw_name]
        if not isExpired(notif["timestamp"], timeout)
    ]
    return True

def packetOutMetadataList(opcode, reserved1, operand0):
    # This function does not use the generated contents of the P4Info
    # file to map PacketOut metadata fields to indices.  If you change
    # the PacketOut metadata format in the P4 program, this code must
    # be manually updated to match.
    return [{"value": opcode, "bitwidth": 8},
            {"value": reserved1, "bitwidth": 8},
            {"value": operand0, "bitwidth": 32}]

def sendPacketOut(sw ,payload, metadatas):
    # TODO: Implement the function logic to send a packet-out message
    sw.PacketOut(payload, metadatas)

def readTableRules(p4info_helper, sw):
    """
    Reads the table entries from all tables on the switch.

    :param p4info_helper: the P4Info helper
    :param sw: the switch connection
    """
    print('\n----- Reading tables rules for %s -----' % sw.name)
    for response in sw.ReadTableEntries():
        for entity in response.entities:
            entry = entity.table_entry
            # TODO For extra credit, you can use the p4info_helper to translate
            #      the IDs in the entry to names
            print(entry)
            print('-----')

def printCounter(p4info_helper, sw, counter_name, index):
    """
    Reads the specified counter at the given index from the switch. In our
    program, the index is derived from the first 6 bits of the IP destination address.
    If the index is 0, it will return all values from the counter.

    :param p4info_helper: the P4Info helper
    :param sw:  the switch connection
    :param counter_name: the name of the counter from the P4 program
    :param index: the counter index (in our case, first 6 bits of the IP)
    """
    try:
        for response in sw.ReadCounters(p4info_helper.get_counters_id(counter_name), index):
            for entity in response.entities:
                counter = entity.counter_entry
                print("%s %s %d: %d packets (%d bytes)" % (
                    sw.name, counter_name, index,
                    counter.data.packet_count, counter.data.byte_count
                ))
    except grpc.RpcError as e:
           print(f"[gRPC Error in printCounter for {sw.name}]")
           printGrpcError(e)

           if e.code() == grpc.StatusCode.UNKNOWN:
            print(f"Unknown gRPC error from {sw.name}. Retrying...")
            time.sleep(2)

    except Exception as e:
           print(f"[Unexpected Error in printCounter for {sw.name}]: {e}")
           traceback.print_exc()
           time.sleep(2)

def processPacket(message):
        payload = message["packet-in"].payload
        packet = message["packet-in"]
        print("Received PacketIn message of length %d bytes from switch %s"
              "" % (len(payload), message["sw"].name))
        if len(payload) > 0:
            i = 0
            pkt = Ether(payload)
            ip_proto = pkt[IP].proto
            ip_sa_str = pkt[IP].src
            src_ip_addr = ipv4ToInt(ip_sa_str)
            ip_da_str = pkt[IP].dst
            dst_ip_addr = ipv4ToInt(ip_da_str)
            pktinfo = decodePacketInMetadata(global_data['cpm_packetin_id2data'], packet)
            debug_packetin = False
            if debug_packetin:
                i += 1
                print("")
                print("pktin %d of %d" % (i, len(payload)))
                print("type(pktin.packet.payload)=%s"
                      "" % (type(payload)))
                print(payload)
                print(pktinfo)
                print("Scapy decode:")
                print(pkt)
                print("IPv4 proto %d (type %s)"
                      "" % (ip_proto, type(ip_proto)))
                print("IPv4 SA %08x (type %s)"
                      "" % (src_ip_addr, type(src_ip_addr)))
                print("IPv4 DA %08x (type %s)"
                      "" % (dst_ip_addr, type(dst_ip_addr)))
            if pktinfo['metadata']['punt_reason'] == global_data['punt_reason_name2int']['FLOW_UNKNOWN']:
                dest_port_int = lookup_table[message["sw"].name][ip_da_str]
                decrement_ttl_bool = True
                new_dscp_int = 5
                global_data['index'] = int(pkt[IP].dst.split('.')[3])
                dst_eth_addr = global_data[ip_da_str]
                metadatas = packetOutMetadataList(
                    global_data['controller_opcode_name2int']['SEND_TO_PORT_IN_OPERAND0'],
                    0, dest_port_int)
                sendPacketOut(message["sw"], payload, metadatas)
                addFlowRule(message["sw"],
                            src_ip_addr,
                            dst_ip_addr,
                            ip_proto,
                            dest_port_int,
                            new_dscp_int,
                            decrement_ttl_bool,
                            dst_eth_addr)

                print("For switch %s flow (SA=%s, DA=%s, proto=%d)"
                            " added table entry to send packets"
                            " to port %d with new DSCP %d"
                            "" % (message["sw"].name, ip_sa_str, ip_da_str,
                                  ip_proto, dest_port_int, new_dscp_int))

async def processNotif(notif_queue):
        while True:
            notif = await notif_queue.get()
            debug_notif = False
            if debug_notif:
                print(notif)
                pprint.pprint(notif_db)
            if notif["type"] == "packet-in":
                processPacket(notif)
                printCounter(global_data ['p4info_helper'], notif["sw"], 'MyIngress.ingressPktOutCounter', global_data ['index'])
                printCounter(global_data ['p4info_helper'], notif["sw"], 'MyEgress.egressPktInCounter', global_data ['index'])
                if debug_notif:
                    readTableRules(global_data ['p4info_helper'], notif["sw"])
            elif notif["type"] == "idle-notif":
                # TODO: For extra credit, you can experiment with adjusting the stale time for notifications (e.g., 10 seconds)
                # and optimize the behavior of the notification database (notif_db).
                if notif["sw"].name not in notif_db:
                    notif_db[notif["sw"].name] = []
                else:
                    # Check if a notification is older than 10 seconds
                    cleanExpiredNotifiction(notif["sw"].name, 10)

                table_entry = createFlowRule(notif)

                if not checkFlowRule(notif["sw"].name, table_entry):
                    addNotification(notif["sw"].name, table_entry)
                    deleteFlowRule(notif["sw"], table_entry)
                else:
                    print("Received idle timeout notification for switch=%s %s"
                          "  It is duplicate of recently processed notification, so ignoring it."
                          "" % (notif["sw"].name,
                                flowCacheEntryToDebugStr(table_entry)))
            notif_queue.task_done()

async def packetInHandler(notif_queue,sw):
    # TODO: Implement the function logic to handle a packet-in message
    while True:
        try:
            packet_in = await asyncio.to_thread(sw.PacketIn)
            #print(f"Received packet: {packet_in}")
            message = {"type": "packet-in", "sw": sw, "packet-in": packet_in}
            await notif_queue.put(message)

        except grpc.RpcError as e:
            print(f"[gRPC Error in packetInHandler for {sw.name}]")
            printGrpcError(e)

            if e.code() == grpc.StatusCode.UNKNOWN:
                print(f"Unknown gRPC error from {sw.name}. Retrying...")
            await asyncio.sleep(2)

        except Exception as e:
            print(f"[Unexpected Error in packetInHandler for {sw.name}]: {e}")
            traceback.print_exc()
            await asyncio.sleep(2)

async def idleTimeHandler(notif_queue,sw):
    # TODO: Implement the function logic to handle idle timeout notification
    while True:
        idle_notif = await asyncio.to_thread(sw.IdleTimeoutNotification)
        message = {"type": "idle-notif", "sw": sw, "idle": idle_notif}
        await notif_queue.put(message)
        await asyncio.sleep(5)

def printGrpcError(e):
    print("gRPC Error:", e.details(), end=' ')
    status_code = e.code()
    print("(%s)" % status_code.name, end=' ')
    traceback = sys.exc_info()[2]
    print("[%s:%d]" % (traceback.tb_frame.f_code.co_filename, traceback.tb_lineno))

async def main(p4info_file_path, bmv2_file_path):
    # Instantiate a P4Runtime helper from the p4info file
    global_data ['p4info_helper'] = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)
    p4info_helper = global_data ['p4info_helper']

    try:
        # Create a switch connection object for s1,s2,s3;
        # this is backed by a P4Runtime gRPC connection.
        # Also, dump all P4Runtime messages sent to switch to given txt files.
        s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name='s1',
            address='127.0.0.1:50051',
            device_id=0,
            proto_dump_file='logs/s1-p4runtime-requests.txt')
        s2 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name='s2',
            address='127.0.0.1:50052',
            device_id=1,
            proto_dump_file='logs/s2-p4runtime-requests.txt')
        s3 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name='s3',
            address='127.0.0.1:50053',
            device_id=2,
            proto_dump_file='logs/s3-p4runtime-requests.txt')

        # Send master arbitration update message to establish this controller as
        # master (required by P4Runtime before performing any other write operation)
        s1.MasterArbitrationUpdate()
        s2.MasterArbitrationUpdate()
        s3.MasterArbitrationUpdate()

        # Install the P4 program on the switches
        s1.SetForwardingPipelineConfig(p4info=p4info_helper.p4info,
                                       bmv2_json_file_path=bmv2_file_path)
        print("Installed P4 Program using SetForwardingPipelineConfig on s1")
        s2.SetForwardingPipelineConfig(p4info=p4info_helper.p4info,
                                       bmv2_json_file_path=bmv2_file_path)
        print("Installed P4 Program using SetForwardingPipelineConfig on s2")
        s3.SetForwardingPipelineConfig(p4info=p4info_helper.p4info,
                                       bmv2_json_file_path=bmv2_file_path)
        print("Installed P4 Program using SetForwardingPipelineConfig on s3")

        global_data['p4info_obj_map'] = makeP4infoObjMap(p4info_helper.p4info)
        global_data['cpm_packetin_id2data'] = \
        controllerPacketMetadataDictKeyId(global_data['p4info_obj_map'],
                                                   "packet_in")

        global_data['punt_reason_name2int'], global_data['punt_reason_int2name'] = \
                serializableEnumDict(p4info_helper.p4info, 'PuntReason_t')
        global_data['controller_opcode_name2int'], global_data['controller_opcode_int2name'] = \
                serializableEnumDict(p4info_helper.p4info, 'ControllerOpcode_t')

        try:
            replicas = [{ "egress_port": global_data['CPU_PORT'], "instance": 1 }]
            writeCloneSession(s1, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)
            writeCloneSession(s2, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)
            writeCloneSession(s3, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)

        except shp4rt.P4RuntimeWriteException as e:
               print("Got exception trying to configure clone session %d."
                        "  Assuming it was initialized already in an earlier"
                        " run of the controller."
                        "" % (global_data['CPU_PORT_CLONE_SESSION_ID']))

        notif_queue = asyncio.Queue()

        pkt_s1 = asyncio.create_task(packetInHandler(notif_queue, s1))
        pkt_s2 = asyncio.create_task(packetInHandler(notif_queue, s2))
        pkt_s3 = asyncio.create_task(packetInHandler(notif_queue, s3))

        idle_notif_s1 = asyncio.create_task(idleTimeHandler(notif_queue, s1))
        idle_notif_s2 = asyncio.create_task(idleTimeHandler(notif_queue, s2))
        idle_notif_s3 = asyncio.create_task(idleTimeHandler(notif_queue, s3))

        proc_notif = asyncio.create_task(processNotif(notif_queue))

        await asyncio.gather(pkt_s1,pkt_s2,pkt_s3,idle_notif_s1, idle_notif_s2, idle_notif_s3, proc_notif)

    except KeyboardInterrupt:
        print(" Shutting down.")
    except grpc.RpcError as e:
        print(f"gRPC error occurred: {e}")
        print(f"Status code: {e.code()}")  # e.g., StatusCode.UNAVAILABLE or StatusCode.INVALID_ARGUMENT
        print(f"Details: {e.details()}")

    ShutdownAllSwitchConnections()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='P4Runtime Controller')
    parser.add_argument('--p4info', help='p4info proto in text format from p4c',
                        type=str, action="store", required=False,
                        default='./build/flowcache.p4.p4info.txtpb')
    parser.add_argument('--bmv2-json', help='BMv2 JSON file from p4c',
                        type=str, action="store", required=False,
                        default='./build/flowcache.json')
    args = parser.parse_args()

    if not os.path.exists(args.p4info):
        parser.print_help()
        print("\np4info file not found: %s\nHave you run 'make'?" % args.p4info)
        parser.exit(1)
    if not os.path.exists(args.bmv2_json):
        parser.print_help()
        print("\nBMv2 JSON file not found: %s\nHave you run 'make'?" % args.bmv2_json)
        parser.exit(1)
    asyncio.run(main(args.p4info, args.bmv2_json))





# #!/usr/bin/env python3     # Shebang: tells Linux to run this script using Python 3
# # SPDX-License-Identifier: Apache-2.0   # License info for open-source compliance

# import argparse            # For parsing command-line arguments (p4info, bmv2 json)
# import os                  # For file path operations
# import sys                 # For modifying Python PATH
# import asyncio             # For async tasks (packet-in, idle timeout)
# import traceback           # For printing detailed error traces
# import time                # For delays, timestamps
# import ipaddress           # For handling IP addresses
# import pprint              # Pretty print for debugging structures

# from collections import Counter   # Used for counting duplicate P4Info objects
# from datetime import datetime, timedelta   # Used for notification timestamps
# from scapy.all import *          # Used to parse PacketIn payload into Ethernet/IP headers

# import grpc                      # Needed for P4Runtime gRPC communication

# # Add '../../utils' directory to sys.path to import P4Runtime helper library
# sys.path.append(
#     os.path.join(os.path.dirname(os.path.abspath(__file__)),
#                  '../../utils/'))

# # Import P4Runtime support modules (BMv2 connection, table entry helpers)
# import p4runtime_lib.bmv2
# import p4runtime_lib.helper
# from p4runtime_lib.switch import ShutdownAllSwitchConnections
# import p4runtime_sh.p4runtime as shp4rt    # For handling P4Runtime write exceptions

# # Constant: converts seconds → nanoseconds
# NSEC_PER_SEC = 1000 * 1000 * 1000

# # Global shared dictionary accessible across functions
# global_data = {}

# # Pre-defined data used throughout controller:
# global_data['CPU_PORT'] = 510                         # Port where cloned packets (CPU copies) go
# global_data['CPU_PORT_CLONE_SESSION_ID'] = 57         # Clone session ID used by switch
# global_data['NUM_PORTS'] = 3                          # Each switch has 3 ports (H1, H2, H3)
# global_data['index'] = 0                              # Used for counter indexing

# # Static MAC addresses for hosts (used when installing cached flow rules)
# global_data["10.0.1.1"] = "08:00:00:00:01:11"
# global_data["10.0.2.2"] = "08:00:00:00:02:22"
# global_data["10.0.3.3"] = "08:00:00:00:03:33"

# ## notif_db will store idle timeout notifications per switch
# ## Structure: { "s1": [ {timestamp, flow_rule}, ... ] }
# notif_db = {}

# # Static lookup table mapping: which host IP is reachable via which port of which switch
# # Example: On s1, 10.0.2.2 is reachable on port 2.
# # This is used by controller to choose forwarding port on Packet-In
# lookup_table = {
#     "s1": {
#         "10.0.1.1": 1,
#         "10.0.2.2": 2,
#         "10.0.3.3": 3
#     },
#     "s2": {
#         "10.0.2.2": 1,
#         "10.0.1.1": 2,
#         "10.0.3.3": 3
#     },
#     "s3": {
#         "10.0.3.3": 1,
#         "10.0.1.1": 2,
#         "10.0.2.2": 3
#     }
# }


# def ipv4ToInt(addr):
#     """
#     Convert an IPv4 address string ('10.1.2.3') into a 32-bit integer.
#     This is required because P4Runtime expects match fields in integer form.
#     """
#     bytes_ = [int(b, 10) for b in addr.split('.')]  # Split into 4 decimal bytes
#     assert len(bytes_) == 4                         # Sanity check: must be 4 bytes
#     return int.from_bytes(bytes(bytes_), byteorder='big')  # Convert to integer


# def intToIpv4(n):
#     """
#     Convert a 32-bit integer into dotted IPv4 string format.
#     Used when printing flow entries for debugging.
#     """
#     return "%d.%d.%d.%d" % (
#         (n >> 24) & 0xff,
#         (n >> 16) & 0xff,
#         (n >> 8) & 0xff,
#         n & 0xff
#     )


# def flowCacheEntryToDebugStr(table_entry, include_action=False):
#     """
#     Convert a flow_cache table entry into readable debug format.
#     Extracts: src IP, dst IP, and protocol.
#     NOTE: Indices [0], [1], [2] correspond to protocol, srcAddr, dstAddr.
#     """
#     src_ip = intToIpv4(int.from_bytes(table_entry.match[1].exact.value, byteorder='big'))
#     dst_ip = intToIpv4(int.from_bytes(table_entry.match[2].exact.value, byteorder='big'))
#     proto  = int.from_bytes(table_entry.match[0].exact.value, byteorder='big')

#     return "(SA=%s, DA=%s, proto=%d)" % (src_ip, dst_ip, proto)


# def decodePacketInMetadata(pktin_info, packet):
#     """
#     Extract metadata fields from the Packet-In message.
#     Maps metadata IDs to human-readable names using pktin_info.
#     Returns:
#         {
#             'metadata': { 'punt_reason': X , ... },
#             'payload' : raw bytes of Ethernet frame
#         }
#     """
#     pktin_field_to_val = {}

#     # Loop all metadata values attached to packet-in
#     for md in packet.metadata:
#         md_id_int = md.metadata_id                         # Metadata ID
#         md_val_int = int.from_bytes(md.value, byteorder='big')  # Metadata value

#         assert md_id_int in pktin_info                     # Validate ID exists
#         md_field_info = pktin_info[md_id_int]              # Fetch metadata description

#         pktin_field_to_val[md_field_info['name']] = md_val_int  # Map: name → value

#     ret = {
#         'metadata': pktin_field_to_val,
#         'payload': packet.payload
#     }

#     print("decodePacketInMetadata: ret=%s" % (ret))        # Debug print
#     return ret


# def serializableEnumDict(p4info_data, name):
#     """
#     Build dictionaries for P4 enum types.
#     Example: enum PuntReason_t { FLOW_UNKNOWN = 1, FLOW_IDLE = 2 }
#     Returns:
#         name_to_int = {'FLOW_UNKNOWN':1, 'FLOW_IDLE':2}
#         int_to_name = {1:'FLOW_UNKNOWN', 2:'FLOW_IDLE'}
#     """
#     type_info = p4info_data.type_info

#     name_to_int = {}
#     int_to_name = {}

#     # Loop all members in the enum
#     for member in type_info.serializable_enums[name].members:
#         name = member.name
#         int_val = int.from_bytes(member.value, byteorder='big')

#         name_to_int[name] = int_val         # Name → integer
#         int_to_name[int_val] = name         # Integer → name

#     print("serializableEnumDict: name='%s' name_to_int=%s int_to_name=%s"
#           % (name, name_to_int, int_to_name))

#     return name_to_int, int_to_name


# def decodePacketInMetadata(pktin_info, packet):
#     """
#     Duplicate function in original code — performs same operation:
#     Decode Packet-In metadata into a readable dictionary.
#     """
#     pktin_field_to_val = {}

#     for md in packet.metadata:
#         md_id_int = md.metadata_id
#         md_val_int = int.from_bytes(md.value, byteorder='big')

#         assert md_id_int in pktin_info
#         md_field_info = pktin_info[md_id_int]

#         pktin_field_to_val[md_field_info['name']] = md_val_int

#     ret = {'metadata': pktin_field_to_val, 'payload': packet.payload}

#     print("decodePacketInMetadata: ret=%s" % (ret))  # Debug output
#     return ret


# def getObj(p4info_obj_map, obj_type, name):
#     """
#     Helper: lookup P4Info object using type + suffix name.
#     Example key: ('tables', 'flow_cache')
#     """
#     key = (obj_type, name)
#     return p4info_obj_map.get(key, None)


# def controllerPacketMetadataDictKeyId(p4info_obj_map, name):
#     """
#     Builds a dictionary mapping Packet-In metadata IDs to:
#         { id: { 'id':X, 'name':NAME, 'bitwidth':BW } }
#     This allows extracting fields such as:
#         punt_reason, ingress_port, etc.
#     """
#     cpm_info = getObj(p4info_obj_map, "controller_packet_metadata", name)
#     assert cpm_info != None

#     ret = {}

#     for md in cpm_info.metadata:
#         id = md.id
#         ret[id] = {
#             'id': md.id,
#             'name': md.name,
#             'bitwidth': md.bitwidth
#         }

#     return ret

# def makeP4infoObjMap(p4info_data):
#     """
#     Build a dictionary of P4 objects for quick lookup.
#     Maps objects using suffix names, e.g.:
#         ('tables', 'flow_cache')
#     This makes lookup easier without full path names like:
#         MyIngress.flow_cache
#     """
#     p4info_obj_map = {}
#     suffix_count = Counter()  # Used to detect duplicate suffixes

#     # Iterate through main P4Info object types
#     for obj_type in [
#         "tables",
#         "action_profiles",
#         "actions",
#         "counters",
#         "direct_counters",
#         "controller_packet_metadata"
#     ]:
#         # Loop through each object inside the type
#         for obj in getattr(p4info_data, obj_type):
#             pre = obj.preamble
#             suffix = None

#             # Build all possible suffix chains from fully-qualified name
#             # Example: 'MyIngress.flow_cache' → 'flow_cache', 'MyIngress.flow_cache'
#             for s in reversed(pre.name.split(".")):
#                 suffix = s if suffix is None else s + "." + suffix
#                 key = (obj_type, suffix)

#                 p4info_obj_map[key] = obj
#                 suffix_count[key] += 1

#     # Remove ambiguous keys (if same suffix occurs twice)
#     for key, c in list(suffix_count.items()):
#         if c > 1:
#             del p4info_obj_map[key]

#     return p4info_obj_map


# def writeCloneSession(sw, clone_session_id, replicas):
#     """
#     Configure the clone session on the switch.
#     Used to send packet copies (Packet-In clones) to CPU/Controller.
#     - clone_session_id: ID for clone session (57)
#     - replicas: list of ports to send clones to (CPU port)
#     """
#     # Build clone session entry (size 0 = no truncation)
#     clone_entry = global_data['p4info_helper'].buildCloneSessionEntry(
#         clone_session_id,
#         replicas,
#         0   # truncation disabled
#     )

#     # Write clone config to switch PRE block
#     sw.WritePREEntry(clone_entry)


# def addFlowRule(ingress_sw, src_ip_addr, dst_ip_addr, protocol,
#                 port, new_dscp, decrement_ttl_bool, dst_eth_addr):
#     """
#     Install a flow entry in 'MyIngress.flow_cache' table.
#     This is used when Packet-In has reason FLOW_UNKNOWN.

#     Params:
#         ingress_sw   : switch on which to install rule
#         protocol     : IP protocol to match
#         src_ip_addr  : source IPv4 address (int)
#         dst_ip_addr  : destination IPv4 address (int)
#         port         : output port chosen from lookup table
#         new_dscp     : new DSCP value written by cached_action
#         decrement_ttl_bool : true → reduce IPv4 TTL
#         dst_eth_addr : next hop MAC address for forwarding
#     """

#     # Convert boolean → integer (0 or 1)
#     x = 1 if decrement_ttl_bool else 0

#     # Build table entry
#     table_entry = global_data['p4info_helper'].buildTableEntry(
#         table_name="MyIngress.flow_cache",
#         match_fields={
#             "hdr.ipv4.protocol": protocol,
#             "hdr.ipv4.srcAddr": src_ip_addr,
#             "hdr.ipv4.dstAddr": dst_ip_addr
#         },
#         action_name="MyIngress.cached_action",
#         action_params={
#             "port": port,
#             "decrement_ttl": x,
#             "new_dscp": new_dscp,
#             "dst_eth_addr": dst_eth_addr
#         },
#         # Idle timeout = 3 seconds in nanoseconds
#         idle_timeout_ns=3 * NSEC_PER_SEC
#     )

#     # Install table entry on the switch
#     ingress_sw.WriteTableEntry(table_entry)


# def createFlowRule(notif):
#     """
#     Creates a flow rule for deletion based on idle timeout notification.
#     This function extracts match fields from notif['idle'], which contains:
#         notif["idle"].table_entry[0].match[x]
#     and rebuilds a minimal table entry identifying the stale flow.
#     """

#     table_entry = global_data['p4info_helper'].buildTableEntry(
#         table_name="MyIngress.flow_cache",
#         match_fields={
#             # Extract protocol
#             "hdr.ipv4.protocol":
#                 int.from_bytes(notif["idle"].table_entry[0].match[0].exact.value,
#                                byteorder='big'),

#             # Extract srcAddr (convert bytes → IPv4 integer)
#             "hdr.ipv4.srcAddr":
#                 int(ipaddress.IPv4Address(
#                     notif["idle"].table_entry[0].match[1].exact.value
#                 )),

#             # Extract dstAddr
#             "hdr.ipv4.dstAddr":
#                 int(ipaddress.IPv4Address(
#                     notif["idle"].table_entry[0].match[2].exact.value
#                 ))
#         },
#     )

#     return table_entry


# def deleteFlowRule(sw, table_entry):
#     """
#     Deletes the given flow_cache entry from switch because:
#     - idle timeout triggered, and
#     - entry is stale (inactive for > idle_timeout_ns)
#     """
#     sw.DeleteTableEntry(table_entry)

#     print(
#         "Deleted flow_cache entry on %s. %s"
#         % (sw.name, flowCacheEntryToDebugStr(table_entry))
#     )

# def addNotification(sw_name, flow_rule):
#     """
#     Store a new idle-timeout notification for the switch.
#     Structure stored:
#        {
#          "timestamp": time notification was received,
#          "flow_rule": the P4 table entry to be deleted
#        }
#     This is used to avoid deleting the same entry repeatedly.
#     """
#     notification = {
#         "timestamp": datetime.now(),
#         "flow_rule": flow_rule,
#     }

#     notif_db[sw_name].append(notification)   # Add notif for this switch


# def checkFlowRule(sw_name, flow_rule):
#     """
#     Check whether a given flow rule already exists in notif_db for the switch.
#     Prevents duplicate handling of the same idle timeout message.
#     """
#     if sw_name not in notif_db:
#         return False

#     # Search if same rule already exists in DB
#     for notif in notif_db[sw_name]:
#         if notif["flow_rule"] == flow_rule:
#             return True   # Duplicate found

#     return False   # Not duplicate → should be processed


# def isExpired(timestamp, timeout):
#     """
#     Check if a stored notification is older than <timeout> seconds.
#     Used for cleaning stale entries from notif_db.
#     """
#     return datetime.now() - timestamp > timedelta(seconds=timeout)


# def cleanExpiredNotifiction(sw_name, timeout=5):
#     """
#     Remove all notifications older than <timeout> seconds for this switch.
#     This prevents notif_db from growing infinitely.
#     """
#     if sw_name not in notif_db:
#         return False

#     notif_db[sw_name] = [
#         notif for notif in notif_db[sw_name]
#         if not isExpired(notif["timestamp"], timeout)
#     ]
#     return True


# def packetOutMetadataList(opcode, reserved1, operand0):
#     """
#     Build the metadata list needed for a Packet-Out message.

#     NOTE:
#     This function does *not* use auto-generated P4Info mapping.
#     It manually creates metadata:
#         opcode   → tells switch how to process packet-out
#         reserved → unused
#         operand0 → port number to send out of
#     """
#     return [
#         {"value": opcode,    "bitwidth": 8},
#         {"value": reserved1, "bitwidth": 8},
#         {"value": operand0,  "bitwidth": 32}
#     ]


# def sendPacketOut(sw, payload, metadatas):
#     """
#     Send a Packet-Out to the switch.
#     Used when:
#         - controller forwards a packet for FLOW_UNKNOWN
#         - after installing cached entry
#     """
#     sw.PacketOut(payload, metadatas)


# def processPacket(message):
#     """
#     Handle Packet-In messages from the switch.

#     message structure:
#     {
#         "type": "packet-in",
#         "sw": <switch connection>,
#         "packet-in": <PacketIn object>
#     }

#     Steps:
#     1. Extract packet payload
#     2. Parse Ethernet + IP using Scapy
#     3. Read metadata (punt_reason)
#     4. If FLOW_UNKNOWN → install flow rule
#     5. Send Packet-Out for immediate forwarding
#     """

#     payload = message["packet-in"].payload        # Raw bytes of the packet
#     packet = message["packet-in"]                 # PacketIn object

#     print("Received PacketIn message of length %d bytes from switch %s"
#           % (len(payload), message["sw"].name))

#     # Only process if packet actually contains data
#     if len(payload) > 0:
#         i = 0

#         pkt = Ether(payload)        # Decode Ethernet frame
#         ip_proto = pkt[IP].proto    # IP protocol (1 = ICMP, 6 = TCP, etc.)
#         ip_sa_str = pkt[IP].src     # Source IP string
#         src_ip_addr = ipv4ToInt(ip_sa_str)  # Convert to integer
#         ip_da_str = pkt[IP].dst     # Destination IP string
#         dst_ip_addr = ipv4ToInt(ip_da_str)  # Convert to integer

#         # Read metadata: punt_reason, ingress_port, etc.
#         pktinfo = decodePacketInMetadata(
#             global_data['cpm_packetin_id2data'], packet
#         )

#         debug_packetin = False
#         if debug_packetin:
#             i += 1
#             print("")
#             print("pktin %d of %d" % (i, len(payload)))
#             print("type(pktin.packet.payload)=%s" % (type(payload)))
#             print(payload)
#             print(pktinfo)
#             print("Scapy decode:")
#             print(pkt)
#             print("IPv4 proto %d" % (ip_proto))
#             print("IPv4 SA %08x" % (src_ip_addr))
#             print("IPv4 DA %08x" % (dst_ip_addr))

#         # Check reason why switch sent this Packet-In
#         if pktinfo['metadata']['punt_reason'] == \
#            global_data['punt_reason_name2int']['FLOW_UNKNOWN']:

#             # Lookup output port from static routing table
#             dest_port_int = lookup_table[message["sw"].name][ip_da_str]

#             decrement_ttl_bool = True     # Always decrement TTL
#             new_dscp_int = 5              # Example DSCP value for cached flows

#             # Used by counter printing function
#             global_data['index'] = int(pkt[IP].dst.split('.')[3])

#             # Get next-hop MAC address from global_data mapping
#             dst_eth_addr = global_data[ip_da_str]

#             # Build Packet-Out metadata: send to <dest_port>
#             metadatas = packetOutMetadataList(
#                 global_data['controller_opcode_name2int']['SEND_TO_PORT_IN_OPERAND0'],
#                 0,               # reserved
#                 dest_port_int    # operand0 → output port
#             )

#             # Immediately forward the packet using PacketOut
#             sendPacketOut(message["sw"], payload, metadatas)

#             # Install new cache entry so future packets won't generate Packet-In
#             addFlowRule(
#                 message["sw"],     # switch
#                 src_ip_addr,       # match src IP
#                 dst_ip_addr,       # match dst IP
#                 ip_proto,          # match protocol
#                 dest_port_int,     # action: forward to port
#                 new_dscp_int,      # action: write DSCP
#                 decrement_ttl_bool,# action: decrement TTL
#                 dst_eth_addr       # action: rewrite MAC
#             )

#             print(
#                 "For switch %s flow (SA=%s, DA=%s, proto=%d)"
#                 " added table entry to send packets"
#                 " to port %d with new DSCP %d"
#                 % (message["sw"].name, ip_sa_str, ip_da_str,
#                    ip_proto, dest_port_int, new_dscp_int)
#             )

# async def processNotif(notif_queue):
#     """
#     Main notification handler.
#     Continuously reads messages from notif_queue and dispatches them.

#     notif["type"] can be:
#         - "packet-in"
#         - "idle-notif"
#     """

#     while True:
#         notif = await notif_queue.get()   # Wait for next notification

#         debug_notif = False
#         if debug_notif:
#             print(notif)
#             pprint.pprint(notif_db)

#         if notif["type"] == "packet-in":
#             # Handle unknown flow
#             processPacket(notif)

#             # Print counters for debugging
#             printCounter(
#                 global_data['p4info_helper'],
#                 notif["sw"],
#                 'MyIngress.ingressPktOutCounter',
#                 global_data['index']
#             )

#             printCounter(
#                 global_data['p4info_helper'],
#                 notif["sw"],
#                 'MyEgress.egressPktInCounter',
#                 global_data['index']
#             )

#             if debug_notif:
#                 readTableRules(global_data['p4info_helper'], notif["sw"])

#         elif notif["type"] == "idle-notif":
#             """
#             Handle idle timeout notification:
#             1. Clean old notifications from DB
#             2. Reconstruct flow entry
#             3. If not duplicate → delete flow in switch
#             """

#             if notif["sw"].name not in notif_db:
#                 notif_db[notif["sw"].name] = []
#             else:
#                 cleanExpiredNotifiction(notif["sw"].name, 10)

#             # Recreate flow entry from idle-notif
#             table_entry = createFlowRule(notif)

#             if not checkFlowRule(notif["sw"].name, table_entry):
#                 addNotification(notif["sw"].name, table_entry)
#                 deleteFlowRule(notif["sw"], table_entry)
#             else:
#                 print(
#                     "Received idle timeout notification for switch=%s %s"
#                     "  It is duplicate of recently processed notification, so ignoring it."
#                     % (notif["sw"].name,
#                        flowCacheEntryToDebugStr(table_entry))
#                 )

#         notif_queue.task_done()   # Mark message handled

# async def packetInHandler(notif_queue, sw):
#     """
#     Continuously listens for Packet-In messages from the switch.

#     sw.PacketIn() blocks, so we run it in a thread using:
#         await asyncio.to_thread(...)
    
#     When a Packet-In is received:
#         - Create notification dictionary
#         - Put it in notif_queue for processing by processNotif()
#     """

#     while True:
#         try:
#             # Receive Packet-In from switch (blocking call → moved to thread)
#             packet_in = await asyncio.to_thread(sw.PacketIn)

#             # Build unified notification structure
#             message = {
#                 "type": "packet-in",
#                 "sw": sw,
#                 "packet-in": packet_in
#             }

#             # Push into queue
#             await notif_queue.put(message)

#         except grpc.RpcError as e:
#             print(f"[gRPC Error in packetInHandler for {sw.name}]")
#             printGrpcError(e)

#             # Retry for UNKNOWN gRPC errors
#             if e.code() == grpc.StatusCode.UNKNOWN:
#                 print(f"Unknown gRPC error from {sw.name}. Retrying...")

#             await asyncio.sleep(2)

#         except Exception as e:
#             print(f"[Unexpected Error in packetInHandler for {sw.name}]: {e}")
#             traceback.print_exc()
#             await asyncio.sleep(2)

# async def idleTimeHandler(notif_queue, sw):
#     """
#     Listens for Idle Timeout Notifications from the switch.

#     sw.IdleTimeoutNotification() is blocking,
#     so we again run it inside asyncio.to_thread().

#     After receiving an idle notification:
#         → wrap it into a notif dict
#         → push to notif_queue
#     """

#     while True:
#         idle_notif = await asyncio.to_thread(sw.IdleTimeoutNotification)

#         # Build consistent structure
#         message = {
#             "type": "idle-notif",
#             "sw": sw,
#             "idle": idle_notif
#         }

#         # Send to main notification handler
#         await notif_queue.put(message)

#         await asyncio.sleep(5)  # Slow down loop slightly

# def printGrpcError(e):
#     """
#     Print readable information about gRPC errors,
#     including:
#         - error details
#         - status code
#         - file & line number
#     """

#     print("gRPC Error:", e.details(), end=' ')
#     status_code = e.code()
#     print("(%s)" % status_code.name, end=' ')

#     traceback = sys.exc_info()[2]

#     print("[%s:%d]" %
#           (traceback.tb_frame.f_code.co_filename,
#            traceback.tb_lineno))

# async def main(p4info_file_path, bmv2_file_path):
#     """
#     Main controller function.

#     Responsibilities:
#       ✓ Load P4Info and JSON pipeline
#       ✓ Connect to all switches
#       ✓ Become master controller
#       ✓ Install P4 program on s1, s2, s3
#       ✓ Configure clone session
#       ✓ Build P4Info object maps, enums, metadata info
#       ✓ Start async tasks for:
#             - packet-in handling
#             - idle notifications
#             - processing queue
#     """

#     # Load P4Info
#     global_data['p4info_helper'] = \
#         p4runtime_lib.helper.P4InfoHelper(p4info_file_path)

#     p4info_helper = global_data['p4info_helper']

#     try:
#         # -------------------------
#         # 1. Connect to Switches
#         # -------------------------
#         s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
#             name='s1',
#             address='127.0.0.1:50051',   # P4Runtime port for s1
#             device_id=0,
#             proto_dump_file='logs/s1-p4runtime-requests.txt'
#         )

#         s2 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
#             name='s2',
#             address='127.0.0.1:50052',   # P4Runtime port for s2
#             device_id=1,
#             proto_dump_file='logs/s2-p4runtime-requests.txt'
#         )

#         s3 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
#             name='s3',
#             address='127.0.0.1:50053',   # P4Runtime port for s3
#             device_id=2,
#             proto_dump_file='logs/s3-p4runtime-requests.txt'
#         )

#         # -----------------------------------
#         # 2. Master Arbitration (required)
#         # -----------------------------------
#         s1.MasterArbitrationUpdate()
#         s2.MasterArbitrationUpdate()
#         s3.MasterArbitrationUpdate()

#         # -----------------------------------
#         # 3. Install P4 Pipeline on switches
#         # -----------------------------------
#         s1.SetForwardingPipelineConfig(
#             p4info=p4info_helper.p4info,
#             bmv2_json_file_path=bmv2_file_path
#         )
#         print("Installed P4 Program using SetForwardingPipelineConfig on s1")

#         s2.SetForwardingPipelineConfig(
#             p4info=p4info_helper.p4info,
#             bmv2_json_file_path=bmv2_file_path
#         )
#         print("Installed P4 Program using SetForwardingPipelineConfig on s2")

#         s3.SetForwardingPipelineConfig(
#             p4info=p4info_helper.p4info,
#             bmv2_json_file_path=bmv2_file_path
#         )
#         print("Installed P4 Program using SetForwardingPipelineConfig on s3")

#         # ---------------------------------------------------
#         # 4. Build P4 object maps, Packet-In metadata maps
#         # ---------------------------------------------------
#         global_data['p4info_obj_map'] = \
#             makeP4infoObjMap(p4info_helper.p4info)

#         global_data['cpm_packetin_id2data'] = \
#             controllerPacketMetadataDictKeyId(
#                 global_data['p4info_obj_map'],
#                 "packet_in"
#             )

#         global_data['punt_reason_name2int'], \
#         global_data['punt_reason_int2name'] = \
#             serializableEnumDict(p4info_helper.p4info, 'PuntReason_t')

#         global_data['controller_opcode_name2int'], \
#         global_data['controller_opcode_int2name'] = \
#             serializableEnumDict(p4info_helper.p4info, 'ControllerOpcode_t')

#         # ---------------------------------------------------
#         # 5. Configure clone session for Packet-In
#         # ---------------------------------------------------
#         try:
#             replicas = [{
#                 "egress_port": global_data['CPU_PORT'],
#                 "instance": 1
#             }]

#             writeCloneSession(s1, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)
#             writeCloneSession(s2, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)
#             writeCloneSession(s3, global_data['CPU_PORT_CLONE_SESSION_ID'], replicas)

#         except shp4rt.P4RuntimeWriteException as e:
#             print("Got exception trying to configure clone session %d."
#                   "  Assuming it was initialized already in an earlier run."
#                   % global_data['CPU_PORT_CLONE_SESSION_ID'])

#         # -----------------------------
#         # 6. Create async notification queue
#         # -----------------------------
#         notif_queue = asyncio.Queue()

#         # Packet-In handlers
#         pkt_s1 = asyncio.create_task(packetInHandler(notif_queue, s1))
#         pkt_s2 = asyncio.create_task(packetInHandler(notif_queue, s2))
#         pkt_s3 = asyncio.create_task(packetInHandler(notif_queue, s3))

#         # Idle notification handlers
#         idle_notif_s1 = asyncio.create_task(idleTimeHandler(notif_queue, s1))
#         idle_notif_s2 = asyncio.create_task(idleTimeHandler(notif_queue, s2))
#         idle_notif_s3 = asyncio.create_task(idleTimeHandler(notif_queue, s3))

#         # Notification processor
#         proc_notif = asyncio.create_task(processNotif(notif_queue))

#         # Run all tasks forever
#         await asyncio.gather(
#             pkt_s1, pkt_s2, pkt_s3,
#             idle_notif_s1, idle_notif_s2, idle_notif_s3,
#             proc_notif
#         )

#     except KeyboardInterrupt:
#         print("Shutting down.")

#     except grpc.RpcError as e:
#         # Print gRPC errors in friendly format
#         print(f"gRPC error occurred: {e}")
#         print(f"Status code: {e.code()}")
#         print(f"Details: {e.details()}")

#     # Close all P4Runtime connections safely
#     ShutdownAllSwitchConnections()

# if __name__ == '__main__':
#     parser = argparse.ArgumentParser(
#         description='P4Runtime Controller'
#     )

#     parser.add_argument('--p4info',
#                         help='p4info proto text format from p4c',
#                         type=str,
#                         action="store",
#                         required=False,
#                         default='./build/flowcache.p4.p4info.txtpb')

#     parser.add_argument('--bmv2-json',
#                         help='BMv2 JSON file from p4c',
#                         type=str,
#                         action="store",
#                         required=False,
#                         default='./build/flowcache.json')

#     args = parser.parse_args()

#     # Check P4Info exists
#     if not os.path.exists(args.p4info):
#         parser.print_help()
#         print("\np4info file not found: %s\nHave you run 'make'?"
#               % args.p4info)
#         parser.exit(1)

#     # Check BMv2 JSON exists
#     if not os.path.exists(args.bmv2_json):
#         parser.print_help()
#         print("\nBMv2 JSON file not found: %s\nHave you run 'make'?"
#               % args.bmv2_json)
#         parser.exit(1)

#     # Launch controller
#     asyncio.run(main(args.p4info, args.bmv2_json))
