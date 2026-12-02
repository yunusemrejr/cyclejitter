/* Yunus Emre Vurgun & Fable 5.2 - MIT licence. */

/*
 * cyclejitter_dissect: find out which conversation a captured frame belongs to.
 *
 * In plain words
 * Some controllers and devices send the same message on a fixed rhythm, for
 * example every 2 milliseconds. A network capture holds millions of frames
 * from many devices mixed together. Before the rhythm can be measured, every
 * frame has to be sorted into its conversation: "the PROFINET frame 0x8000
 * from the PLC to the drive", "the Modbus poll from the SCADA server to unit 3".
 * This module reads one frame and returns that identity (the "flow key"). It
 * also returns the running counters some protocols carry. A counter goes up by
 * one each cycle, so a jump of two means one frame went missing.
 *
 * Use
 *   Inside the callback given to cj_read_capture, call cj_dissect_frame once
 *   for each packet. Keep the result, and treat two frames as one conversation
 *   when cj_flow_key_equal says they have the same key.
 *
 * Limits (what the code does NOT do)
 *   - Link types: Ethernet (1), Linux cooked v1 (113) and v2 (276) only. Any
 *     other link type returns CJ_UNSUPPORTED.
 *   - VLAN tags: up to two (802.1Q 0x8100, 802.1ad 0x88A8, legacy 0x9100).
 *     A third tag is not removed; the frame then gets the generic key.
 *   - IP: IPv4 only. IPv6 frames get the generic key.
 *   - IPv4 fragments are not reassembled. A fragment gets the generic key.
 *   - TCP is not reassembled. A Modbus request is read only when it starts at
 *     the beginning of a TCP segment, and only its first MBAP frame is read.
 *   - Linux cooked captures (SLL) do not store the destination MAC address.
 *     Their dst_mac is all zero, so PROFINET RT keys hold the source and the
 *     frame ID only.
 *   - A capture cut short by its snap length can hide the bytes a protocol
 *     needs. Those frames get the coarser key and fell_back = 1.
 *   - Nothing is allocated. The packet buffer is read only during the call.
 *
 * Protocol details (decided here, see docs/how-it-works.md for the method)
 *   - PROFINET RT (EtherType 0x8892): key = source MAC, destination MAC, frame
 *     ID. The cycle counter is the 16-bit value 4 bytes before the end of the
 *     frame (big-endian), in units of 31.25 microseconds. It wraps every 65536
 *     units, which is 2.048 seconds. Ethernet pads short frames to 60 bytes
 *     (64 with the FCS), so the counter is at the end only when the frame is
 *     longer. Frames of 64 bytes or less get cycle_counter_may_be_padded = 1.
 *   - EtherCAT (EtherType 0x88A4): key = source MAC. No counter is read.
 *   - GOOSE (EtherType 0x88B8): key = source MAC and APPID. The state number
 *     (stNum) and sequence number (sqNum) are read by walking the BER fields of
 *     the PDU in their fixed order. When that walk fails, has_goose_numbers
 *     stays 0 and the frame is still counted.
 *   - EtherNet/IP implicit I/O (UDP port 2222, either direction): the payload
 *     is a little-endian Common Packet Format. The Sequenced Address Item (type
 *     0x8002) gives the connection ID (key) and the encapsulation sequence
 *     number (counter). A UDP frame on port 2222 without that item gets the UDP
 *     key.
 *   - Modbus/TCP (TCP to port 502, from a port other than 502): requests only.
 *     Key = client IP, server IP, unit ID, function code, and start address
 *     for the function codes that carry one (1-6, 15, 16, 22, 23). Responses
 *     from port 502 get the generic key.
 *   - Any other UDP over IPv4: key = source and destination IP and ports.
 *   - Everything else (other EtherTypes, IPv4 TCP not on 502, ICMP, ARP,
 *     IPv6): key = source MAC, destination MAC and EtherType.
 */

#ifndef CYCLEJITTER_DISSECT_H
#define CYCLEJITTER_DISSECT_H

#include <stddef.h>
#include <stdint.h>

#include "cyclejitter_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Link types that cj_dissect_frame reads. The values are the pcap link-type
 * numbers stored in the capture file. */
enum {
    CJ_LINK_ETHERNET = 1,
    CJ_LINK_LINUX_SLL = 113,  /* Linux cooked capture, version 1: 16-byte header */
    CJ_LINK_LINUX_SLL2 = 276  /* Linux cooked capture, version 2: 20-byte header */
};

/* The protocol family a frame was read as. CJ_PROTO_GENERIC is the fallback,
 * and also the value for every frame whose protocol header could not be read. */
typedef enum {
    CJ_PROTO_GENERIC = 0,
    CJ_PROTO_PROFINET_RT,
    CJ_PROTO_ETHERCAT,
    CJ_PROTO_GOOSE,
    CJ_PROTO_ETHERNET_IP_IO,
    CJ_PROTO_MODBUS_TCP,
    CJ_PROTO_UDP
} cj_protocol;

/* The identity of a conversation. Two frames belong to the same flow when
 * cj_flow_key_equal returns 1. Every field the protocol does not use is zero,
 * so equality is a plain comparison of all fields. */
typedef struct {
    cj_protocol protocol;
    uint8_t src_mac[6];        /* sender; for Linux cooked captures, the address in the SLL header */
    uint8_t dst_mac[6];        /* receiver; zero for Linux cooked captures and for EtherCAT and GOOSE keys */
    uint16_t ethertype;        /* generic key only: EtherType after the VLAN tags */
    uint16_t frame_id;         /* PROFINET RT */
    uint16_t appid;            /* GOOSE */
    uint32_t src_ip;           /* IPv4 address as a host-order number: EtherNet/IP I/O, Modbus client, UDP */
    uint32_t dst_ip;           /* IPv4 address as a host-order number: EtherNet/IP I/O, Modbus server, UDP */
    uint16_t src_port;         /* UDP only */
    uint16_t dst_port;         /* UDP only */
    uint32_t connection_id;    /* EtherNet/IP I/O: connection ID from the Sequenced Address Item */
    uint8_t unit_id;           /* Modbus/TCP unit identifier from the MBAP header */
    uint8_t function_code;     /* Modbus/TCP function code */
    uint8_t has_start_address; /* 1 when the function code carries a start address */
    uint16_t start_address;    /* Modbus/TCP start address; zero when has_start_address is 0 */
} cj_flow_key;

/* One frame, read. The fields with has_ or may_ in their name say whether the
 * value is present at all: a counter that is not there is never guessed. */
typedef struct {
    double timestamp_seconds;  /* copied from the capture; NaN when the capture stores none */
    cj_flow_key key;
    /* 1 when the frame claimed a protocol (by EtherType or port) but its header
     * was cut short or inconsistent. The key is then the next coarser one: the
     * UDP 5-tuple for UDP, otherwise the generic key. */
    uint8_t fell_back;
    uint8_t seen_not_analysed; /* IPv6 or fragmented IPv4 */
    /* PROFINET RT cycle counter. One unit is 31.25 microseconds. */
    uint8_t has_cycle_counter;
    uint8_t cycle_counter_may_be_padded; /* 1 for frames of 64 bytes or less: check the counter against the timing */
    uint16_t cycle_counter;
    /* GOOSE state number (stNum) and sequence number (sqNum). The sequence number
     * restarts when the state number changes. */
    uint8_t has_goose_numbers;
    uint32_t st_num;
    uint32_t sq_num;
    /* EtherNet/IP I/O encapsulation sequence number, from the Sequenced Address Item. */
    uint8_t has_sequence;
    uint32_t sequence;
} cj_frame;

/* Reads one captured frame. packet and length are the bytes of the frame as
 * stored in the capture, including the link-layer header. timestamp_seconds
 * is copied into out unchanged.
 *
 * Returns:
 *   CJ_OK            out is filled. A frame of an unknown protocol still gets
 *                    its generic key, so the caller decides what to count.
 *   CJ_TRUNCATED     the link-layer header, or a VLAN tag, is cut short. out is zeroed.
 *   CJ_UNSUPPORTED   link_type is not one of the three listed above. out is zeroed.
 *   CJ_BAD_INPUT     packet or out is NULL.
 * Never reads outside packet[0 .. length-1]. */
int cj_dissect_frame(uint32_t link_type, const uint8_t *packet, size_t length, double timestamp_seconds, cj_frame *out);
/* fcs_bytes is -1 if unknown. Counters are withheld unless FCS and the
 * complete original frame length are known. */
int cj_dissect_frame_meta(uint32_t link_type, const uint8_t *packet, size_t length, size_t original_length, int fcs_bytes, double timestamp_seconds, cj_frame *out);

/* Returns 1 when a and b are the same flow, 0 when they differ or when either
 * pointer is NULL. */
int cj_flow_key_equal(const cj_flow_key *a, const cj_flow_key *b);

#ifdef __cplusplus
}
#endif

#endif
