/* Yunus Emre Vurgun & Fable 5.2 - MIT licence. */
#include "cyclejitter_dissect.h"

#include <string.h>

/* Wire constants. Prefixed so they cannot clash with platform headers. */
enum {
    DISS_ETH_HEADER = 14,
    DISS_SLL_HEADER = 16,
    DISS_SLL2_HEADER = 20,
    DISS_VLAN_TAG = 4,
    DISS_MAX_VLAN_TAGS = 2,
    DISS_MIN_FRAME_WITH_FCS = 64,
    DISS_PN_MIN_WITH_TRAILER = 6,  /* frame ID (2) + cycle counter and status bytes (4) */
    DISS_GOOSE_HEADER = 8,         /* APPID, Length, Reserved 1, Reserved 2 */
    DISS_IPV4_MIN_HEADER = 20,
    DISS_TCP_MIN_HEADER = 20,
    DISS_UDP_HEADER = 8,
    DISS_CPF_HEADER = 2,           /* UDP I/O begins with the item count */
    DISS_MBAP_HEADER = 6,
    DISS_MODBUS_PORT = 502,
    DISS_ENIP_IO_PORT = 2222,
    DISS_ENIP_SEQUENCED_ADDRESS = 0x8002,
    DISS_IP_PROTO_TCP = 6,
    DISS_IP_PROTO_UDP = 17,
    DISS_ETHERTYPE_IPV4 = 0x0800,
    DISS_ETHERTYPE_VLAN = 0x8100,
    DISS_ETHERTYPE_QINQ = 0x88A8,
    DISS_ETHERTYPE_VLAN_LEGACY = 0x9100,
    DISS_ETHERTYPE_PROFINET = 0x8892,
    DISS_ETHERTYPE_ETHERCAT = 0x88A4,
    DISS_ETHERTYPE_GOOSE = 0x88B8
};

/* The network byte order of PROFINET, GOOSE, Modbus and IP is big-endian.
 * The EtherNet/IP encapsulation is little-endian. */
static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((unsigned)p[1] << 8));
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* The frame after its link header, with the parts the dissectors need. */
typedef struct {
    const uint8_t *payload;  /* first byte after the link header; VLAN tags are removed from here */
    size_t length;
    size_t frame_length;     /* length of the Ethernet frame this stands for, used by the padding rule */
    uint16_t ethertype;
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
} cj_l2;

static void set_payload(cj_l2 *l2, const uint8_t *p, size_t n, size_t header) {
    l2->payload = p + header;
    l2->length = n - header;
    /* A Linux cooked capture has no Ethernet header; the 14 bytes it would have
     * are counted so the padding rule sees the frame size it would have had. */
    l2->frame_length = DISS_ETH_HEADER + (n - header);
}

static int read_link(uint32_t link_type, const uint8_t *p, size_t n, cj_l2 *l2) {
    memset(l2, 0, sizeof *l2);
    switch (link_type) {
    case CJ_LINK_ETHERNET:
        if (n < DISS_ETH_HEADER) return CJ_TRUNCATED;
        memcpy(l2->dst_mac, p, 6);
        memcpy(l2->src_mac, p + 6, 6);
        l2->ethertype = be16(p + 12);
        set_payload(l2, p, n, DISS_ETH_HEADER);
        return CJ_OK;
    case CJ_LINK_LINUX_SLL:
        /* v1: packet type (2), ARPHRD (2), address length (2), address (8), protocol (2). */
        if (n < DISS_SLL_HEADER) return CJ_TRUNCATED;
        if (be16(p + 4) == 6) memcpy(l2->src_mac, p + 6, 6);
        l2->ethertype = be16(p + 14);
        set_payload(l2, p, n, DISS_SLL_HEADER);
        return CJ_OK;
    case CJ_LINK_LINUX_SLL2:
        /* v2: protocol (2), reserved (2), interface index (4), ARPHRD (2),
         * packet type (1), address length (1), address (8). */
        if (n < DISS_SLL2_HEADER) return CJ_TRUNCATED;
        if (p[11] == 6) memcpy(l2->src_mac, p + 12, 6);
        l2->ethertype = be16(p);
        set_payload(l2, p, n, DISS_SLL2_HEADER);
        return CJ_OK;
    default:
        return CJ_UNSUPPORTED;
    }
}

static int is_vlan_tpid(uint16_t ethertype) {
    return ethertype == DISS_ETHERTYPE_VLAN || ethertype == DISS_ETHERTYPE_QINQ ||
           ethertype == DISS_ETHERTYPE_VLAN_LEGACY;
}

/* Removes up to DISS_MAX_VLAN_TAGS tags. Each tag is 4 bytes: TCI (2), then the
 * EtherType that follows. */
static int strip_vlans(cj_l2 *l2) {
    unsigned tags = 0;
    while (tags < DISS_MAX_VLAN_TAGS && is_vlan_tpid(l2->ethertype)) {
        if (l2->length < DISS_VLAN_TAG) return CJ_TRUNCATED;
        l2->ethertype = be16(l2->payload + 2);
        l2->payload += DISS_VLAN_TAG;
        l2->length -= DISS_VLAN_TAG;
        tags++;
    }
    return CJ_OK;
}

static void copy_macs(cj_flow_key *key, const cj_l2 *l2) {
    memcpy(key->src_mac, l2->src_mac, 6);
    memcpy(key->dst_mac, l2->dst_mac, 6);
}

/* Reads one BER tag and length. GOOSE uses one-byte tags. Returns 0 when the
 * header or the value does not fit in n bytes. */
static int ber_tlv(const uint8_t *p, size_t n, uint8_t *tag, size_t *len, size_t *header) {
    if (n < 2) return 0;
    *tag = p[0];
    if (p[1] < 0x80) {
        *len = p[1];
        *header = 2;
    } else if (p[1] == 0x81) {
        if (n < 3) return 0;
        *len = p[2];
        *header = 3;
    } else if (p[1] == 0x82) {
        if (n < 4) return 0;
        *len = ((size_t)p[2] << 8) | p[3];
        *header = 4;
    } else {
        return 0;
    }
    return *len <= n - *header;
}

/* A BER INTEGER that holds an unsigned 32-bit number. Accepts 1 to 4 bytes, or
 * 5 bytes with a leading zero for values above 0x7fffffff. */
static int ber_uint(const uint8_t *p, size_t len, uint32_t *value) {
    uint32_t v = 0;
    size_t i;
    if (len == 5) {
        if (p[0] != 0) return 0;
        p++;
        len = 4;
    }
    if (len == 0 || len > 4) return 0;
    for (i = 0; i < len; i++) v = (v << 8) | p[i];
    *value = v;
    return 1;
}

/* Walks the GOOSE PDU (tag 0x61) and its fields gocbRef 0x80, timeAllowedToLive
 * 0x81, datSet 0x82, goID 0x83, t 0x84, stNum 0x85, sqNum 0x86 in increasing tag
 * order. The optional fields may be absent. Returns 1 when stNum and sqNum are read. */
static int goose_numbers(const uint8_t *p, size_t n, uint32_t *st, uint32_t *sq) {
    uint8_t tag;
    size_t len, header, pos = 0;
    int previous = 0x7f, have_st = 0;

    if (!ber_tlv(p, n, &tag, &len, &header) || tag != 0x61) return 0;
    p += header;
    n = len;
    for (;;) {
        if (!ber_tlv(p + pos, n - pos, &tag, &len, &header)) return 0;
        if (tag <= previous || tag < 0x80 || tag > 0x86) return 0;
        previous = tag;
        if (tag == 0x85) {
            if (!ber_uint(p + pos + header, len, st)) return 0;
            have_st = 1;
        } else if (tag == 0x86) {
            return have_st && ber_uint(p + pos + header, len, sq);
        }
        pos += header + len;
    }
}

static void dissect_profinet(const cj_l2 *l2, cj_frame *out) {
    const uint8_t *p = l2->payload;
    size_t n = l2->length;

    if (n < 2) {
        out->fell_back = 1;
        return;
    }
    memset(&out->key, 0, sizeof out->key);
    out->key.protocol = CJ_PROTO_PROFINET_RT;
    copy_macs(&out->key, l2);
    out->key.frame_id = be16(p);
    if (n >= DISS_PN_MIN_WITH_TRAILER) {
        out->has_cycle_counter = 1;
        out->cycle_counter = be16(p + n - 4);
        out->cycle_counter_may_be_padded = l2->frame_length <= DISS_MIN_FRAME_WITH_FCS ? 1 : 0;
    }
}

static void dissect_ethercat(const cj_l2 *l2, cj_frame *out) {
    memset(&out->key, 0, sizeof out->key);
    out->key.protocol = CJ_PROTO_ETHERCAT;
    memcpy(out->key.src_mac, l2->src_mac, 6);
}

static void dissect_goose(const cj_l2 *l2, cj_frame *out) {
    const uint8_t *p = l2->payload;
    size_t n = l2->length;
    uint32_t st = 0, sq = 0;

    if (n < DISS_GOOSE_HEADER) {
        out->fell_back = 1;
        return;
    }
    memset(&out->key, 0, sizeof out->key);
    out->key.protocol = CJ_PROTO_GOOSE;
    memcpy(out->key.src_mac, l2->src_mac, 6);
    out->key.appid = be16(p);
    if (goose_numbers(p + DISS_GOOSE_HEADER, n - DISS_GOOSE_HEADER, &st, &sq)) {
        out->has_goose_numbers = 1;
        out->st_num = st;
        out->sq_num = sq;
    }
}

/* EtherNet/IP implicit I/O. Returns 1 when the Sequenced Address Item is found
 * and the key is set. Returns 0 otherwise, and sets fell_back when the
 * encapsulation is cut short or its item lengths do not fit. */
static int dissect_enip(cj_frame *out, uint32_t src, uint32_t dst, const uint8_t *p, size_t n) {
    uint16_t count, i;
    size_t pos = DISS_CPF_HEADER;

    if (n < DISS_CPF_HEADER) {
        out->fell_back = 1;
        return 0;
    }
    count = le16(p);
    for (i = 0; i < count; i++) {
        uint16_t type, length;
        if (n - pos < 4) {
            out->fell_back = 1;
            return 0;
        }
        type = le16(p + pos);
        length = le16(p + pos + 2);
        pos += 4;
        if (length > n - pos) {
            out->fell_back = 1;
            return 0;
        }
        if (type == DISS_ENIP_SEQUENCED_ADDRESS) {
            if (length < 8) {
                out->fell_back = 1;
                return 0;
            }
            memset(&out->key, 0, sizeof out->key);
            out->key.protocol = CJ_PROTO_ETHERNET_IP_IO;
            out->key.src_ip = src;
            out->key.dst_ip = dst;
            out->key.connection_id = le32(p + pos);
            out->has_sequence = 1;
            out->sequence = le32(p + pos + 4);
            return 1;
        }
        pos += length;
    }
    return 0;
}

/* Only the function codes listed here carry a start address first in their data. */
static int carries_start_address(uint8_t fc) {
    switch (fc) {
    case 1: case 2: case 3: case 4: case 5: case 6:
    case 15: case 16: case 22: case 23:
        return 1;
    default:
        return 0;
    }
}

static void dissect_modbus(cj_frame *out, uint32_t src, uint32_t dst, const uint8_t *p, size_t n) {
    uint16_t length;
    uint8_t fc;
    int has_start;

    if (n < DISS_MBAP_HEADER + 2) {
        out->fell_back = 1;
        return;
    }
    /* MBAP: transaction (2), protocol ID (2, must be 0), length (2), unit (1), function (1).
     * The length counts unit and function and data, and must fit in this segment. */
    length = be16(p + 4);
    if (be16(p + 2) != 0 || length < 2 || length > n - DISS_MBAP_HEADER) {
        out->fell_back = 1;
        return;
    }
    fc = p[7];
    has_start = carries_start_address(fc);
    if (has_start && length < 4) {
        out->fell_back = 1;
        return;
    }
    memset(&out->key, 0, sizeof out->key);
    out->key.protocol = CJ_PROTO_MODBUS_TCP;
    out->key.src_ip = src;
    out->key.dst_ip = dst;
    out->key.unit_id = p[6];
    out->key.function_code = fc;
    if (has_start) {
        out->key.has_start_address = 1;
        out->key.start_address = be16(p + 8);
    }
}

static void dissect_tcp(cj_frame *out, uint32_t src, uint32_t dst, const uint8_t *p, size_t n) {
    uint16_t sport, dport;
    size_t header;

    if (n < DISS_TCP_MIN_HEADER) {
        out->fell_back = 1;
        return;
    }
    sport = be16(p);
    dport = be16(p + 2);
    if (dport != DISS_MODBUS_PORT || sport == DISS_MODBUS_PORT) return; /* not a request: generic */
    header = (size_t)(p[12] >> 4) * 4;
    if (header < DISS_TCP_MIN_HEADER || header > n) {
        out->fell_back = 1;
        return;
    }
    if (header == n) return; /* no payload, such as a handshake or a bare ACK */
    dissect_modbus(out, src, dst, p + header, n - header);
}

static void dissect_udp(cj_frame *out, uint32_t src, uint32_t dst, const uint8_t *p, size_t n) {
    uint16_t sport, dport;
    size_t udp_len;

    if (n < DISS_UDP_HEADER) {
        out->fell_back = 1;
        return;
    }
    sport = be16(p);
    dport = be16(p + 2);
    udp_len = be16(p + 4);
    if (udp_len < DISS_UDP_HEADER) {
        out->fell_back = 1;
    } else {
        if (udp_len > n) udp_len = n; /* the capture stopped early */
        if ((sport == DISS_ENIP_IO_PORT || dport == DISS_ENIP_IO_PORT) &&
            dissect_enip(out, src, dst, p + DISS_UDP_HEADER, udp_len - DISS_UDP_HEADER)) {
            return;
        }
    }
    memset(&out->key, 0, sizeof out->key);
    out->key.protocol = CJ_PROTO_UDP;
    out->key.src_ip = src;
    out->key.dst_ip = dst;
    out->key.src_port = sport;
    out->key.dst_port = dport;
}

static void dissect_ipv4(cj_frame *out, const uint8_t *p, size_t n) {
    size_t header, total, payload_len;
    uint32_t src, dst;

    if (n < DISS_IPV4_MIN_HEADER || (p[0] >> 4) != 4) {
        out->fell_back = 1;
        return;
    }
    header = (size_t)(p[0] & 0x0f) * 4;
    total = be16(p + 2);
    if (total > n) total = n; /* the capture stopped early */
    if (header < DISS_IPV4_MIN_HEADER || total < header) {
        out->fell_back = 1;
        return;
    }
    /* A fragment is not reassembled, so it keeps the generic key. */
    if (be16(p + 6) & 0x3fff) { out->seen_not_analysed = 1; return; }
    src = be32(p + 12);
    dst = be32(p + 16);
    payload_len = total - header;
    if (p[9] == DISS_IP_PROTO_UDP) {
        dissect_udp(out, src, dst, p + header, payload_len);
    } else if (p[9] == DISS_IP_PROTO_TCP) {
        dissect_tcp(out, src, dst, p + header, payload_len);
    }
}

int cj_dissect_frame_meta(uint32_t link_type, const uint8_t *packet, size_t length, size_t original_length, int fcs_bytes, double timestamp_seconds, cj_frame *out) {
    cj_l2 l2;
    int rc;

    if (!packet || !out || length > original_length || fcs_bytes < -1) return CJ_BAD_INPUT;
    memset(out, 0, sizeof *out);

    rc = read_link(link_type, packet, length, &l2);
    if (rc != CJ_OK) return rc;
    rc = strip_vlans(&l2);
    if (rc != CJ_OK) return rc;

    out->timestamp_seconds = timestamp_seconds;
    out->key.protocol = CJ_PROTO_GENERIC;
    out->key.ethertype = l2.ethertype;
    copy_macs(&out->key, &l2);

    switch (l2.ethertype) {
    case DISS_ETHERTYPE_PROFINET:
        if (length == original_length && fcs_bytes >= 0 && (size_t)fcs_bytes <= l2.length) {
            l2.length -= (size_t)fcs_bytes;
            dissect_profinet(&l2, out);
        } else {
            size_t saved = l2.length;
            if (l2.length > 2) l2.length = 2;
            dissect_profinet(&l2, out);
            l2.length = saved;
        }
        break;
    case DISS_ETHERTYPE_ETHERCAT:
        dissect_ethercat(&l2, out);
        break;
    case DISS_ETHERTYPE_GOOSE:
        dissect_goose(&l2, out);
        break;
    case DISS_ETHERTYPE_IPV4:
        dissect_ipv4(out, l2.payload, l2.length);
        break;
    case 0x86dd:
        out->seen_not_analysed = 1;
        break;
    default:
        break;
    }
    return CJ_OK;
}

int cj_dissect_frame(uint32_t link_type, const uint8_t *packet, size_t length, double timestamp_seconds, cj_frame *out) {
    return cj_dissect_frame_meta(link_type, packet, length, length, -1, timestamp_seconds, out);
}

int cj_flow_key_equal(const cj_flow_key *a, const cj_flow_key *b) {
    if (!a || !b) return 0;
    return a->protocol == b->protocol &&
           memcmp(a->src_mac, b->src_mac, 6) == 0 &&
           memcmp(a->dst_mac, b->dst_mac, 6) == 0 &&
           a->ethertype == b->ethertype &&
           a->frame_id == b->frame_id &&
           a->appid == b->appid &&
           a->src_ip == b->src_ip &&
           a->dst_ip == b->dst_ip &&
           a->src_port == b->src_port &&
           a->dst_port == b->dst_port &&
           a->connection_id == b->connection_id &&
           a->unit_id == b->unit_id &&
           a->function_code == b->function_code &&
           a->has_start_address == b->has_start_address &&
           a->start_address == b->start_address;
}
