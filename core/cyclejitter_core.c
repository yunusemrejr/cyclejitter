/* Yunus Emre Vurgun & Fable 5.2 — MIT licence. */
#include "cyclejitter_core.h"
#include "cyclejitter_dissect.h"
#include <math.h>
#include <string.h>

static uint16_t u16(const uint8_t *p, int le) {
    return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)) :
                (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t u32(const uint8_t *p, int le) {
    if (le) return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static int classic(const uint8_t *p, size_t n, cj_packet_fn cb, void *ctx) {
    int le, nano, fcs; uint32_t link, snap, link_word; size_t off = 24;
    if (n < 24) return CJ_TRUNCATED;
    if (!memcmp(p, "\xd4\xc3\xb2\xa1", 4)) { le = 1; nano = 0; }
    else if (!memcmp(p, "\xa1\xb2\xc3\xd4", 4)) { le = 0; nano = 0; }
    else if (!memcmp(p, "\x4d\x3c\xb2\xa1", 4)) { le = 1; nano = 1; }
    else if (!memcmp(p, "\xa1\xb2\x3c\x4d", 4)) { le = 0; nano = 1; }
    else return CJ_BAD_INPUT;
    if (u16(p + 4, le) != 2 || u16(p + 6, le) != 4) return CJ_UNSUPPORTED;
    snap = u32(p + 16, le); link_word = u32(p + 20, le); link = link_word & 0xffffu;
    fcs = (link_word & 0x04000000u) ? (int)((link_word >> 28) * 2u) : -1;
    if (!snap) return CJ_BAD_INPUT;
    while (off < n) {
        uint32_t sec, sub, cap, orig; int r;
        if (n - off < 16) return CJ_TRUNCATED;
        sec = u32(p + off, le); sub = u32(p + off + 4, le);
        cap = u32(p + off + 8, le); orig = u32(p + off + 12, le); off += 16;
        if (sub >= (nano ? 1000000000u : 1000000u) || cap > orig || cap > snap) return CJ_BAD_INPUT;
        if ((size_t)cap > n - off) return CJ_TRUNCATED;
        r = cb(ctx, link, (double)sec + (double)sub / (nano ? 1e9 : 1e6), p + off, cap, orig, fcs);
        if (r) return r;
        off += cap;
    }
    return CJ_OK;
}

static int valid_options(const uint8_t *b, size_t pos, size_t end, int le) {
    while (pos < end) {
        uint16_t code, len; size_t padded;
        if (end - pos < 4) return 0;
        code = u16(b + pos, le); len = u16(b + pos + 2, le); pos += 4;
        padded = ((size_t)len + 3u) & ~(size_t)3u;
        if (padded > end - pos) return 0;
        if (code == 0) return len == 0 && pos == end;
        pos += padded;
    }
    return 1;
}

/* Interface metadata is bounded so hostile interface counts cannot allocate. */
#define CJ_MAX_INTERFACES 256u
typedef struct { uint32_t link, snap; double tick, offset; int fcs; } iface;
static int ng(const uint8_t *p, size_t n, cj_packet_fn cb, void *ctx) {
    iface interfaces[CJ_MAX_INTERFACES]; size_t count = 0, off = 0;
    uint64_t section_left = 0; int le = 0, section = 0, section_known = 0;
    while (off < n) {
        uint32_t type, size; const uint8_t *b = p + off; size_t remain = n - off;
        if (remain < 12) return CJ_TRUNCATED;
        if (!memcmp(b, "\x0a\x0d\x0d\x0a", 4)) {
            if (remain < 28) return CJ_TRUNCATED;
            if (section_known && section_left != 0) return CJ_BAD_INPUT;
            if (!memcmp(b + 8, "\x4d\x3c\x2b\x1a", 4)) le = 1;
            else if (!memcmp(b + 8, "\x1a\x2b\x3c\x4d", 4)) le = 0;
            else return CJ_BAD_INPUT;
            section = 1; count = 0;
        } else if (!section) return CJ_BAD_INPUT;
        type = u32(b, le); size = u32(b + 4, le);
        if (size < 12 || (size & 3u)) return CJ_BAD_INPUT;
        if ((size_t)size > remain) return CJ_TRUNCATED;
        if (u32(b + size - 4, le) != size) return CJ_BAD_INPUT;
        if (type != 0x0a0d0d0a && section_known) {
            if ((uint64_t)size > section_left) return CJ_BAD_INPUT;
            section_left -= size;
        }
        if (type == 0x0a0d0d0a) {
            uint64_t section_length;
            if (size < 28) return CJ_BAD_INPUT;
            section_length = le ? (uint64_t)u32(b + 16, le) | ((uint64_t)u32(b + 20, le) << 32)
                                : ((uint64_t)u32(b + 16, le) << 32) | u32(b + 20, le);
            section_known = section_length != UINT64_MAX;
            if (section_known && section_length > INT64_MAX) return CJ_BAD_INPUT;
            section_left = section_known ? section_length : 0;
            if (u16(b + 12, le) != 1) return CJ_UNSUPPORTED;
            if (!valid_options(b, 24, (size_t)size - 4, le)) return CJ_BAD_INPUT;
        } else if (type == 1) {
            size_t pos = 16; int have_resol = 0, have_offset = 0, have_fcs = 0; iface x;
            if (size < 20) return CJ_BAD_INPUT;
            if (count == CJ_MAX_INTERFACES) return CJ_UNSUPPORTED;
            x.link = u16(b + 8, le); x.snap = u32(b + 12, le); x.tick = 1e-6; x.offset = 0; x.fcs = -1;
            if (!valid_options(b, pos, (size_t)size - 4, le)) return CJ_BAD_INPUT;
            while (pos < (size_t)size - 4) {
                uint16_t code, len; size_t padded;
                if ((size_t)size - 4 - pos < 4) return CJ_BAD_INPUT;
                code = u16(b + pos, le); len = u16(b + pos + 2, le); pos += 4;
                padded = ((size_t)len + 3u) & ~(size_t)3u;
                if (padded > (size_t)size - 4 - pos) return CJ_BAD_INPUT;
                if (code == 0) { if (len != 0) return CJ_BAD_INPUT; break; }
                if (code == 9) {
                    unsigned v; if (len != 1 || have_resol) return CJ_BAD_INPUT; have_resol = 1; v = b[pos];
                    x.tick = pow((v & 128u) ? 2.0 : 10.0, -(double)(v & 127u));
                } else if (code == 13) {
                    if (len != 1 || have_fcs) return CJ_BAD_INPUT;
                    have_fcs = 1;
                    if (b[pos] % 8u == 0) x.fcs = (int)(b[pos] / 8u);
                } else if (code == 14) {
                    uint64_t bits; int64_t signed_offset;
                    if (len != 8 || have_offset) return CJ_BAD_INPUT;
                    have_offset = 1;
                    bits = le ? (uint64_t)u32(b + pos, le) | ((uint64_t)u32(b + pos + 4, le) << 32)
                              : ((uint64_t)u32(b + pos, le) << 32) | u32(b + pos + 4, le);
                    signed_offset = bits <= INT64_MAX ? (int64_t)bits : -1 - (int64_t)(~bits);
                    x.offset = (double)signed_offset;
                }
                pos += padded;
            }
            interfaces[count++] = x;
        } else if (type == 2) {
            return CJ_UNSUPPORTED;
        } else if (type == 6) {
            uint32_t id, cap, orig; uint64_t ts; size_t padded; int r;
            if (size < 32) return CJ_BAD_INPUT;
            id = u32(b + 8, le); cap = u32(b + 20, le); orig = u32(b + 24, le);
            if (id >= count || cap > orig || (interfaces[id].snap && cap > interfaces[id].snap)) return CJ_BAD_INPUT;
            padded = ((size_t)cap + 3u) & ~(size_t)3u;
            if (padded < cap || padded > (size_t)size - 32) return CJ_BAD_INPUT;
            if (!valid_options(b, 28 + padded, (size_t)size - 4, le)) return CJ_BAD_INPUT;
            ts = ((uint64_t)u32(b + 12, le) << 32) | u32(b + 16, le);
            r = cb(ctx, interfaces[id].link, interfaces[id].offset + (double)ts * interfaces[id].tick, b + 28, cap, orig, interfaces[id].fcs);
            if (r) return r;
        } else if (type == 3) {
            uint32_t orig, cap; size_t padded; int r;
            if (size < 16 || count == 0) return CJ_BAD_INPUT;
            orig = u32(b + 8, le); cap = orig;
            if (interfaces[0].snap && cap > interfaces[0].snap) cap = interfaces[0].snap;
            padded = ((size_t)cap + 3u) & ~(size_t)3u;
            if (padded < cap || padded != (size_t)size - 16) return CJ_BAD_INPUT;
            r = cb(ctx, interfaces[0].link, NAN, b + 12, cap, orig, interfaces[0].fcs);
            if (r) return r;
        }
        off += size;
    }
    if (section_known && section_left != 0) return CJ_TRUNCATED;
    return section ? CJ_OK : CJ_BAD_INPUT;
}
int cj_read_capture(const uint8_t *data, size_t length, cj_packet_fn callback, void *context) {
    if (!data || !callback) return CJ_BAD_INPUT;
    if (length < 4) return CJ_TRUNCATED;
    if (!memcmp(data, "\x0a\x0d\x0d\x0a", 4)) return ng(data, length, callback, context);
    return classic(data, length, callback, context);
}
typedef struct { cj_packet_fn callback; void *context; size_t count, not_analysed; } count_context;
static int count_packet(void *context, uint32_t link, double time, const uint8_t *packet, size_t length, size_t original_length, int fcs_bytes) {
    count_context *c = (count_context *)context;
    cj_frame frame;
    if (isnan(time)) ++c->count;
    if (cj_dissect_frame_meta(link, packet, length, original_length, fcs_bytes, time, &frame) == CJ_OK && frame.seen_not_analysed)
        ++c->not_analysed;
    return c->callback(c->context, link, time, packet, length, original_length, fcs_bytes);
}
int cj_read_capture_count(const uint8_t *data, size_t length, cj_packet_fn callback, void *context, size_t *untimed_packets) {
    count_context c; int status;
    if (!untimed_packets || !callback) return CJ_BAD_INPUT;
    c.callback = callback; c.context = context; c.count = 0; c.not_analysed = 0;
    status = cj_read_capture(data, length, count_packet, &c);
    *untimed_packets = c.count;
    return status;
}
int cj_read_capture_summary(const uint8_t *data, size_t length, cj_packet_fn callback, void *context, cj_capture_summary *summary) {
    count_context c; int status;
    if (!summary || !callback) return CJ_BAD_INPUT;
    c.callback = callback; c.context = context; c.count = 0; c.not_analysed = 0;
    status = cj_read_capture(data, length, count_packet, &c);
    summary->untimed_packets = c.count; summary->seen_not_analysed = c.not_analysed;
    return status;
}
