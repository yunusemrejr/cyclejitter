/* Yunus Emre Vurgun & Fable 5.2 — MIT licence. */
#ifndef CYCLEJITTER_CORE_H
#define CYCLEJITTER_CORE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* A packet view is valid only during the callback. timestamp_seconds is NaN
 * for a Simple Packet Block, which has no timestamp. A nonzero callback
 * return stops parsing and is returned to the caller. On any nonzero return,
 * callers must discard any partial results from earlier callbacks. Timestamps
 * are double seconds and may lose sub-microsecond precision at epoch scale. */
/* original_length is the packet length before snaplen truncation. fcs_bytes is
 * -1 when unknown, otherwise the captured FCS length in bytes. */
typedef int (*cj_packet_fn)(void *context, uint32_t link_type, double timestamp_seconds, const uint8_t *packet, size_t length, size_t original_length, int fcs_bytes);
enum { CJ_OK = 0, CJ_BAD_INPUT = -1, CJ_TRUNCATED = -2, CJ_UNSUPPORTED = -3 };
int cj_read_capture(const uint8_t *data, size_t length, cj_packet_fn callback, void *context);
/* Counts timestamp-free packets seen before completion or callback failure. */
int cj_read_capture_count(const uint8_t *data, size_t length, cj_packet_fn callback, void *context, size_t *untimed_packets);
typedef struct { size_t untimed_packets, seen_not_analysed; } cj_capture_summary;
int cj_read_capture_summary(const uint8_t *data, size_t length, cj_packet_fn callback, void *context, cj_capture_summary *summary);
#ifdef __cplusplus
}
#endif
#endif
