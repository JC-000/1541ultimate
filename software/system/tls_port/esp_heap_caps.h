/* One heap (calloc and free), and no low-water mark per burst of sessions. */
#ifndef TLS_PORT_ESP_HEAP_CAPS_H
#define TLS_PORT_ESP_HEAP_CAPS_H
#define MALLOC_CAP_INTERNAL 1
#define MALLOC_CAP_8BIT 2
static inline void heap_caps_monitor_local_minimum_free_size_start(void) {}
static inline void heap_caps_monitor_local_minimum_free_size_stop(void) {}
#endif
