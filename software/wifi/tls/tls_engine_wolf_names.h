/* tls_engine_wolf_names.h: the names of tls_engine.h's functions for the wolfSSL engine in a program that links it
 * beside the Mbed TLS engine (TLS_SOFT=both). Included before tls_engine.h, by the engine (-include, tls_soft.mk) and
 * by the second copy of tls_local.cc that drives it. */
#ifndef TLS_ENGINE_WOLF_NAMES_H
#define TLS_ENGINE_WOLF_NAMES_H

#define tls_open          wolf_tls_open
#define tls_step          wolf_tls_step
#define tls_close         wolf_tls_close
#define tls_close_all     wolf_tls_close_all
#define tls_set_ca        wolf_tls_set_ca
#define tls_get_stats     wolf_tls_get_stats
#define tls_sessions_open wolf_tls_sessions_open

#endif
