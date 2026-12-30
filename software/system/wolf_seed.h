/*
 * wolf_seed.h: the one generator that wolfSSL's seeds come from (wolf_seed.c).
 * wolf_glue_seed() itself is declared in wolfssl/user_settings.h.
 */
#ifndef WOLF_SEED_H
#define WOLF_SEED_H

#ifdef __cplusplus
extern "C" {
#endif

// Seeds it, with the large first batches, unless it is up already. 0, or an error: then there is none. A request for a
// seed does this itself when it has not been done; a firmware calls it at start-up
int wolf_seed_start(void);
// Frees it, before wolfSSL_Cleanup()
void wolf_seed_stop(void);

#ifdef __cplusplus
}
#endif

#endif
