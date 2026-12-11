// The NET_TLS gate of network_target.h for one target. Compiled (not run) by `make gate` in
// target/pc/linux/wifitls with the target's flags; EXPECT_NET_TLS is 1 for the U64-II (the Elite II and
// the C64 Ultimate), 0 for the other targets: they build no wifi_tls.cc.
#include "network_target.h"

#ifndef EXPECT_NET_TLS
#error "EXPECT_NET_TLS is not set"
#endif
static_assert(NET_TLS == EXPECT_NET_TLS, "NET_TLS is not what this target needs");
