// Host stand-in for network/network_config.h: the one setting the TLS back end policy reads.
#ifndef NETWORK_CONFIG_H
#define NETWORK_CONFIG_H

#define CFG_NETWORK_TLS_BACKEND 0x27

struct FakeConfigStore {
    int tls_backend;
    int get_value(int id) { return (id == CFG_NETWORK_TLS_BACKEND) ? tls_backend : 0; }
};
struct FakeNetworkConfig {
    FakeConfigStore *cfg;
};
extern FakeNetworkConfig networkConfig;

#endif /* NETWORK_CONFIG_H */
