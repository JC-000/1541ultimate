// Host stand-in for software/network/network_config.h: only what sntp_time.cc reads
#ifndef NETWORK_CONFIG_STUB_H
#define NETWORK_CONFIG_STUB_H
#define CFG_NETWORK_NTP_EN   0x30
#define CFG_NETWORK_NTP_SRV1 0x31
#define CFG_NETWORK_NTP_SRV2 0x32
#define CFG_NETWORK_NTP_SRV3 0x33
struct StubCfg {
    int get_value(int id);
    const char *get_string(int id);
};
struct NetworkConfig {
    StubCfg *cfg;
    const char *get_posix_timezone(void);
};
extern NetworkConfig networkConfig;
#endif
