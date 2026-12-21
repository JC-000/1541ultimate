#!/bin/sh
# Evidence that a built variant has no WiFi or Bluetooth code in it:
#   ./check_no_radio.sh <build dir>
# Looks at the linker map (which archive members were linked in), the final
# component list and the sdkconfig. Prints the findings and exits 1 if any
# radio-related library or the radio config is present.
set -eu
dir=${1:?usage: check_no_radio.sh <build dir>}
map=$dir/tls_crypto_bench.map
bad=0
echo "linked archives (component libraries):"
grep -oE 'esp-idf/[a-z_0-9]+/lib[a-z_0-9]+\.a' "$map" | sort -u | sed 's|.*/||' | tr '\n' ' '
echo
if grep -qE '(libesp_wifi|libnet80211|libpp\.a|libcore\.a|libmesh|libwpa|libbt|libnimble|libble|libesp_phy|libphy|libcoexist|libesp_coex|libesp_netif|liblwip|libnvs_flash|libesp_event)' "$map"; then
    echo "FOUND radio/network libraries in the link map:"
    grep -oE '(libesp_wifi|libnet80211|libpp\.a|libcore\.a|libmesh|libwpa|libbt|libnimble|libble|libesp_phy|libphy|libcoexist|libesp_coex|libesp_netif|liblwip|libnvs_flash|libesp_event)[a-z_0-9.]*' "$map" | sort -u
    bad=1
else
    echo "none of: esp_wifi net80211 pp core(wifi) wpa bt nimble ble esp_phy phy coexist esp_netif lwip nvs_flash esp_event"
fi
echo "sdkconfig:"
grep -E '^CONFIG_(ESP_WIFI_ENABLED|BT_ENABLED|ESP_PHY_ENABLED)' "$dir/sdkconfig" || echo "  (no CONFIG_ESP_WIFI_ENABLED / CONFIG_BT_ENABLED / CONFIG_ESP_PHY_ENABLED set to y)"
grep -E '^CONFIG_(ESP_WIFI_ENABLED|BT_ENABLED)=y' "$dir/sdkconfig" && bad=1
exit $bad
