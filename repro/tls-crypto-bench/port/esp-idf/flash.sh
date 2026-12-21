#!/bin/sh
# Flash one built variant with esptool (run on the host, not in Docker).
#   BENCH_PORT=<serial port> ./flash.sh <build dir> [--erase]
# <build dir> is build/esp-idf/<variant>. --erase wipes the whole flash first.
# The port is never guessed: check which board is behind it before flashing.
set -eu
dir=${1:?usage: BENCH_PORT=<port> flash.sh <build dir> [--erase]}
port=${BENCH_PORT:?set BENCH_PORT to the serial port of the board}
chip=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['extra_esptool_args']['chip'])" "$dir/flasher_args.json")
if [ "${2:-}" = "--erase" ]; then
    esptool --chip "$chip" --port "$port" erase-flash
fi
set -- $(python3 - "$dir" <<'PY'
import json, sys
d = sys.argv[1]
a = json.load(open(d + "/flasher_args.json"))
s = a["flash_settings"]
out = ["--flash-mode", s["flash_mode"], "--flash-size", s["flash_size"], "--flash-freq", s["flash_freq"]]
for off, f in a["flash_files"].items():
    out += [off, d + "/" + f]
print(" ".join(out))
PY
)
exec esptool --chip "$chip" --port "$port" write-flash "$@"
