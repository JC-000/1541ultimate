cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Build only what the benchmark needs: no WiFi, Bluetooth or network stack.
set(COMPONENTS main)
project(tls_crypto_bench)
