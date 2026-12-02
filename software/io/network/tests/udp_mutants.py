#!/usr/bin/env python3
"""Mutants of SEND_TO, RECV_FROM and SET_PEER: each one must turn network_target_test's
udp-peer case RED: the test binary has to run and print at least one FAIL line. A mutant that
does not compile, or crashes or hangs before the summary line, is reported apart (BUILD OR CRASH)
and fails the run like a survivor.

For each mutant: copy network_target.cc to a scratch directory, apply the one patch, build
the test against that copy (the Makefile's network-target recipe, through NETWORK_TARGET_SRC)
and run only the udp-peer case, which has to fail. The unpatched copy is built and run the
same way first and must pass, so that a RED cannot come from a test that never passes. The
tree is not modified. Needs what `make network-target` needs (g++ on Linux).

    python3 udp_mutants.py            every mutant
    python3 udp_mutants.py M-2 M-7    the named ones
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "..", "network_target.cc")

# (name, what it breaks, old text, new text): network_target.cc's text with LF line ends.
MUTANTS = [
    ("M-1", "SEND_TO accepts any socket the target owns, a stream among them",
     "    if (!is_udp_handle(command) || (command->length < NET_SEND_TO_HEADER) ||",
     "    if (!owns_socket(command->message[2]) || (command->length < NET_SEND_TO_HEADER) ||"),
    ("M-2", "RECV_FROM swaps the source address and port",
     "    memcpy(&data_message.message[2], &newest_from.sin_addr.s_addr, 4);\n"
     "    data_message.message[6] = port & 0xFF;\n"
     "    data_message.message[7] = port >> 8;\n",
     "    memcpy(&data_message.message[4], &newest_from.sin_addr.s_addr, 4);\n"
     "    data_message.message[2] = port & 0xFF;\n"
     "    data_message.message[3] = port >> 8;\n"),
    ("M-3", "RECV_FROM's first block carries READ_SOCKET's 893 payload bytes, not 887",
     "    int first_block = NET_MAX_REPLY_BLOCK - header_length;\n",
     "    int first_block = NET_MAX_REPLY_BLOCK - 2;\n"),
    ("M-4", "SET_PEER 0/0 does not disconnect, so the remote filter stays",
     "    int ret = connect(socketnr, (struct sockaddr *)&addr, sizeof(addr));\n    if (ret < 0) {\n        int error",
     "    int ret = no_address ? 0 : connect(socketnr, (struct sockaddr *)&addr, sizeof(addr));\n    if (ret < 0) {\n        int error"),
    ("M-5", "SET_PEER to an address does not clear receive-only",
     "    set_receive_only(socketnr, no_address);\n",
     "    if (no_address) set_receive_only(socketnr, true);\n"),
    ("M-6", "an empty RECV_FROM answers with source bytes after FF FF",
     "        data_message.length = 2;\n        data_message.message[0] = 0xFF;\n",
     "        data_message.length = 8;\n        data_message.message[0] = 0xFF;\n"),
    ("M-7", "RECV_FROM takes a sixth byte and ignores it",
     "(command->length != 5) || (command->message[0] & CMD_IF_NO_REPLY)) {",
     "(command->length < 5) || (command->length > 6) || (command->message[0] & CMD_IF_NO_REPLY)) {"),
    ("M-8", "RECV_FROM waits the socket's 40 ms when nothing is queued",
     "lwip_recvmsg(socketnr, &msg, MSG_DONTWAIT);",
     "lwip_recvmsg(socketnr, &msg, 0);"),
    ("M-10", "the UDP commands reach a socket the firmware opened for itself",
     "return (command->length >= 3) && owns_socket(command->message[2]) && is_datagram_socket(command->message[2]);",
     "return (command->length >= 3) && is_datagram_socket(command->message[2]);"),
    ("M-11", "SEND_TO's port-0 check looks at the low byte only",
     "if (any || ((dest[4] | dest[5]) == 0)) {",
     "if (any || (dest[4] == 0)) {"),
    ("M-12", "SEND_TO refuses 255.255.255.255 again",
     "    if (any || ((dest[4] | dest[5]) == 0)) {",
     "    if (any || ((dest[0] & dest[1] & dest[2] & dest[3]) == 0xFF) || ((dest[4] | dest[5]) == 0)) {"),
    ("M-13", "SEND_TO's any-address check looks at the last octet only",
     "bool any = (dest[0] | dest[1] | dest[2] | dest[3]) == 0;",
     "bool any = dest[3] == 0;"),
    ("M-14", "a refused SET_PEER leaves the old peer connected",
     "        addr.sin_family = AF_UNSPEC;\n        connect(socketnr, (struct sockaddr *)&addr, sizeof(addr));\n        set_receive_only",
     "        set_receive_only"),
    ("M-15", "RECV_FROM accepts the no-reply bit, and so loses the datagram",
     "(command->length != 5) || (command->message[0] & CMD_IF_NO_REPLY)) {\n        *status = &c_status_invalid_params;\n        return;\n    }\n    uint8_t socketnr = command->message[2];\n    int length",
     "(command->length != 5)) {\n        *status = &c_status_invalid_params;\n        return;\n    }\n    uint8_t socketnr = command->message[2];\n    int length"),
    ("M-17", "SET_PEER 0/0 connects with AF_INET instead of AF_UNSPEC",
     "        // Disconnect. The socket then takes datagrams from any source on its\n"
     "        // local port, and can send only with SEND_TO.\n        addr.sin_family = AF_UNSPEC;\n",
     "        // Disconnect. The socket then takes datagrams from any source on its\n"
     "        // local port, and can send only with SEND_TO.\n"),
    ("M-18", "SEND_TO does not retry on ENOMEM",
     "if ((ret >= 0) || (errno != ENOMEM) ||",
     "if ((ret >= 0) || true ||"),
    ("M-19", "SEND_TO retries on ENOMEM for ever",
     "(errno != ENOMEM) || wait.cancelled() || (waited_ms >= NET_SEND_NOMEM_MS)) {\n            break;\n        }\n        vTaskDelay(1);\n        waited_ms += portTICK_PERIOD_MS;\n    }\n\n    *reply = &data_message;",
     "(errno != ENOMEM) || wait.cancelled()) {\n            break;\n        }\n        vTaskDelay(1);\n        waited_ms += portTICK_PERIOD_MS;\n    }\n\n    *reply = &data_message;"),
    ("M-20", "SEND_TO's retry does not stop at an abort",
     "(errno != ENOMEM) || wait.cancelled() || (waited_ms >= NET_SEND_NOMEM_MS)) {\n            break;\n        }\n        vTaskDelay(1);\n        waited_ms += portTICK_PERIOD_MS;\n    }\n\n    *reply = &data_message;",
     "(errno != ENOMEM) || (waited_ms >= NET_SEND_NOMEM_MS)) {\n            break;\n        }\n        vTaskDelay(1);\n        waited_ms += portTICK_PERIOD_MS;\n    }\n\n    *reply = &data_message;"),
    ("M-21", "RECV_FROM counts the whole datagram, not what was copied, when it is cut off",
     "    int copied = (newest_ret > length) ? length : newest_ret;\n    uint16_t port",
     "    int copied = newest_ret;\n    uint16_t port"),
    ("M-22", "a reply that spans blocks repeats its status on the first",
     "    *status = data_message.last_part ? read_status : &c_message_empty;\n    if (data_message.last_part) {\n        discard_read_reply();\n    }\n}\n\nvoid NetworkTarget :: discard_read_reply",
     "    *status = read_status;\n    if (data_message.last_part) {\n        discard_read_reply();\n    }\n}\n\nvoid NetworkTarget :: discard_read_reply"),
    ("N-1", "RECV_NEWEST reads one receive fewer than its bound",
     "int max_receives = newest ? NET_RECV_NEWEST_MAX : 1;",
     "int max_receives = newest ? NET_RECV_NEWEST_MAX - 1 : 1;"),
    ("N-2", "RECV_NEWEST reads one receive more than its bound",
     "int max_receives = newest ? NET_RECV_NEWEST_MAX : 1;",
     "int max_receives = newest ? NET_RECV_NEWEST_MAX + 1 : 1;"),
    ("N-3", "RECV_NEWEST counts one datagram too many as discarded",
     "data_message.message[8] = received - 1;", "data_message.message[8] = received;"),
    ("N-4", "RECV_NEWEST counts one datagram too few as discarded",
     "data_message.message[8] = received - 1;", "data_message.message[8] = received > 2 ? received - 2 : 0;"),
    ("N-5", "RECV_NEWEST returns the first datagram, not the last",
     "        newest_ret = ret;\n        newest_from = from;\n        newest_flags = msg.msg_flags;\n        received++;\n",
     "        if (received == 0) {\n            newest_ret = ret;\n            newest_from = from;\n            newest_flags = msg.msg_flags;\n        }\n        received++;\n"),
    ("N-6", "RECV_NEWEST has a header of 8 bytes, so the discarded byte is overwritten",
     "newest ? NET_RECV_NEWEST_HEADER : NET_RECV_FROM_HEADER, result",
     "NET_RECV_FROM_HEADER, result"),
    ("N-7", "RECV_NEWEST waits on an empty socket after the first datagram",
     "        ret = lwip_recvmsg(socketnr, &msg, MSG_DONTWAIT);\n        if (ret < 0) {",
     "        ret = lwip_recvmsg(socketnr, &msg, received ? 0 : MSG_DONTWAIT);\n        if (ret < 0) {"),
    ("N-8", "RECV_NEWEST takes the truncation flag of the last receive, which failed, not of the newest datagram",
     "        newest_flags = msg.msg_flags;\n", "        newest_flags = 0;\n"),
    ("N-9", "RECV_NEWEST does not check the handle",
     "void NetworkTarget :: recv_udp(Message *command, Message **reply, Message **status, bool newest)\n{\n    *reply = &c_message_empty;\n    // The handle, then the layout, then the no-reply bit: the reply is the\n    // datagram, so a command that drops it would lose one.\n    if (!is_udp_handle(command) ||",
     "void NetworkTarget :: recv_udp(Message *command, Message **reply, Message **status, bool newest)\n{\n    *reply = &c_message_empty;\n    // The handle, then the layout, then the no-reply bit: the reply is the\n    // datagram, so a command that drops it would lose one.\n    if ((newest ? command->length < 3 : !is_udp_handle(command)) ||"),
    ("N-10", "RECV_NEWEST's reply gives the source of the first datagram",
     "    memcpy(&data_message.message[2], &newest_from.sin_addr.s_addr, 4);\n    data_message.message[6] = port & 0xFF;",
     "    memcpy(&data_message.message[2], &newest_from.sin_addr.s_addr, 4);\n    if (newest && received > 1) data_message.message[2] ^= 1;\n    data_message.message[6] = port & 0xFF;"),
    ("N-11", "RECV_NEWEST answers NO DATA when the newest datagram is zero-length",
     "    if (received == 0) {\n        // No data is the header alone",
     "    if (received == 0 || newest_ret == 0) {\n        // No data is the header alone"),
    ("N-12", "RECV_NEWEST stops at a zero-length datagram",
     "        received++;\n    } while (received < max_receives);",
     "        received++;\n        if (ret == 0) break;\n    } while (received < max_receives);"),
    ("N-13", "RECV_NEWEST gives the address of the first datagram and the port of the last",
     "        newest_from = from;\n",
     "        static struct sockaddr_in first_from;\n        if (received == 0) first_from = from;\n        newest_from = from;\n        newest_from.sin_addr = first_from.sin_addr;\n"),
    ("N-14", "RECV_NEWEST drops the datagrams it read when a later receive fails with a real error",
     "        if (ret < 0) {\n            break;\n        }\n        newest_ret = ret;",
     "        if (ret < 0) {\n            if (errno != EWOULDBLOCK) received = 0;\n            break;\n        }\n        newest_ret = ret;"),
    ("M-16", "SET_PEER takes a half-zero peer (port with no address)",
     "    if (no_address != no_port) {\n",
     "    if (false) {\n"),
    ("M-9", "SEND_TO takes one byte more than 886 (the longest command the interface reports is 895)",
     "(command->length > NET_SEND_TO_HEADER + NET_SEND_TO_MAX)) {",
     "(command->length > NET_SEND_TO_HEADER + NET_SEND_TO_MAX + 1)) {"),
    ("M-23", "SET_PEER takes a command longer than 9 bytes",
     "is_udp_handle(command) || (command->length != 9)) {",
     "is_udp_handle(command) || (command->length < 9)) {"),
    ("M-24", "SET_PEER takes a command shorter than 9 bytes",
     "is_udp_handle(command) || (command->length != 9)) {",
     "is_udp_handle(command) || (command->length > 9)) {"),
    ("M-25", "RECV_FROM takes a length of 0",
     "if ((length < 1) || (length > NET_MAX_SOCKET_READ)) {",
     "if ((length < 0) || (length > NET_MAX_SOCKET_READ)) {"),
    ("M-26", "RECV_FROM takes a length of 1473",
     "if ((length < 1) || (length > NET_MAX_SOCKET_READ)) {",
     "if ((length < 1) || (length > NET_MAX_SOCKET_READ + 1)) {"),
    ("M-27", "SET_PEER's reply swaps the bytes of the local port",
     "    data_message.message[1] = local_port & 0xFF;\n    data_message.message[2] = local_port >> 8;\n",
     "    data_message.message[2] = local_port & 0xFF;\n    data_message.message[1] = local_port >> 8;\n"),
    ("M-28", "SET_PEER's reply gives local port 0",
     "        local_port = PP_NTOHS(name.sin_port);\n    }\n    *reply = &data_message;",
     "        local_port = 0;\n    }\n    *reply = &data_message;"),
]


def build_and_run(source_text, work):
    path = os.path.join(work, "network_target.cc")
    with open(path, "wb") as f:
        f.write(source_text.encode())
    # the tree's header and the mutant's source: a quoted include finds the header through -I..
    out = os.path.join(work, "out")
    r = subprocess.run(["make", "-C", HERE, "network-target", "OUTPUT_DIR=" + out, "NETWORK_TARGET_CASE=udp-peer", "NETWORK_TARGET_SAN=",
                        "NETWORK_TARGET_SRC=" + path],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout


def main():
    with open(SOURCE, "rb") as f:
        text = f.read().decode().replace("\r\n", "\n")
    wanted = sys.argv[1:]
    todo = [m for m in MUTANTS if not wanted or m[0] in wanted]
    bad = 0
    with tempfile.TemporaryDirectory() as work:
        code, out = build_and_run(text, work)
        if code != 0:
            print("the unpatched source does not pass:\n" + out[-2000:])
            return 2
        print("unpatched: GREEN")
        for name, what, old, new in todo:
            if text.count(old) != 1:
                print("%s: the text to patch occurs %d times: %s" % (name, text.count(old), what))
                bad += 1
                continue
            code, out = build_and_run(text.replace(old, new), work)
            fails = [l for l in out.splitlines() if l.startswith("FAIL")]
            # The test binary ran if it printed its summary; a compile error or a crash does not.
            ran = any(l.startswith("Network target:") for l in out.splitlines())
            if not ran:
                print("%s: BUILD OR CRASH (make exit %d, no summary line; last: %s)  %s" % (name, code, out.strip().splitlines()[-1][:100] if out.strip() else "", what))
                bad += 1
            elif code == 0 and not fails:
                print("%s: SURVIVED  %s" % (name, what))
                bad += 1
            elif not fails:
                print("%s: NOT A KILL (make exit %d, ran, no FAIL line)  %s" % (name, code, what))
                bad += 1
            else:
                print("%s: killed (%d FAIL lines; first: %s)  %s" % (name, len(fails), fails[0], what))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
