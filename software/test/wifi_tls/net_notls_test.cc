/* Host test of what every product without TLS answers to the TLS commands ($21-$25): the commands exist, TLS is not
 * available. Built by target/pc/linux/wifitls (`make notls`) with the flags of a target whose NET_TLS is 0 (U64=1 with
 * and without NIOS, and no U64 at all, as the U2 family builds it), against the real network_target.cc and
 * network_target_tls.cc. Run: make -C target/pc/linux/wifitls test */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include "net_world.h"
#define class struct // execute() and track_socket() are private
#include "network_target.h"
#undef class
#include "check.h"

int failures;
int checks;

void check(bool condition, const char *what, ...)
{
    char line[400];
    va_list ap;
    va_start(ap, what);
    vsnprintf(line, sizeof(line), what, ap);
    va_end(ap);
    checks++;
    if (!condition) {
        failures++;
        printf("  FAIL  %s\n", line);
    } else {
        printf("  ok    %s\n", line);
    }
}

extern NetworkTarget net;

struct Res {
    bytes data;
    std::string status;
};

static Res run(const bytes &command)
{
    static uint8_t buf[1024];
    memcpy(buf, command.data(), command.size());
    Message m = { (int)command.size(), true, buf };
    Message *reply, *status;
    if (net.is_quick(&m)) {
        net.parse_command(&m, &reply, &status);
    } else {
        static NetJob job;
        memset(&job, 0, sizeof(job));
        job.in_use = true;
        job.opened = -1;
        net.job = &job;
        net.cancel = &job.cancel;
        net.opened_socket = -1;
        net.execute(&m, &reply, &status);
        net.cancel = NULL;
        net.job = NULL;
    }
    Res r;
    r.data.assign(reply->message, reply->message + reply->length);
    r.status.assign((const char *)status->message, status->length);
    return r;
}

static bytes B(std::initializer_list<int> v)
{
    bytes b;
    for (int x : v) {
        b.push_back((uint8_t)x);
    }
    return b;
}

static bytes with_host(bytes head, const char *host)
{
    head.insert(head.end(), host, host + strlen(host));
    return head;
}

int main(void)
{
    static_assert(NET_TLS == 0, "this test is for targets without TLS");
    Res r;
    printf("OPEN_TLS ($21) without TLS: layout first, then 90\n");
    r = run(with_host(B({3, 0x21, 0xBB, 0x01, 0, 0}), "example.com"));
    check(r.data.empty() && r.status == "90,TLS NOT AVAILABLE", "a valid open: 90 (got '%s')", r.status.c_str());
    r = run(with_host(B({3, 0x21, 0xBB, 0x01, 3, 0}), "example.com"));
    check(r.status == "90,TLS NOT AVAILABLE", "trust above 2 still 90 (got '%s')", r.status.c_str());
    r = run(B({3, 0x21, 0xBB, 0x01, 0}));
    check(r.status == "81,INVALID PARAMS", "too short: 81 (got '%s')", r.status.c_str());
    r = run(B({3, 0x21, 0xBB, 0x01, 0, 0}));
    check(r.status == "81,INVALID PARAMS", "no host: 81 (got '%s')", r.status.c_str());
    r = run(with_host(B({3, 0x21, 0xBB, 0x01, 2, 0}), "short"));
    check(r.status == "81,INVALID PARAMS", "PIN without its 32 bytes: 81 (got '%s')", r.status.c_str());

    printf("TLS_TRUST_CA ($22)\n");
    r = run(B({3, 0x22, 0, 0, 0, 0}));
    check(r.data.empty() && r.status == "90,TLS NOT AVAILABLE", "the clear: 90 (got '%s')", r.status.c_str());
    r = run(B({3, 0x22, 0, 0, 4, 0, 1, 2, 3, 4}));
    check(r.status == "90,TLS NOT AVAILABLE", "a chunk: 90 (got '%s')", r.status.c_str());
    r = run(B({3, 0x22, 0, 0, 4}));
    check(r.status == "81,INVALID PARAMS", "below 6 bytes: 81 (got '%s')", r.status.c_str());

    printf("TLS_INFO ($23)\n");
    r = run(B({3, 0x23, 0xFF}));
    check(r.status == "00,OK" && r.data.size() == 16, "$FF: 16 bytes, OK (got %zu, '%s')", r.data.size(), r.status.c_str());
    if (r.data.size() == 16) {
        check(r.data[0] == 1 && r.data[3] == 0x07 && r.data[5] == 0x03, "$FF: interface 1, trust modes 07, versions 03");
        check(r.data[4] == 0 && r.data[6] == 0 && r.data[7] == 0 && r.data[8] == 0, "$FF: ready byte 0, no module version");
    }
    r = run(B({3, 0x23, 5}));
    check(r.status == "81,INVALID PARAMS", "a handle: 81 (got '%s')", r.status.c_str());
    r = run(B({3, 0x23, 0xFF, 0}));
    check(r.status == "81,INVALID PARAMS", "$FF with a byte too many: 81 (got '%s')", r.status.c_str());

    printf("START_TLS ($24)\n");
    r = run(B({3, 0x24, 9, 0, 0}));
    check(r.status == "81,INVALID PARAMS", "an unowned handle: 81 (got '%s')", r.status.c_str());
    r = run(B({3, 0x24}));
    check(r.status == "81,INVALID PARAMS", "no handle: 81 (got '%s')", r.status.c_str());
    net.track_socket(9);
    r = run(B({3, 0x24, 9, 0, 0}));
    check(r.status == "90,TLS NOT AVAILABLE", "an owned handle: 90 (got '%s')", r.status.c_str());

    printf("TLS_RELEASE ($25)\n");
    r = run(B({3, 0x25}));
    check(r.status == "00,OK" && r.data.size() == 1 && r.data[0] == 0, "answers one byte, 0 (got %zu, '%s')", r.data.size(), r.status.c_str());
    r = run(B({3, 0x25, 0}));
    check(r.status == "81,INVALID PARAMS", "a byte too many: 81 (got '%s')", r.status.c_str());

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
