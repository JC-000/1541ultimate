// The UCI network target (target 3) on its worker task, against real loopback sockets.
// The test plays the UCI Server task: it runs each command as the server does, including
// the reply to a deferred one, and an abort or a C64 reset as the server calls them.
//
// RED before the worker: a WRITE to a peer that stops reading blocks the caller, which
// on the device is the UCI Server task, so a C64 reset waits with it.
#include "network_target.h"
#include "socket_slices.h"
#include "wifi_random.h"
#if NET_RANDOM_TRNG
#include "trng.h"
#include "trng_hash.h"
#include "trng_mbedtls.h"
#endif

#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <initializer_list>
#include <string>
#include <vector>

CommandTarget *command_targets[CMD_IF_MAX_TARGET + 1];
Message c_message_no_target      = {  9, true, (uint8_t *)"NO TARGET" };
Message c_status_ok              = {  5, true, (uint8_t *)"00,OK" };
Message c_status_unknown_command = { 18, true, (uint8_t *)"21,UNKNOWN COMMAND" };
Message c_message_empty          = {  0, true, (uint8_t *)"" };
extern "C" void outbyte(int c) { putchar(c); }

static int checks = 0, failures = 0;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL " __VA_ARGS__); printf("\n"); } } while (0)

// --- the UCI Server's side of command_defer ----------------------------------------------
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static bool deferred = false;
static uint32_t last_ticket = 0;
static bool reported[100000];

uint32_t command_defer(void) { deferred = true; return ++last_ticket; }

void command_deferred_done(uint32_t ticket)
{
    pthread_mutex_lock(&lock);
    reported[ticket % 100000] = true;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
}

// A name lookup that waits while the test holds it, for "held.dns"; others resolve as usual.
extern "C" int __real_gethostbyname_r(const char *, struct hostent *, char *, size_t, struct hostent **, int *);
static pthread_mutex_t dns_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dns_changed = PTHREAD_COND_INITIALIZER;
static bool dns_held = false, dns_waiting = false;

extern "C" int __wrap_gethostbyname_r(const char *name, struct hostent *ret, char *buf, size_t len,
                                      struct hostent **result, int *err)
{
    if (!strcmp(name, "held.dns")) {
        pthread_mutex_lock(&dns_lock);
        dns_waiting = true;
        while (dns_held) {
            pthread_cond_wait(&dns_changed, &dns_lock);
        }
        dns_waiting = false;
        pthread_mutex_unlock(&dns_lock);
        name = "127.0.0.1";
    }
    return __real_gethostbyname_r(name, ret, buf, len, result, err);
}

#ifndef NET_SEND_NOMEM_MS
#define NET_SEND_NOMEM_MS 1000 // a target from before the ENOMEM retry (for the RED run)
#endif

// A link with no free buffer, as a WiFi send reports it now that it does not wait: the next nomem_sends
// send() calls fail with ENOMEM; nomem_forever makes them all fail.
extern "C" ssize_t __real_send(int, const void *, size_t, int);
static volatile int nomem_sends = 0;
static volatile bool nomem_forever = false;
static volatile int nomem_refused = 0;   // send() calls refused so far

static volatile int partial_state = 0;   // 1: the next send takes half, then every send fails
extern "C" int __real_close(int);
static volatile int close_sndtimeo_us = -1;   // SO_SNDTIMEO of the last socket closed

extern "C" int __wrap_close(int fd)
{
    struct timeval tv;
    socklen_t l = sizeof(tv);
    if (getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &l) == 0) {
        close_sndtimeo_us = tv.tv_sec * 1000000 + tv.tv_usec;
    }
    return __real_close(fd);
}

extern "C" ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    if (partial_state == 1) {
        partial_state = 2;
        return __real_send(fd, data, len / 2, flags);
    }
    if (partial_state == 2) {
        errno = ECONNRESET;
        return -1;
    }
    if (nomem_forever || nomem_sends > 0) {
        nomem_refused++;
        if (nomem_sends > 0) nomem_sends--;
        errno = ENOMEM;
        return -1;
    }
    return __real_send(fd, data, len, flags);
}

// sendto, recvmsg and connect, which SEND_TO, RECV_FROM and SET_PEER use. They pass through, unless the test asks:
// sendto can fail with ENOMEM as a WiFi send does; recvmsg can report the whole datagram's length as lwIP's does
// (Linux reports what was copied, unless asked for MSG_TRUNC); connect can fail, and the family of the last one is kept.
extern "C" ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
extern "C" ssize_t __real_recvmsg(int, struct msghdr *, int);
extern "C" int __real_connect(int, const struct sockaddr *, socklen_t);
static volatile int sendto_nomem = 0;          // the next sendto() calls fail with ENOMEM
static volatile bool sendto_nomem_forever = false;
static volatile int sendto_refused = 0;        // sendto() calls refused so far
static volatile bool recvmsg_full_length = false;
static volatile int connect_fails_with = 0;    // errno of the next connect() to an AF_INET address, 0: none
static volatile int last_connect_family = -1;
static volatile int last_recvmsg_flags = 0;    // the flags of the last recvmsg() call

extern "C" ssize_t __wrap_sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *to, socklen_t tolen)
{
    if (sendto_nomem_forever || sendto_nomem > 0) {
        sendto_refused++;
        if (sendto_nomem > 0) sendto_nomem--;
        errno = ENOMEM;
        return -1;
    }
    return __real_sendto(fd, data, len, flags, to, tolen);
}

extern "C" ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    last_recvmsg_flags = flags;
    return __real_recvmsg(fd, msg, recvmsg_full_length ? (flags | MSG_TRUNC) : flags);
}

extern "C" int __wrap_connect(int fd, const struct sockaddr *to, socklen_t len)
{
    last_connect_family = to->sa_family;
    if (connect_fails_with && to->sa_family == AF_INET) {
        errno = connect_fails_with;
        connect_fails_with = 0;
        return -1;
    }
    return __real_connect(fd, to, len);
}

static void hold_dns(bool hold)
{
    pthread_mutex_lock(&dns_lock);
    dns_held = hold;
    pthread_cond_broadcast(&dns_changed);
    pthread_mutex_unlock(&dns_lock);
}

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool wait_done(uint32_t ticket, int ms)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += ms / 1000;
    deadline.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&lock);
    while (!reported[ticket % 100000] && pthread_cond_timedwait(&changed, &lock, &deadline) == 0) { }
    bool done = reported[ticket % 100000];
    pthread_mutex_unlock(&lock);
    return done;
}

// Through the base class, as the UCI Server calls it (and as an older target still compiles).
static CommandTarget *target(void) { return command_targets[3]; }

// A command as the server runs it: parse_command, then, for a deferred one, the reply
// once the worker reports it. Returns false when the reply did not come in time.
static bool run(const uint8_t *bytes, int length, Message **reply, Message **status, int ms = 5000)
{
    static uint8_t buffer[CMD_MAX_COMMAND_LEN + 1];
    memcpy(buffer, bytes, length);
    Message command = { length, true, buffer };
    deferred = false;
    target()->parse_command(&command, reply, status);
    if (!deferred) {
        return true;
    }
    if (!wait_done(last_ticket, ms)) {
        return false;
    }
    target()->deferred_reply(reply, status);
    return true;
}

static bool status_is(Message *status, const char *text)
{
    return status->length == (int)strlen(text) && !memcmp(status->message, text, status->length);
}

// --- loopback peers -------------------------------------------------------------------
struct Peer {
    int listener, client;
    uint16_t port;
    bool reads;              // false: take the connection and never read
    volatile long eof_ms;    // when a reading peer saw the end of the stream
    pthread_t thread;
};

static void *peer_run(void *a)
{
    Peer *p = (Peer *)a;
    p->client = accept(p->listener, NULL, NULL);
    if (p->reads) {
        char b[4096];
        while (p->client >= 0 && recv(p->client, b, sizeof(b), 0) > 0) { }
        p->eof_ms = now_ms();
    }
    return NULL;
}

static void peer_start(Peer *p, int type, bool reads)
{
    memset(p, 0, sizeof(*p));
    p->reads = reads;
    p->client = -1;
    p->listener = ::socket(AF_INET, type, 0);
    int small = 4096;
    setsockopt(p->listener, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    struct sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    bind(p->listener, (struct sockaddr *)&a, len);
    getsockname(p->listener, (struct sockaddr *)&a, &len);
    p->port = ntohs(a.sin_port);
    if (type == SOCK_STREAM) {
        listen(p->listener, 1);
        pthread_create(&p->thread, NULL, peer_run, p);
    }
}

static void peer_stop(Peer *p)
{
    if (p->client >= 0) {
        shutdown(p->client, SHUT_RDWR);
    }
    if (p->thread) {
        pthread_join(p->thread, NULL);
    }
    if (p->client >= 0) {
        close(p->client);
    }
    close(p->listener);
}

static int open_command(uint8_t *cmd, uint8_t which, uint16_t port)
{
    cmd[0] = 3; cmd[1] = which; cmd[2] = port & 0xFF; cmd[3] = port >> 8;
    strcpy((char *)cmd + 4, "127.0.0.1");
    return 4 + 9;
}

static int open_socket_to(uint8_t which, uint16_t port)
{
    uint8_t cmd[32];
    Message *reply, *status;
    int length = open_command(cmd, which, port);
    if (!run(cmd, length, &reply, &status) || !status_is(status, "00,OK") || reply->length != 1) {
        return -1;
    }
    return reply->message[0];
}

// --- the cases --------------------------------------------------------------------------

// The replies of the commands, byte for byte, as before the worker.
static void test_replies(void)
{
    Message *reply, *status;
    const uint8_t identify[] = { 3, 0x01 };
    CHECK(run(identify, 2, &reply, &status), "identify: no reply");
    CHECK(reply->length == 34 && !memcmp(reply->message, "ULTIMATE-II NETWORK INTERFACE V1.0", 34), "identify reply");
    const uint8_t ip[] = { 3, 0x05, 0 };
    CHECK(run(ip, 3, &reply, &status) && reply->length == 12 && reply->message[0] == 10, "get ip address");

    // A UDP peer, which does not answer; the target's socket sends to it and reads what
    // the peer sends back on its own socket.
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    CHECK(s >= 0, "open udp");
    uint8_t write[3 + 800] = { 3, 0x11, (uint8_t)s };
    memset(write + 3, 'w', 800);
    CHECK(run(write, sizeof(write), &reply, &status) && status_is(status, "00,OK") &&
          reply->length == 2 && reply->message[0] == (800 & 0xFF) && reply->message[1] == (800 >> 8), "write udp");
    char got[1500];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    int n = recvfrom(peer.listener, got, sizeof(got), 0, (struct sockaddr *)&from, &fl);
    CHECK(n == 800, "the peer got %d bytes", n);
    // a datagram of 1472 bytes, which takes two reply blocks
    char datagram[1472];
    for (int i = 0; i < 1472; i++) datagram[i] = (char)i;
    sendto(peer.listener, datagram, sizeof(datagram), 0, (struct sockaddr *)&from, fl);
    usleep(20000);
    const uint8_t read[] = { 3, 0x10, (uint8_t)s, 1472 & 0xFF, 1472 >> 8 };
    CHECK(run(read, 5, &reply, &status), "read: no reply");
    CHECK(reply->length == 895 && !reply->last_part && reply->message[0] == (1472 & 0xFF) &&
          reply->message[1] == (1472 >> 8) && !memcmp(reply->message + 2, datagram, 893), "first read block");
    CHECK(status->length == 0, "no status before the last block");
    target()->get_more_data(&reply, &status);
    CHECK(reply->length == 1472 - 893 && reply->last_part && !memcmp(reply->message, datagram + 893, 1472 - 893),
          "second read block");
    CHECK(status_is(status, "00,OK"), "read status");
    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    CHECK(run(close_cmd, 3, &reply, &status) && status_is(status, "00,OK"), "close");
    CHECK(run(close_cmd, 3, &reply, &status) && status_is(status, "12,ERROR ON CLOSE: 9"), "close twice");
    peer_stop(&peer);
}

struct Blocked {
    uint8_t cmd[3 + 880];
    Message *reply, *status;
    volatile bool returned;
};

static void *parse_in_thread(void *a)
{
    Blocked *b = (Blocked *)a;
    Message command = { (int)sizeof(b->cmd), true, b->cmd };
    deferred = false;
    target()->parse_command(&command, &b->reply, &b->status);
    b->returned = true;
    return NULL;
}

// WRITEs to a peer that stops reading until one stalls. Returns false when the stalled
// one blocked the caller (the UCI Server task) instead of waiting on the worker.
static bool stall_a_write(Peer *peer, int s, Blocked *b, pthread_t *thread)
{
    b->cmd[0] = 3; b->cmd[1] = 0x11; b->cmd[2] = (uint8_t)s;
    memset(b->cmd + 3, 'x', 880);
    for (int i = 0; i < 20000; i++) {
        b->returned = false;
        pthread_create(thread, NULL, parse_in_thread, b);
        long start = now_ms();
        while (!b->returned && now_ms() - start < 1000) {
            usleep(1000);
        }
        if (!b->returned) {
            return false;   // the caller is stuck in send()
        }
        pthread_join(*thread, NULL);
        if (deferred && !wait_done(last_ticket, 1000)) {
            return true;    // the worker waits on the peer; the caller does not
        }
        if (deferred) {
            target()->deferred_reply(&b->reply, &b->status);
        }
    }
    (void)peer;
    return false;
}

static void stalled_write(const char *label, bool reset)
{
    Peer peer;
    peer_start(&peer, SOCK_STREAM, false);
    int s = open_socket_to(0x07, peer.port);
    CHECK(s >= 0, "%s: open tcp", label);
    Blocked b;
    pthread_t thread;
    bool on_worker = stall_a_write(&peer, s, &b, &thread);
    CHECK(on_worker, "%s: a stalled WRITE blocks the UCI Server task", label);
    if (!on_worker) {
        peer_stop(&peer);      // the send fails, the caller comes back
        pthread_join(thread, NULL);
        target()->c64_reset();
        return;
    }
    uint32_t stalled = last_ticket;
    long start = now_ms();
    if (reset) {
        target()->c64_reset();
    }
    target()->abort(0);
    long took = now_ms() - start;
    // The call only raises the cancel flag. A call that waited for the worker would take a
    // send slice (SOCKET_SLICE_MS), which this limit is below.
    CHECK(took < SOCKET_SLICE_MS / 2, "%s: abort/reset took %ld ms, a send slice is %d", label, took, SOCKET_SLICE_MS);

    Message *reply, *status;
    // A socket command, which runs on the worker after the aborted WRITE (IDENTIFY would not).
    const uint8_t close_other[] = { 3, 0x09, 200 };
    bool answered = run(close_other, 3, &reply, &status, 2000) && status_is(status, "12,ERROR ON CLOSE: 9");
    took = now_ms() - start;
    CHECK(answered && took < 600, "%s: the next command answered after %ld ms", label, took);
    printf("info %s: next command after %ld ms\n", label, took);
    CHECK(!reported[stalled % 100000], "%s: the aborted WRITE reported a result", label);
    if (reset) {
        // The socket of the program before the reset is gone from the table.
        uint8_t write[] = { 3, 0x11, (uint8_t)s, 'x' };
        CHECK(run(write, sizeof(write), &reply, &status) && status_is(status, "12,SEND ERROR: 9"),
              "%s: the old socket survived the reset", label);
    }
    peer_stop(&peer);
    target()->c64_reset();
    run(close_other, 3, &reply, &status);
}

// A C64 reset closes the target's sockets, on the worker: the peer sees the end.
static void test_reset_closes(void)
{
    Peer peer;
    peer_start(&peer, SOCK_STREAM, true);
    int s = open_socket_to(0x07, peer.port);
    CHECK(s >= 0, "reset closes: open tcp");
    usleep(50000);
    close_sndtimeo_us = -1;
    long start = now_ms();
    target()->c64_reset();
    while (!peer.eof_ms && now_ms() - start < 2000) {
        usleep(1000);
    }
    long took = peer.eof_ms ? peer.eof_ms - start : -1;
    CHECK(took >= 0 && took < 500, "reset closes: the peer saw the end after %ld ms (-1: not in 2 s)", took);
    // The program is gone: its socket keeps the send slice as the close timeout, so that a
    // close that finds no buffer does not hold the worker for lwIP's 20 s.
    CHECK(close_sndtimeo_us == SOCKET_SLICE_MS * 1000, "reset closes: SO_SNDTIMEO was %d us when the socket was closed",
          close_sndtimeo_us);
    peer_stop(&peer);
}

// "a READ of 769-1023 bytes can hang the Ultimate" (a game's notes, from fw 3.15). The
// gateware's response queue holds 896 bytes, and a block of exactly 896 never ends: the
// pointer stops on the last byte while DATA_AV stays set, so a client that reads until
// DATA_AV clears never stops. Every requested length must give blocks of at most 895 and
// hand over exactly the datagram, with the count in front.
static void test_read_lengths(void)
{
    static const int lengths[] = { 512, 768, 769, 893, 894, 895, 896, 1023, 1024, 1472 };
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    CHECK(s >= 0, "read lengths: open udp");
    Message *reply, *status;
    uint8_t hello[] = { 3, 0x11, (uint8_t)s, 'h' };
    run(hello, sizeof(hello), &reply, &status);
    char got[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    recvfrom(peer.listener, got, sizeof(got), 0, (struct sockaddr *)&from, &fl);
    for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        int length = lengths[i];
        static uint8_t datagram[1472];
        for (int j = 0; j < length; j++) datagram[j] = (uint8_t)(j * 7 + length);
        sendto(peer.listener, datagram, length, 0, (struct sockaddr *)&from, fl);
        usleep(20000);
        uint8_t read[] = { 3, 0x10, (uint8_t)s, (uint8_t)length, (uint8_t)(length >> 8) };
        CHECK(run(read, sizeof(read), &reply, &status), "read %d: no reply", length);
        static uint8_t all[2 + 1472 + 900];
        int total = 0, blocks = 0, biggest = 0;
        while (true) {
            blocks++;
            if (reply->length > biggest) biggest = reply->length;
            if (total + reply->length <= (int)sizeof(all)) {
                memcpy(all + total, reply->message, reply->length);
            }
            total += reply->length;
            if (reply->last_part || blocks > 4) {
                break;
            }
            target()->get_more_data(&reply, &status);
        }
        CHECK(biggest <= 895, "read %d: a block of %d bytes, which never ends on the C64", length, biggest);
        CHECK(blocks <= 2, "read %d: %d blocks", length, blocks);
        CHECK(status_is(status, "00,OK"), "read %d: status %.*s", length, status->length, status->message);
        CHECK(total == length + 2 && all[0] == (length & 0xFF) && all[1] == (length >> 8) &&
              !memcmp(all + 2, datagram, length), "read %d: got %d bytes", length, total);
    }
    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    run(close_cmd, 3, &reply, &status);
    peer_stop(&peer);
}

// Socket-free commands are answered on the UCI side at once, not behind a worker that is
// held in a name lookup of an aborted OPEN (up to 14 s on the device).
static void test_quick_behind_lookup(void)
{
    hold_dns(true);
    uint8_t open[32] = { 3, 0x07, 9, 0 };
    strcpy((char *)open + 4, "held.dns");
    Message command = { 12, true, open };
    Message *reply, *status;
    deferred = false;
    target()->parse_command(&command, &reply, &status);
    CHECK(deferred, "quick: the OPEN was not deferred");
    for (int i = 0; i < 200 && !dns_waiting; i++) usleep(10000);
    target()->abort(0);
    long start = now_ms();
    const uint8_t identify[] = { 3, 0x01 };
    deferred = false;
    bool answered = run(identify, 2, &reply, &status, 100);
    CHECK(answered && !deferred && reply->length == 34, "quick: IDENTIFY waited behind the lookup");
    const uint8_t ip[] = { 3, 0x05, 0 };
    answered = run(ip, 3, &reply, &status, 100);
    CHECK(answered && reply->length == 12 && reply->message[0] == 10, "quick: GET_IPADDR waited behind the lookup");
    long took = now_ms() - start;
    CHECK(took < 1000, "quick: socket-free commands took %ld ms", took);
    hold_dns(false);
    const uint8_t close_cmd[] = { 3, 0x09, 200 };
    run(close_cmd, 3, &reply, &status);   // a socket command after the lookup: the worker is free again
}

// An OPEN that finished just before the abort made a socket the C64 never learnt of. It
// must be closed at once, not at the next C64 reset.
static void test_open_at_abort(void)
{
    Peer peer;
    peer_start(&peer, SOCK_STREAM, true);
    uint8_t cmd[32];
    int length = open_command(cmd, 0x07, peer.port);
    Message command = { length, true, cmd };
    Message *reply, *status;
    deferred = false;
    target()->parse_command(&command, &reply, &status);
    CHECK(deferred && wait_done(last_ticket, 2000), "open at abort: the OPEN did not finish");
    close_sndtimeo_us = -1;
    long start = now_ms();
    target()->abort(0);                   // before its reply went out
    while (!peer.eof_ms && now_ms() - start < 2000) usleep(1000);
    long took = peer.eof_ms ? peer.eof_ms - start : -1;
    CHECK(took >= 0 && took < 500, "open at abort: the socket closed after %ld ms (-1: not in 2 s)", took);
    CHECK(close_sndtimeo_us == SOCKET_SLICE_MS * 1000, "open at abort: SO_SNDTIMEO was %d us when the socket was closed",
          close_sndtimeo_us);
    peer_stop(&peer);
}

// How long a READ of a datagram that is already waiting takes through the worker, on this
// host (the device differs: one queue post and one task switch each way).
static void test_read_hop(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    Message *reply, *status;
    uint8_t hello[] = { 3, 0x11, (uint8_t)s, 'h' };
    run(hello, sizeof(hello), &reply, &status);
    char got[16];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    recvfrom(peer.listener, got, sizeof(got), 0, (struct sockaddr *)&from, &fl);
    const int n = 200;
    long total_us = 0, worst_us = 0;
    for (int i = 0; i < n; i++) {
        sendto(peer.listener, "0123456789abcdef", 16, 0, (struct sockaddr *)&from, fl);
        usleep(2000);
        const uint8_t read[] = { 3, 0x10, (uint8_t)s, 16, 0 };
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        run(read, sizeof(read), &reply, &status);
        clock_gettime(CLOCK_MONOTONIC, &b);
        long us = (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
        total_us += us;
        if (us > worst_us) worst_us = us;
        CHECK(reply->length == 18, "read hop: read %d got %d bytes", i, reply->length);
    }
    printf("info read hop on this host: mean %ld us, worst %ld us over %d READs\n", total_us / n, worst_us, n);
    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    run(close_cmd, 3, &reply, &status);
    peer_stop(&peer);
}

// A READ that finds nothing answers at once with no data, and answers the same way again
// and again. Data that arrives after such a reply is returned by the next READ, whole and
// once: the empty READs neither lose it nor leave a copy behind. UDP and TCP.
static void test_read_after_empty(void)
{
    for (int stream = 0; stream < 2; stream++) {
        const char *kind = stream ? "tcp" : "udp";
        Peer peer;
        peer_start(&peer, stream ? SOCK_STREAM : SOCK_DGRAM, false);
        int s = open_socket_to(stream ? 0x07 : 0x08, peer.port);
        CHECK(s >= 0, "read after empty %s: open", kind);
        Message *reply, *status;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        if (stream) {
            for (int i = 0; i < 200 && peer.client < 0; i++) usleep(10000);
            CHECK(peer.client >= 0, "read after empty %s: the peer never accepted", kind);
        } else {
            uint8_t hello[] = { 3, 0x11, (uint8_t)s, 'h' };
            run(hello, sizeof(hello), &reply, &status);
            char got[16];
            recvfrom(peer.listener, got, sizeof(got), 0, (struct sockaddr *)&from, &fl);
        }
        const uint8_t read[] = { 3, 0x10, (uint8_t)s, 16, 0 };
        // Nothing queued: three READs, each at once, each with length $FFFF and NO DATA.
        for (int i = 0; i < 3; i++) {
            long start = now_ms();
            bool answered = run(read, sizeof(read), &reply, &status, 2000);
            long took = now_ms() - start;
            CHECK(answered && took < 30, "read after empty %s: empty READ %d took %ld ms (not answered: %d)",
                  kind, i, took, !answered);
            if (!answered) {
                // A worker stuck in a blocking receive cannot take the commands that follow,
                // so the suite ends here rather than at its time limit.
                printf("Network target: %d checks, %d failures\n", checks, failures);
                fflush(stdout);
                _exit(1);
            }
            CHECK(reply->length == 2 && reply->message[0] == 0xFF && reply->message[1] == 0xFF,
                  "read after empty %s: empty READ %d reply length %d", kind, i, reply->length);
            CHECK(status->length > 12 && !memcmp(status->message, "02,NO DATA: ", 12),
                  "read after empty %s: empty READ %d status %.*s", kind, i, status->length, status->message);
        }
        // Data arrives after those replies.
        const char payload[] = "late-arrival-0123456789";
        const int n = 16;
        if (stream) {
            send(peer.client, payload, n, 0);
        } else {
            sendto(peer.listener, payload, n, 0, (struct sockaddr *)&from, fl);
        }
        usleep(20000);
        bool answered = run(read, sizeof(read), &reply, &status, 2000);
        CHECK(answered && reply->length == n + 2 && reply->message[0] == n && reply->message[1] == 0 &&
              !memcmp(reply->message + 2, payload, n) && status_is(status, "00,OK"),
              "read after empty %s: the READ after the data got %d bytes, status %.*s", kind,
              answered ? reply->length : -1, answered ? status->length : 0, answered ? (const char *)status->message : "");
        // And once: the same READ again finds nothing.
        answered = run(read, sizeof(read), &reply, &status, 2000);
        CHECK(answered && reply->length == 2 && reply->message[0] == 0xFF && reply->message[1] == 0xFF &&
              status->length > 12 && !memcmp(status->message, "02,NO DATA: ", 12),
              "read after empty %s: the data came back a second time (reply length %d)", kind,
              answered ? reply->length : -1);
        const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
        run(close_cmd, 3, &reply, &status);
        peer_stop(&peer);
    }
}

// A WRITE that meets a link with no free buffer keeps trying, a tick at a time, as
// the blocking send it was; after NET_SEND_NOMEM_MS without progress it reports the error;
// an abort stops it within a tick. It runs on the worker, so the UCI side never waits.
static void test_write_nomem(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    CHECK(s >= 0, "nomem: open udp");
    Message *reply, *status;
    uint8_t write[3 + 100] = { 3, 0x11, (uint8_t)s };
    memset(write + 3, 'n', 100);

    nomem_sends = 30;                    // ~30 ticks without a buffer
    long start = now_ms();
    bool answered = run(write, sizeof(write), &reply, &status);
    long took = now_ms() - start;
    CHECK(answered && status_is(status, "00,OK") && reply->length == 2 && reply->message[0] == 100,
          "nomem: a short shortage failed the WRITE (%.*s)", status->length, status->message);
    char got[200];
    int n = recv(peer.listener, got, sizeof(got), MSG_DONTWAIT);
    CHECK(n == 100, "nomem: the peer got %d bytes", n);
    CHECK(recv(peer.listener, got, sizeof(got), MSG_DONTWAIT) < 0, "nomem: the datagram went twice");
    printf("info nomem: a 30-tick shortage took %ld ms\n", took);

    nomem_forever = true;                // a shortage that does not end
    nomem_refused = 0;
    start = now_ms();
    answered = run(write, sizeof(write), &reply, &status, 10000);
    took = now_ms() - start;
    nomem_forever = false;
    CHECK(answered && status_is(status, "12,SEND ERROR: 12"), "nomem: a lasting shortage gave %.*s",
          status->length, status->message);
    // The limit counts ticks, one try per tick, so it is checked by the tries; a loaded
    // host oversleeps each tick, so the time only has a floor and a loose ceiling.
    int ticks = NET_SEND_NOMEM_MS / portTICK_PERIOD_MS;
    CHECK(nomem_refused >= ticks && nomem_refused <= ticks + 2,
          "nomem: %d tries before giving up, the limit is %d ticks", nomem_refused, ticks);
    CHECK(took >= NET_SEND_NOMEM_MS - 50 && took < 4 * NET_SEND_NOMEM_MS,
          "nomem: gave up after %ld ms, the limit is %d", took, NET_SEND_NOMEM_MS);

    nomem_forever = true;                // an abort while it waits
    deferred = false;
    Message command = { (int)sizeof(write), true, write };
    target()->parse_command(&command, &reply, &status);
    usleep(200000);
    start = now_ms();
    target()->abort(0);
    // The shortage lasts: only the abort can stop the retry, which would otherwise go on
    // for the rest of NET_SEND_NOMEM_MS.
    const uint8_t close_other[] = { 3, 0x09, 200 };
    answered = run(close_other, 3, &reply, &status, 2000);
    took = now_ms() - start;
    nomem_forever = false;
    CHECK(answered && took < NET_SEND_NOMEM_MS / 4, "nomem: the next command after an abort took %ld ms, the retry runs for %d",
          took, NET_SEND_NOMEM_MS);

    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    run(close_cmd, 3, &reply, &status);
    peer_stop(&peer);
}

static void test_partial_error(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    Message *reply, *status;
    uint8_t w[3 + 100] = { 3, 0x11, (uint8_t)s };
    memset(w + 3, 'p', 100);
    partial_state = 1;
    bool ok = run(w, sizeof(w), &reply, &status);
    partial_state = 0;
    CHECK(ok && status_is(status, "12,SEND ERROR: 104"), "partial: half sent then a hard error gave %.*s",
          status->length, status->message);
    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    close_sndtimeo_us = -1;
    run(close_cmd, 3, &reply, &status);
    CHECK(close_sndtimeo_us == 0, "close: SO_SNDTIMEO was %d us when the socket was closed", close_sndtimeo_us);
    peer_stop(&peer);
}

static void test_zero_write(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    int s = open_socket_to(0x08, peer.port);
    Message *reply, *status;
    uint8_t w[] = { 3, 0x11, (uint8_t)s };
    bool ok = run(w, 3, &reply, &status);
    char got[16];
    usleep(50000);
    int n = recv(peer.listener, got, sizeof(got), MSG_DONTWAIT);
    printf("zero-length udp write: answered=%d status=%.*s peer recv=%d\n", ok, status->length, status->message, n);
    CHECK(ok && status_is(status, "00,OK") && n == 0, "zero: the empty datagram did not arrive (recv %d)", n);
    const uint8_t close_cmd[] = { 3, 0x09, (uint8_t)s };
    run(close_cmd, 3, &reply, &status);
    peer_stop(&peer);
}

// --- GET_RANDOM: which UCI status and which bytes each answer of the WiFi module gives, and which
// command lengths are taken. wifi_random.cc is the real one; the module's answer is stubbed. -------
static int module_result;
static int asked;
static const uint8_t *asked_buf; // where the module was last told to put its bytes
static bool module_varies;       // its bytes differ from place to place; else every one is 0x5A
static int module_changed = -1;  // the place of one byte that is another than usual

static uint8_t module_byte(int i)
{
    const uint8_t usual = module_varies ? (uint8_t)(i * 7 + (i >> 6) + 3) : 0x5A;
    return (uint8_t)(i == module_changed ? usual + 1 : usual);
}

int wifi_get_random(uint8_t *buf, uint16_t len)
{
    asked++;
    asked_buf = buf;
    if (module_result == 0) {
        for (int i = 0; i < len; i++) buf[i] = module_byte(i);
    }
    return module_result;
}

#if NET_RANDOM_TRNG
// The 'seed' CSR, which the real trng.c reads. ABSENT is a core without a TRNG: the CSR reads zero.
enum { TRNG_ABSENT, TRNG_GOOD, TRNG_DEAD_NOW };
static int trng_mode = TRNG_ABSENT;
static int trng_words_left = -1; // words given before the TRNG fails; -1: no limit
static bool trng_fails_quiet;    // after those words: reads of zero instead of DEAD
static int trng_start_zeros;     // reads of zero first, as during the start-up test
static int trng_reads;
static uint32_t trng_state = 0x2468ACE1; // of the generator of the stub's words
static uint16_t trng_mask = 0xFFFF;      // the bits of a word that are ever set
static bool trng_constant;               // one word over and over
static std::vector<uint16_t> served;     // every word given out

extern "C" uint32_t trng_read_seed(void)
{
    trng_reads++;
    if (trng_mode == TRNG_ABSENT) {
        return 0;
    }
    if (trng_start_zeros > 0) {
        trng_start_zeros--;
        return 0;
    }
    if (trng_mode == TRNG_DEAD_NOW || trng_words_left == 0) {
        return trng_fails_quiet ? 0 : (uint32_t)TRNG_DEAD << 30;
    }
    if (trng_words_left > 0) {
        trng_words_left--;
    }
    uint16_t word = 0x1234;
    if (!trng_constant) {
        trng_state ^= trng_state << 13;
        trng_state ^= trng_state >> 17;
        trng_state ^= trng_state << 5;
        word = (uint16_t)(trng_state >> 8) & trng_mask;
    }
    served.push_back(word);
    return ((uint32_t)TRNG_ES16 << 30) | word;
}

// What the TLS seed callback hashes for one block of 64 bytes: a reseed's words over the two blocks of the
// 128 bytes the library asks for.
#define BLOCK_WORDS 128

// The reply a request of len has to give when the TRNG served 'words' for it: every 64 bytes are the SHA-512 of the
// label, a number that goes up with every block since the start, the pool, BLOCK_WORDS words (the last block from the
// first ones) and, when the module answered ('mixed'), the module's bytes of that block's place in the reply. The
// first request of a run makes the pool from the words in front of those. The request that finds out whether there is a
// TRNG has read words of its own before them ('probe').
#define POOL_WORDS 3200
static uint32_t next_block;
static uint8_t pool[64];
static bool have_pool;

static void hash_words_of(trng_hash_t *hash, const std::vector<uint16_t> &words, size_t from, size_t count)
{
    for (size_t i = from; i < from + count; i++) {
        const uint8_t two[2] = { (uint8_t)words[i], (uint8_t)(words[i] >> 8) };
        trng_hash_update(hash, two, 2);
    }
}

// Which blocks of the reply are what they have to be, a bit for each; all of them: (1 << blocks) - 1. Counts the blocks.
static unsigned conditioned_blocks_of(const uint8_t *data, int len, const std::vector<uint16_t> &words, bool mixed)
{
    const size_t blocks = (len + 63) / 64;
    size_t at = 0;
    if (!have_pool) {
        static const char name[] = "1541U GETRANDOM POOL"; // with its zero
        trng_hash_t hash;
        if (words.size() < POOL_WORDS + blocks * BLOCK_WORDS) return 0;
        const size_t probe = words.size() - POOL_WORDS - blocks * BLOCK_WORDS;
        if (probe > 1) return 0;
        trng_hash_start(&hash);
        trng_hash_update(&hash, (const uint8_t *)name, sizeof(name));
        hash_words_of(&hash, words, probe, POOL_WORDS);
        if (trng_hash_finish(&hash, pool) != 0) return 0;
        have_pool = true;
        at = probe + POOL_WORDS;
    }
    if (words.size() != at + blocks * BLOCK_WORDS) return 0;
    unsigned good = 0;
    for (size_t block = blocks; block-- > 0; at += BLOCK_WORDS, next_block++) {
        static const uint8_t label[16] = "1541U GETRANDOM"; // with its zero
        const uint8_t count[4] = { (uint8_t)next_block, (uint8_t)(next_block >> 8), (uint8_t)(next_block >> 16),
                                   (uint8_t)(next_block >> 24) };
        trng_hash_t hash;
        uint8_t digest[64];
        trng_hash_start(&hash);
        trng_hash_update(&hash, label, sizeof(label));
        trng_hash_update(&hash, count, sizeof(count));
        trng_hash_update(&hash, pool, sizeof(pool));
        hash_words_of(&hash, words, at, BLOCK_WORDS);
        const size_t n = (len - block * 64 < 64) ? len - block * 64 : 64;
        for (size_t i = 0; mixed && i < n; i++) {
            const uint8_t byte = module_byte((int)(block * 64 + i));
            trng_hash_update(&hash, &byte, 1);
        }
        if (trng_hash_finish(&hash, digest) == 0 && memcmp(data + block * 64, digest, n) == 0) {
            good |= 1u << block;
        }
    }
    return good;
}

static bool is_conditioned(const uint8_t *data, int len, const std::vector<uint16_t> &words, bool mixed)
{
    return conditioned_blocks_of(data, len, words, mixed) == (1u << ((len + 63) / 64)) - 1;
}

// Status strings go through a register that counts to 255
static bool status_fits(const Message *status)
{
    return status->length > 0 && status->length <= 255 && status->length == (int)strlen((const char *)status->message);
}

// Whether the FPGA has a TRNG is decided once per run of the program, so each state of the TRNG
// is a case of its own, run in its own process. "random" is the FPGA without one.

static void check_refused(const char *name)
{
    Message *reply, *status;
    const uint8_t sixteen[] = { 3, 0x20, 16, 0 };
    asked = 0;
    CHECK(run(sixteen, 4, &reply, &status) && status_is(status, "87,NO ENTROPY SOURCE") && status_fits(status),
          "trng %s: 87", name);
    CHECK(reply->length == 0, "trng %s: no bytes", name);
    CHECK(asked == 0, "trng %s: module not asked", name);
}

static void test_get_random_no_trng_remembered(void)
{
    Message *reply, *status;
    const uint8_t sixteen[] = { 3, 0x20, 16, 0 };
    module_result = 0;
    run(sixteen, 4, &reply, &status);
    trng_reads = 0;
    CHECK(run(sixteen, 4, &reply, &status) && status_is(status, "00,OK") && reply->length == 16,
          "no trng: the module's bytes");
    CHECK(trng_reads == 0, "no trng: searched for once, %d more reads of the CSR", trng_reads);
}

// Dead from boot: zero during the first health tests, DEAD from then on, never a word
static void test_get_random_trng_dead(void)
{
    trng_mode = TRNG_DEAD_NOW;
    trng_start_zeros = 8 * TRNG_CLOCKS_PER_WORD / 4;
    module_result = 0;
    check_refused("dead from boot");
    check_refused("dead from boot, asked again");
}

// A few words and then nothing but zero, before any request was served
static void test_get_random_trng_quiet(void)
{
    trng_mode = TRNG_GOOD;
    trng_words_left = 5;
    trng_fails_quiet = true;
    module_result = 0;
    check_refused("quiet after a few words");
    check_refused("quiet after a few words, asked again");
}

// --- GET_RANDOM on an FPGA with a TRNG that works, and then fails. ---------------------------------
static void test_get_random_trng(void)
{
    Message *reply, *status;
    const int lengths[] = { 1, 2, 17, 63, 64, 65, 128, 255, 256, 511, NET_MAX_RANDOM };
    const struct { int result; bool mixed; const char *name; } module[] = {
        { 0,                     true, "module answers" },
        { WIFI_RANDOM_NO_MODULE, false, "no module" },
        { WIFI_RANDOM_BUSY,      false, "module silent or busy" },
        { WIFI_RANDOM_REFUSED,   false, "module refuses" },
        { WIFI_RANDOM_INVALID,   false, "module answers nonsense" },
        { WIFI_RANDOM_FOREIGN,   false, "module answers another request" },
    };

    module_varies = true;
    // The first request, with the TRNG still in its start-up test
    const uint8_t first[] = { 3, 0x20, 16, 0 };
    trng_mode = TRNG_GOOD;
    trng_start_zeros = 2 * TRNG_CLOCKS_PER_WORD / 4;
    module_result = WIFI_RANDOM_NO_MODULE;
    CHECK(run(first, 4, &reply, &status) && status_is(status, "00,OK") && reply->length == 16,
          "trng, first request during the start-up test: 00,OK");
    CHECK(is_conditioned(reply->message, 16, served, false), "trng, first request: the pool and its block, %zu words",
          served.size());

    for (unsigned m = 0; m < sizeof(module) / sizeof(module[0]); m++) {
        for (unsigned l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
            const int len = lengths[l];
            const uint8_t cmd[] = { 3, 0x20, (uint8_t)(len & 0xFF), (uint8_t)(len >> 8) };
            trng_mode = TRNG_GOOD;
            trng_words_left = -1;
            served.clear();
            module_result = module[m].result;
            asked = 0;
            CHECK(run(cmd, 4, &reply, &status) && status_is(status, "00,OK") && status_fits(status),
                  "trng, %s, %d bytes: 00,OK", module[m].name, len);
            CHECK(reply->length == len && reply->last_part &&
                      is_conditioned(reply->message, len, served, module[m].mixed),
                  "trng, %s, %d bytes: the SHA-512 of the words%s, %zu words read", module[m].name, len,
                  module[m].mixed ? " and the module's bytes" : " alone", served.size());
            CHECK(asked == 1, "trng, %s: module asked once, was %d", module[m].name, asked);
            if (module_result == 0) {
                int left = 0;
                for (int i = 0; i < len; i++) left += (asked_buf[i] != 0);
                CHECK(left == 0, "trng, %d bytes: the module's bytes are wiped, %d left", len, left);
            }
        }
    }

    const uint8_t over[] = { 3, 0x20, (uint8_t)((NET_MAX_RANDOM + 1) & 0xFF), (uint8_t)((NET_MAX_RANDOM + 1) >> 8) };
    module_result = 0;
    asked = 0;
    run(over, 4, &reply, &status);
    CHECK(status_is(status, "82,PARAMETER(S) OUT OF RANGE") && asked == 0, "trng: 513 bytes is still 82");

    // Words that are far from uniform (the high byte never set) do not show in the reply
    trng_words_left = -1;
    trng_mask = 0x00FF;
    module_result = WIFI_RANDOM_NO_MODULE;
    const uint8_t most[] = { 3, 0x20, (uint8_t)(NET_MAX_RANDOM & 0xFF), (uint8_t)(NET_MAX_RANDOM >> 8) };
    CHECK(run(most, 4, &reply, &status) && status_is(status, "00,OK") && reply->length == NET_MAX_RANDOM,
          "trng, biased words: 00,OK");
    int zeros = 0;
    for (int i = 0; i < reply->length; i++) zeros += (reply->message[i] == 0);
    CHECK(zeros < 16, "trng, biased words: the reply does not carry them, %d zero bytes", zeros);
    trng_mask = 0xFFFF;
    const uint8_t *data = reply->message; // the reply's buffer

    // Every block of a reply depends on the module's bytes: with one byte of them other than usual, the reply is what
    // the usual bytes give in every block but the one that byte belongs to
    const unsigned all = (1u << (NET_MAX_RANDOM / 64)) - 1;
    module_result = 0;
    // the biased request above was not counted by the model
    next_block += NET_MAX_RANDOM / 64;
    const int places[] = { 0, 63, 64, 130, 200, 300, 383, 400, 448, NET_MAX_RANDOM - 1 };
    for (unsigned p = 0; p < sizeof(places) / sizeof(places[0]); p++) {
        module_changed = places[p];
        served.clear();
        CHECK(run(most, 4, &reply, &status) && status_is(status, "00,OK"), "trng, module byte %d: 00,OK", places[p]);
        module_changed = -1;
        const unsigned good = conditioned_blocks_of(reply->message, NET_MAX_RANDOM, served, true);
        CHECK(good == (all & ~(1u << (places[p] / 64))), "trng, module byte %d: blocks as usual %02x", places[p], good);
    }

    // A broken TRNG refuses, although the module would answer. Nothing of a reply stays in the buffer: the request is
    // for 512 bytes and the TRNG dies after some blocks
    const struct { int mode; int words; const char *name; } broken[] = {
        { TRNG_DEAD_NOW, -1, "dead" },
        { TRNG_GOOD,      3, "dies during the first block" },
        { TRNG_GOOD,    500, "dies after three blocks" },
        { TRNG_GOOD,   1000, "dies in the last block" },
        { TRNG_ABSENT,   -1, "stops answering after it has worked" },
    };
    module_result = 0;
    for (unsigned i = 0; i < sizeof(broken) / sizeof(broken[0]); i++) {
        trng_mode = TRNG_GOOD;
        trng_words_left = -1;
        CHECK(run(most, 4, &reply, &status) && status_is(status, "00,OK"), "trng %s: works before", broken[i].name);
        trng_mode = broken[i].mode;
        trng_words_left = broken[i].words;
        asked = 0;
        CHECK(run(most, 4, &reply, &status) && status_is(status, "87,NO ENTROPY SOURCE") && status_fits(status),
              "trng %s: 87", broken[i].name);
        CHECK(reply->length == 0, "trng %s: no bytes", broken[i].name);
        const int expected = broken[i].words >= BLOCK_WORDS; // asked when the TRNG has delivered for one block
        CHECK(asked == expected, "trng %s: module asked %d times", broken[i].name, asked);
        int left = 0;
        if (asked) {
            for (int j = 0; j < NET_MAX_RANDOM; j++) left += (asked_buf[j] != 0);
            CHECK(left == 0, "trng %s: the module's bytes are wiped, %d left", broken[i].name, left);
        }
        left = 0;
        for (int j = 0; j < NET_MAX_RANDOM; j++) left += (data[j] != 0);
        CHECK(left == 0, "trng %s: the buffer is clear, %d bytes left", broken[i].name, left);
    }
    trng_mode = TRNG_ABSENT;
}

// The words go wrong in a way only the health tests see. That stays until the next start: a case of its own.
static void test_get_random_trng_health(void)
{
    Message *reply, *status;
    const uint8_t most[] = { 3, 0x20, (uint8_t)(NET_MAX_RANDOM & 0xFF), (uint8_t)(NET_MAX_RANDOM >> 8) };
    trng_mode = TRNG_GOOD;
    module_result = 0;
    CHECK(run(most, 4, &reply, &status) && status_is(status, "00,OK"), "trng health: works before");
    const uint8_t *data = reply->message;

    trng_constant = true;
    CHECK(run(most, 4, &reply, &status) && status_is(status, "87,NO ENTROPY SOURCE") && reply->length == 0,
          "trng health: one word over and over is 87");
    int left = 0;
    for (int j = 0; j < NET_MAX_RANDOM; j++) left += (data[j] != 0);
    CHECK(left == 0, "trng health: the buffer is clear, %d bytes left", left);

    trng_constant = false;
    check_refused("that is good again after a failed health test");
}

// The pool's words go wrong before there is a pool: 87, and the next request makes it
static void test_get_random_trng_pool(void)
{
    Message *reply, *status;
    const uint8_t sixteen[] = { 3, 0x20, 16, 0 };
    module_result = WIFI_RANDOM_NO_MODULE;
    trng_mode = TRNG_GOOD;
    trng_words_left = 1000;
    check_refused("dies while the pool is made");

    trng_words_left = -1;
    trng_constant = true;
    check_refused("fails a health test while the pool is made");

    trng_constant = false;
    trng_mbedtls_health_reset(); // the failure stays until the next start, which this stands for
    served.clear();
    CHECK(run(sixteen, 4, &reply, &status) && status_is(status, "00,OK") && reply->length == 16 &&
              is_conditioned(reply->message, 16, served, false),
          "trng pool: made by the next request, %zu words", served.size());
}
#endif

static void test_get_random(void)
{
    Message *reply, *status;
    const uint8_t sixteen[] = { 3, 0x20, 16, 0 };

    module_result = 0;
    asked = 0;
    CHECK(run(sixteen, 4, &reply, &status), "get random: no reply");
    CHECK(status_is(status, "00,OK") && reply->length == 16 && reply->message[0] == 0x5A && reply->message[15] == 0x5A,
          "get random: bytes, 00,OK");

    const struct { int result; const char *text; } refused[] = {
        { WIFI_RANDOM_BUSY,    "88,ENTROPY SOURCE BUSY" },
        { WIFI_RANDOM_REFUSED, "87,NO ENTROPY SOURCE" },
        { WIFI_RANDOM_INVALID, "86,INTERNAL ERROR" },
        { WIFI_RANDOM_NO_MODULE, "87,NO ENTROPY SOURCE" },
        { WIFI_RANDOM_FOREIGN, "87,NO ENTROPY SOURCE" },
    };
    for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        module_result = refused[i].result;
        CHECK(run(sixteen, 4, &reply, &status) && status_is(status, refused[i].text) && reply == &c_message_empty,
              "get random: %s, and no bytes", refused[i].text);
    }

    // The length is checked before the module is asked
    module_result = 0;
    asked = 0;
    const uint8_t none[] = { 3, 0x20, 0, 0 };
    const uint8_t over[] = { 3, 0x20, (uint8_t)((NET_MAX_RANDOM + 1) & 0xFF), (uint8_t)((NET_MAX_RANDOM + 1) >> 8) };
    run(none, 4, &reply, &status);
    CHECK(status_is(status, "82,PARAMETER(S) OUT OF RANGE") && asked == 0, "get random: 0 bytes is 82, module not asked");
    run(over, 4, &reply, &status);
    CHECK(status_is(status, "82,PARAMETER(S) OUT OF RANGE") && asked == 0, "get random: 513 bytes is 82, module not asked");
    const uint8_t most[] = { 3, 0x20, (uint8_t)(NET_MAX_RANDOM & 0xFF), (uint8_t)(NET_MAX_RANDOM >> 8) };
    run(most, 4, &reply, &status);
    CHECK(status_is(status, "00,OK") && asked == 1 && reply->length == NET_MAX_RANDOM, "get random: 512 bytes is asked");

    // The command is exactly four bytes: target, command, length low, length high
    for (int len = 2; len <= 6; len++) {
        const uint8_t cmd[6] = { 3, 0x20, 16, 0, 0, 0 };
        asked = 0;
        run(cmd, len, &reply, &status);
        if (len == 4) {
            CHECK(status_is(status, "00,OK") && asked == 1, "get random: four bytes are asked");
        } else {
            CHECK(status_is(status, "81,INVALID PARAMS") && asked == 0 && reply->length == 0,
                  "get random: %d bytes is 81, no data, module not asked", len);
        }
    }
}

// --- UDP with the source and the destination named (SEND_TO, RECV_FROM, SET_PEER) --------------------------------
// The commands are the ones of the target's own document: SEND_TO $17 handle, a.b.c.d, port LE, datagram; RECV_FROM $18
// handle, length LE and nothing after it (a sixth byte is refused); SET_PEER $19 handle, a.b.c.d, port LE. They run on the worker like READ and WRITE.
#define UDP_SEND_TO   0x17
#define UDP_RECV_FROM 0x18
#define UDP_SET_PEER  0x19
#define UDP_SEND_TO_MAX 886             // 896 less the byte the buffer keeps, less nine of header

struct Reply {
    Message *status;
    std::vector<uint8_t> data;          // every block, joined
    int blocks;
    std::vector<int> block_sizes;       // the length of each block
    std::vector<int> status_sizes;      // the length of the status that came with each block
    bool ok;
};

static Reply collect(Message *reply, Message *status)
{
    Reply r;
    r.ok = true;
    r.blocks = 1;
    r.data.assign(reply->message, reply->message + reply->length);
    r.block_sizes.push_back(reply->length);
    r.status_sizes.push_back(status->length);
    bool last = reply->last_part;
    r.status = status;
    while (!last) {
        Message *more, *more_status;
        target()->get_more_data(&more, &more_status);
        r.data.insert(r.data.end(), more->message, more->message + more->length);
        r.blocks++;
        r.block_sizes.push_back(more->length);
        r.status_sizes.push_back(more_status->length);
        last = more->last_part;
        r.status = more_status;
    }
    return r;
}

static Reply transact(const std::vector<uint8_t> &c, int ms = 5000)
{
    Message *reply, *status;
    Reply r;
    r.ok = run(c.data(), c.size(), &reply, &status, ms);
    if (!r.ok) {
        r.status = &c_message_empty;
        r.blocks = 0;
        return r;
    }
    // The text is copied: the status belongs to the target, and the next command rewrites it.
    static char texts[8][64];
    static Message copies[8];
    static int next = 0;
    Reply got = collect(reply, status);
    int i = next++ % 8;
    memcpy(texts[i], got.status->message, got.status->length);
    copies[i].message = (uint8_t *)texts[i];
    copies[i].length = got.status->length;
    got.status = &copies[i];
    return got;
}

static std::vector<uint8_t> udp_cmd(uint8_t which, uint8_t handle, std::initializer_list<uint8_t> rest, const std::vector<uint8_t> &tail = {})
{
    std::vector<uint8_t> c = { 3, which, handle };
    c.insert(c.end(), rest.begin(), rest.end());
    c.insert(c.end(), tail.begin(), tail.end());
    return c;
}

static std::vector<uint8_t> loopback_to(uint8_t which, uint8_t handle, uint16_t port, const std::vector<uint8_t> &datagram)
{
    return udp_cmd(which, handle, { 127, 0, 0, 1, (uint8_t)(port & 0xFF), (uint8_t)(port >> 8) }, datagram);
}

static std::vector<uint8_t> pattern(int n, int seed = 0)
{
    std::vector<uint8_t> v(n);
    for (int i = 0; i < n; i++) v[i] = (uint8_t)(i * 7 + seed);
    return v;
}

static std::vector<uint8_t> recv_from_cmd(uint8_t handle, int length, int option = -1)
{
    std::vector<uint8_t> c = udp_cmd(UDP_RECV_FROM, handle, { (uint8_t)(length & 0xFF), (uint8_t)(length >> 8) });
    if (option >= 0) c.push_back((uint8_t)option);
    return c;
}

// A UDP socket of the test's own, on a loopback port of its choosing.
static int bound_udp(uint16_t *port)
{
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    bind(fd, (struct sockaddr *)&a, len);
    getsockname(fd, (struct sockaddr *)&a, &len);
    *port = ntohs(a.sin_port);
    return fd;
}

static void udp_send_from(int fd, uint16_t to, const std::vector<uint8_t> &data)
{
    struct sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(to);
    sendto(fd, data.data(), data.size(), 0, (struct sockaddr *)&a, sizeof(a));
}

static bool is_status(const Reply &r, const std::string &text)
{
    return r.ok && status_is(r.status, text.c_str());
}

static std::string errno_text(const char *prefix, int e)
{
    return std::string(prefix) + std::to_string(e);
}

// A status that starts with `text`, for the ones that end in an errno.
static bool status_starts(const Reply &r, const char *text)
{
    return r.ok && r.status->length >= (int)strlen(text) && !memcmp(r.status->message, text, strlen(text));
}

static void test_udp_peer(void)
{
    const std::string OK = "00,OK", R81 = "81,INVALID PARAMS", R82 = "82,PARAMETER(S) OUT OF RANGE";
    Peer tcp_peer;
    peer_start(&tcp_peer, SOCK_STREAM, false);
    uint16_t a_port, b_port;
    int a = bound_udp(&a_port), b = bound_udp(&b_port);
    int tcp = open_socket_to(0x07, tcp_peer.port);
    // A UDP socket connected to A, on a local port of its own choosing: a socket bound by the kernel gives up its port
    // when it disconnects, which lwIP's does not.
    uint16_t want_port;
    close(bound_udp(&want_port));
    uint8_t open_local[32] = { 3, 0x0A, (uint8_t)(a_port & 0xFF), (uint8_t)(a_port >> 8), (uint8_t)(want_port & 0xFF), (uint8_t)(want_port >> 8) };
    strcpy((char *)open_local + 6, "127.0.0.1");
    Message *open_reply, *open_status;
    int u = -1;
    if (run(open_local, 6 + 9, &open_reply, &open_status) && status_is(open_status, "00,OK") && open_reply->length == 3) {
        u = open_reply->message[0];
    }
    CHECK(tcp >= 0 && u >= 0, "udp peer: open");

    recvmsg_full_length = true;         // lwIP's recvmsg, which reports the whole datagram
    // Refusals. The handle is checked first, and nothing reaches the network.
    std::vector<uint8_t> x = { 'x' };
    CHECK(is_status(transact(loopback_to(UDP_SEND_TO, 0x7F, a_port, x)), R81), "send_to: a handle never opened");
    CHECK(is_status(transact(loopback_to(UDP_SEND_TO, tcp, a_port, x)), R81), "send_to: a stream handle");
    CHECK(is_status(transact(udp_cmd(UDP_SEND_TO, u, { 127, 0, 0, 1, 1 })), R81), "send_to: 8 bytes, the port cut off");
    CHECK(is_status(transact({ 3, UDP_SEND_TO }), R81), "send_to: no handle");
    CHECK(is_status(transact(loopback_to(UDP_SEND_TO, u, a_port, pattern(UDP_SEND_TO_MAX + 1))), R81), "send_to: past the command block");
    CHECK(is_status(transact(udp_cmd(UDP_SEND_TO, u, { 0, 0, 0, 0, 1, 0 }, x)), R82), "send_to: 0.0.0.0");
    CHECK(is_status(transact(udp_cmd(UDP_SEND_TO, u, { 127, 0, 0, 1, 0, 0 }, x)), R82), "send_to: port 0");
    CHECK(is_status(transact(udp_cmd(UDP_SEND_TO, 0x7F, { 0, 0, 0, 0, 0, 0 }, x)), R81), "send_to: the handle comes before the range");
    CHECK(is_status(transact(recv_from_cmd(0x7F, 100)), R81), "recv_from: a handle never opened");
    CHECK(is_status(transact(recv_from_cmd(tcp, 100)), R81), "recv_from: a stream handle");
    CHECK(is_status(transact({ 3, UDP_RECV_FROM, (uint8_t)u, 100 }), R81), "recv_from: 4 bytes");
    CHECK(is_status(transact({ 3, UDP_RECV_FROM, (uint8_t)u, 100, 0, 0, 0 }), R81), "recv_from: 7 bytes");
    CHECK(is_status(transact({ 0x83, UDP_RECV_FROM, (uint8_t)u, 100, 0 }), R81), "recv_from: the no-reply bit would lose a datagram");
    CHECK(is_status(transact(recv_from_cmd(u, 0)), R82), "recv_from: length 0");
    CHECK(is_status(transact(recv_from_cmd(u, NET_MAX_SOCKET_READ + 1)), R82), "recv_from: longer than a datagram can be");
    CHECK(is_status(transact(recv_from_cmd(u, 100, 0)), R81), "recv_from: a sixth byte is not part of the command");
    CHECK(is_status(transact(recv_from_cmd(u, 100, 1)), R81), "recv_from: a sixth byte of 1");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, u, { 0, 0, 0, 0, 1, 0 })), R82), "set_peer: a port with no address");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, u, { 127, 0, 0, 1, 0, 0 })), R82), "set_peer: an address with no port");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, u, { 0, 0, 0, 0, 0 })), R81), "set_peer: 8 bytes");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, u, { 0, 0, 0, 0, 0, 0, 0 })), R81), "set_peer: 10 bytes");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, 0x7F, { 0, 0, 0, 0, 0, 0 })), R81), "set_peer: a handle never opened");
    CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, tcp, { 0, 0, 0, 0, 0, 0 })), R81), "set_peer: a stream handle");
    char got[2000];
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) < 0, "refusals: a datagram went out");
    // a socket the firmware opened for itself is not ours to use, whatever its type
    int fw = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fw > 0 && fw < 256) {
        CHECK(is_status(transact(loopback_to(UDP_SEND_TO, fw, a_port, x)), R81), "send_to: a firmware socket");
        CHECK(is_status(transact(recv_from_cmd(fw, 100)), R81), "recv_from: a firmware socket");
        CHECK(is_status(transact(udp_cmd(UDP_SET_PEER, fw, { 0, 0, 0, 0, 0, 0 })), R81), "set_peer: a firmware socket");
    }
    close(fw);

    // SET_PEER with no address and no port disconnects: the reply is the handle and the local port.
    last_connect_family = -1;
    Reply r = transact(udp_cmd(UDP_SET_PEER, u, { 0, 0, 0, 0, 0, 0 }));
    CHECK(is_status(r, OK) && r.data.size() == 3 && r.data[0] == u, "set_peer: disconnect");
    CHECK(last_connect_family == AF_UNSPEC, "set_peer: disconnect connected with family %d, not AF_UNSPEC", last_connect_family);
    uint16_t local = r.data.size() == 3 ? (r.data[1] | (r.data[2] << 8)) : 0;
    CHECK(local != 0, "set_peer: the local port");
    // With no peer, WRITE has nowhere to go; SEND_TO names it.
    std::vector<uint8_t> w = { 3, 0x11, (uint8_t)u, 'w' };
    r = transact(w);
    CHECK(status_starts(r, errno_text("12,SEND ERROR: ", EDESTADDRREQ).c_str()), "write after a disconnect: %.*s", r.status->length, r.status->message);

    // Two senders on different source ports, told apart by RECV_FROM.
    udp_send_from(a, local, { 'A', 'A', 'A' });
    udp_send_from(b, local, { 'B', 'B' });
    usleep(20000);
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.blocks == 1 && r.data.size() == 8 + 3, "recv_from A: %d bytes", (int)r.data.size());
    if (r.data.size() == 8 + 3) {
        std::vector<uint8_t> want = { 3, 0, 127, 0, 0, 1, (uint8_t)(a_port & 0xFF), (uint8_t)(a_port >> 8), 'A', 'A', 'A' };
        CHECK(r.data == want, "recv_from A: header or payload");
    }
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.data.size() == 8 + 2, "recv_from B: %d bytes", (int)r.data.size());
    if (r.data.size() == 8 + 2) {
        std::vector<uint8_t> want = { 2, 0, 127, 0, 0, 1, (uint8_t)(b_port & 0xFF), (uint8_t)(b_port >> 8), 'B', 'B' };
        CHECK(r.data == want, "recv_from B: header or payload");
        CHECK(a_port != b_port, "the two senders share a port");
    }
    // an empty datagram is data: count 0 and its source
    udp_send_from(b, local, {});
    usleep(20000);
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.data.size() == 8 && r.data[0] == 0 && r.data[1] == 0 && r.data[6] == (b_port & 0xFF), "recv_from: an empty datagram");

    // SEND_TO reaches each, from the socket's own port.
    r = transact(loopback_to(UDP_SEND_TO, u, a_port, pattern(100, 1)));
    CHECK(is_status(r, OK) && r.data == std::vector<uint8_t>({ 100, 0 }), "send_to A");
    r = transact(loopback_to(UDP_SEND_TO, u, b_port, pattern(200, 2)));
    CHECK(is_status(r, OK) && r.data == std::vector<uint8_t>({ 200, 0 }), "send_to B");
    usleep(20000);
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    int n = recvfrom(a, got, sizeof(got), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
    CHECK(n == 100 && !memcmp(got, pattern(100, 1).data(), 100) && ntohs(from.sin_port) == local, "A got %d bytes from port %d", n, ntohs(from.sin_port));
    n = recvfrom(b, got, sizeof(got), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
    CHECK(n == 200 && !memcmp(got, pattern(200, 2).data(), 200) && ntohs(from.sin_port) == local, "B got %d bytes", n);
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) < 0 && recv(b, got, sizeof(got), MSG_DONTWAIT) < 0, "send_to: a datagram went to the wrong peer");
    // the empty datagram and the largest, and a port whose low byte is 0
    r = transact(loopback_to(UDP_SEND_TO, u, a_port, {}));
    CHECK(is_status(r, OK) && r.data == std::vector<uint8_t>({ 0, 0 }), "send_to: an empty datagram");
    r = transact(loopback_to(UDP_SEND_TO, u, a_port, pattern(UDP_SEND_TO_MAX)));
    CHECK(is_status(r, OK) && r.data.size() == 2 && (r.data[0] | (r.data[1] << 8)) == UDP_SEND_TO_MAX, "send_to: the largest datagram");
    usleep(20000);
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) == 0 && recv(a, got, sizeof(got), MSG_DONTWAIT) == UDP_SEND_TO_MAX, "send_to: empty, then largest, arrive");

    // A link with no free buffer: SEND_TO tries again a tick at a time, as WRITE does, and the datagram goes once.
    std::vector<uint8_t> sent = pattern(100, 6);
    sendto_nomem = 30;
    long t0 = now_ms();
    r = transact(loopback_to(UDP_SEND_TO, u, a_port, sent));
    long took = now_ms() - t0;
    CHECK(is_status(r, OK) && r.data == std::vector<uint8_t>({ 100, 0 }), "send_to: a short shortage gave %.*s", r.status->length, r.status->message);
    usleep(20000);
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) == 100 && recv(a, got, sizeof(got), MSG_DONTWAIT) < 0, "send_to: the datagram did not go exactly once");
    printf("info send_to nomem: a 30-tick shortage took %ld ms\n", took);
    sendto_nomem_forever = true;               // a shortage that does not end: the error after NET_SEND_NOMEM_MS
    sendto_refused = 0;
    t0 = now_ms();
    r = transact(loopback_to(UDP_SEND_TO, u, a_port, sent), 10000);
    took = now_ms() - t0;
    sendto_nomem_forever = false;
    CHECK(is_status(r, errno_text("12,SEND ERROR: ", ENOMEM)) && r.data == std::vector<uint8_t>({ 0xFF, 0xFF }), "send_to: a lasting shortage gave %.*s",
          r.status->length, r.status->message);
    int ticks = NET_SEND_NOMEM_MS / portTICK_PERIOD_MS;
    CHECK(sendto_refused >= ticks && sendto_refused <= ticks + 2, "send_to: %d tries before giving up, the limit is %d ticks", sendto_refused, ticks);
    CHECK(took >= NET_SEND_NOMEM_MS - 50 && took < 4 * NET_SEND_NOMEM_MS, "send_to: gave up after %ld ms, the limit is %d", took, NET_SEND_NOMEM_MS);
    sendto_nomem_forever = true;               // an abort while it retries ends the retry
    {
        std::vector<uint8_t> cmd = loopback_to(UDP_SEND_TO, u, a_port, sent);
        Message command = { (int)cmd.size(), true, cmd.data() };
        Message *reply, *status;
        deferred = false;
        target()->parse_command(&command, &reply, &status);
        usleep(200000);
        t0 = now_ms();
        target()->abort(0);
        const uint8_t close_other[] = { 3, 0x09, 200 };
        bool answered = run(close_other, 3, &reply, &status, 2000);
        took = now_ms() - t0;
        sendto_nomem_forever = false;
        CHECK(answered && took < NET_SEND_NOMEM_MS / 4, "send_to: the next command after an abort took %ld ms, the retry runs for %d", took, NET_SEND_NOMEM_MS);
    }
    usleep(20000);
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) < 0, "send_to: a datagram went though every try failed");

    // Addresses and ports that only look like the refused ones are sent to: a port with a low byte of 0, and a first octet of 255.
    r = transact(loopback_to(UDP_SEND_TO, u, 0x0100, x));
    CHECK(is_status(r, OK), "send_to: port 256 gave %.*s", r.status->length, r.status->message);
    r = transact(udp_cmd(UDP_SEND_TO, u, { 255, 0, 0, 1, 9, 0 }, x));
    CHECK(!is_status(r, R82) && !is_status(r, R81), "send_to: 255.0.0.1 gave %.*s", r.status->length, r.status->message);
    r = transact(udp_cmd(UDP_SEND_TO, u, { 255, 255, 255, 255, 9, 0 }, x));   // not refused: Linux answers EACCES, lwIP sends
    CHECK(!is_status(r, R82) && !is_status(r, R81), "send_to: 255.255.255.255 gave %.*s", r.status->length, r.status->message);
    r = transact(udp_cmd(UDP_SEND_TO, u, { 0, 0, 0, 1, 9, 0 }, x));
    CHECK(!is_status(r, R82) && !is_status(r, R81), "send_to: 0.0.0.1 gave %.*s", r.status->length, r.status->message);
    r = transact(udp_cmd(UDP_SEND_TO, u, { 10, 0, 0, 0, 9, 0 }, x));
    CHECK(!is_status(r, R82) && !is_status(r, R81), "send_to: 10.0.0.0 gave %.*s", r.status->length, r.status->message);

    // RECV_FROM never waits: nothing queued answers at once, with 02 as a timeout does.
    last_recvmsg_flags = 0;
    r = transact(recv_from_cmd(u, 100));
    CHECK(status_starts(r, "02,NO DATA") && r.data == std::vector<uint8_t>({ 0xFF, 0xFF }), "empty: %.*s", r.status->length, r.status->message);
    // Observed on the call, not timed: a socket's own receive wait is 40 ms, and a wall clock bound
    // that tells 40 ms from none is too tight for a loaded runner. MSG_DONTWAIT is what skips the wait.
    CHECK(last_recvmsg_flags & MSG_DONTWAIT, "recv_from: recvmsg was called without MSG_DONTWAIT (flags %#x), so an empty socket waits", last_recvmsg_flags);
    // data that is there is returned
    udp_send_from(a, local, { 'n', 'w' });
    usleep(20000);
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.data.size() == 10 && r.data[0] == 2 && r.data[8] == 'n', "recv_from: with data waiting");

    // A datagram that takes two blocks, and one that is cut off by the length asked for.
    udp_send_from(a, local, pattern(1472, 3));
    usleep(20000);
    r = transact(recv_from_cmd(u, 1472));
    CHECK(is_status(r, OK) && r.blocks == 2 && r.data.size() == 8 + 1472 && r.data[0] == (1472 & 0xFF) && r.data[1] == (1472 >> 8) &&
          !memcmp(r.data.data() + 8, pattern(1472, 3).data(), 1472), "recv_from: 1472 bytes in %d blocks", r.blocks);
    CHECK(r.block_sizes == std::vector<int>({ 895, 585 }), "recv_from: blocks of %d and %d bytes, not 895 and 585",
          r.block_sizes.size() > 0 ? r.block_sizes[0] : -1, r.block_sizes.size() > 1 ? r.block_sizes[1] : -1);
    CHECK(r.status_sizes == std::vector<int>({ 0, 5 }), "recv_from: the status came with the blocks as %d and %d bytes, once, on the last",
          r.status_sizes.size() > 0 ? r.status_sizes[0] : -1, r.status_sizes.size() > 1 ? r.status_sizes[1] : -1);
    udp_send_from(a, local, pattern(1200, 4));
    usleep(20000);
    r = transact(recv_from_cmd(u, 1000));
    CHECK(is_status(r, "04,DATAGRAM TRUNCATED: 1200") && r.data.size() == 8 + 1000 && r.data[0] == (1000 & 0xFF) && r.data[1] == (1000 >> 8), "recv_from: a truncated datagram: %.*s", r.status->length, r.status->message);

    // SET_PEER to A: only A's datagrams are taken from then on, and WRITE goes to A.
    r = transact(udp_cmd(UDP_SET_PEER, u, { 127, 0, 0, 1, (uint8_t)(a_port & 0xFF), (uint8_t)(a_port >> 8) }));
    CHECK(is_status(r, OK) && r.data.size() == 3 && (r.data[1] | (r.data[2] << 8)) == local, "set_peer: connect");
    udp_send_from(b, local, { 'b' });
    udp_send_from(a, local, { 'a' });
    usleep(20000);
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.data.size() == 9 && r.data[8] == 'a', "set_peer: only the peer's datagram arrives");
    r = transact(w);
    CHECK(is_status(r, OK), "write after a connect: %.*s", r.status->length, r.status->message);
    usleep(20000);
    CHECK(recv(a, got, sizeof(got), MSG_DONTWAIT) == 1, "write after a connect did not reach the peer");

    // A SET_PEER the stack refuses leaves the socket disconnected, taking datagrams from any source.
    last_connect_family = -1;
    connect_fails_with = EHOSTUNREACH;
    r = transact(udp_cmd(UDP_SET_PEER, u, { 127, 0, 0, 1, (uint8_t)(a_port & 0xFF), (uint8_t)(a_port >> 8) }));
    CHECK(is_status(r, errno_text("11,ERROR ON CONNECT: ", EHOSTUNREACH)) && r.data.empty(), "set_peer: a refused connect gave %.*s", r.status->length, r.status->message);
    CHECK(last_connect_family == AF_UNSPEC, "set_peer: after a refused connect the socket was not disconnected (family %d)", last_connect_family);
    udp_send_from(b, local, { 'b' });
    usleep(20000);
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, OK) && r.data.size() == 9 && r.data[8] == 'b', "set_peer: after a refused connect any source arrives");

    // A C64 reset closes the sockets: the handle is gone for all three commands.
    target()->c64_reset();
    r = transact(recv_from_cmd(u, 100));
    CHECK(is_status(r, R81), "recv_from after a reset: %.*s", r.status->length, r.status->message);
    recvmsg_full_length = false;
    close(a);
    close(b);
    peer_stop(&tcp_peer);
}

// OPEN_UDP_LOCAL to 0.0.0.0 is receive-only: a WRITE is refused with a SEND ERROR and
// nothing leaves the device, while the same open to a real host sends. (On the host a
// connect to 0.0.0.0 reaches loopback, so this does not show what the socket receives.)
static void test_udp_local_any_host_is_receive_only(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    for (int any = 1; any >= 0; any--) {
        const char *host = any ? "0.0.0.0" : "127.0.0.1";
        uint8_t cmd[32] = { 3, 0x0A, (uint8_t)(peer.port & 0xFF), (uint8_t)(peer.port >> 8), 0, 0 };
        strcpy((char *)cmd + 6, host);
        Message *reply, *status;
        bool ok = run(cmd, 6 + (int)strlen(host), &reply, &status);
        CHECK(ok && status_is(status, "00,OK") && reply->length == 3, "open_udp_local to %s", host);
        if (!ok || reply->length != 3) {
            continue;
        }
        uint8_t s = reply->message[0];
        uint8_t w[] = { 3, 0x11, s, 'h', 'i' };
        ok = run(w, sizeof(w), &reply, &status);
        usleep(50000);
        char got[16];
        int n = recv(peer.listener, got, sizeof(got), MSG_DONTWAIT);
        printf("udp-local to %s: write status=%.*s peer recv=%d\n", host, status->length, status->message, n);
        if (any) {
            char expected[32];
            snprintf(expected, sizeof(expected), "12,SEND ERROR: %d", EDESTADDRREQ);
            CHECK(ok && status_is(status, expected) &&
                  reply->length == 2 && reply->message[0] == 0xFF && reply->message[1] == 0xFF,
                  "write to a 0.0.0.0 socket answers %s and FF FF", expected);
            CHECK(n < 0, "nothing left a 0.0.0.0 socket (peer recv %d)", n);
        } else {
            CHECK(ok && status_is(status, "00,OK") && n == 2, "write to a 127.0.0.1 socket arrives (recv %d)", n);
        }
        const uint8_t close_cmd[] = { 3, 0x09, s };
        run(close_cmd, 3, &reply, &status);
    }
    peer_stop(&peer);
}

// The receive-only mark follows its socket when another is closed: closing a 0.0.0.0 socket
// must not make its neighbour receive-only (or free), in either order of opening.
static void test_udp_local_flags_follow_sockets(void)
{
    Peer peer;
    peer_start(&peer, SOCK_DGRAM, false);
    for (int any_first = 1; any_first >= 0; any_first--) {
        Message *reply, *status;
        uint8_t any_cmd[32] = { 3, 0x0A, (uint8_t)(peer.port & 0xFF), (uint8_t)(peer.port >> 8), 0, 0 };
        strcpy((char *)any_cmd + 6, "0.0.0.0");
        int any = -1, plain = -1;
        for (int step = 0; step < 2; step++) {
            if ((step == 0) == (any_first == 1)) {
                bool ok = run(any_cmd, 6 + 7, &reply, &status);
                any = (ok && status_is(status, "00,OK") && reply->length == 3) ? reply->message[0] : -1;
            } else {
                plain = open_socket_to(0x08, peer.port);
            }
        }
        CHECK(any >= 0 && plain >= 0, "both sockets opened (any first: %d)", any_first);
        if (any < 0 || plain < 0) {
            continue;
        }
        const uint8_t close_any[] = { 3, 0x09, (uint8_t)any };
        run(close_any, 3, &reply, &status);
        uint8_t w[] = { 3, 0x11, (uint8_t)plain, 'h', 'i' };
        bool ok = run(w, sizeof(w), &reply, &status);
        usleep(50000);
        char got[16];
        int n = recv(peer.listener, got, sizeof(got), MSG_DONTWAIT);
        CHECK(ok && status_is(status, "00,OK") && n == 2,
              "a plain socket still sends after the 0.0.0.0 one closed (any first: %d, recv %d)", any_first, n);
        const uint8_t close_plain[] = { 3, 0x09, (uint8_t)plain };
        run(close_plain, 3, &reply, &status);
    }
    peer_stop(&peer);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || !strcmp(only, "replies")) test_replies();
    if (!only || !strcmp(only, "abort")) stalled_write("abort during a stalled WRITE", false);
    if (!only || !strcmp(only, "reset")) stalled_write("reset during a stalled WRITE", true);
    if (!only || !strcmp(only, "reset-closes")) test_reset_closes();
    if (!only || !strcmp(only, "read-lengths")) test_read_lengths();
    if (!only || !strcmp(only, "quick")) test_quick_behind_lookup();
    if (!only || !strcmp(only, "open-at-abort")) test_open_at_abort();
    if (!only || !strcmp(only, "read-hop")) test_read_hop();
    if (!only || !strcmp(only, "read-after-empty")) test_read_after_empty();
    if (!only || !strcmp(only, "nomem")) test_write_nomem();
    if (!only || !strcmp(only, "zero")) test_zero_write();
    if (!only || !strcmp(only, "partial")) test_partial_error();
    if (!only || !strcmp(only, "random")) {
        test_get_random();
#if NET_RANDOM_TRNG
        test_get_random_no_trng_remembered();
#endif
    }
#if NET_RANDOM_TRNG
    // By name only: see test_get_random_trng
    if (only && !strcmp(only, "random-trng")) test_get_random_trng();
    if (only && !strcmp(only, "random-trng-dead")) test_get_random_trng_dead();
    if (only && !strcmp(only, "random-trng-quiet")) test_get_random_trng_quiet();
    if (only && !strcmp(only, "random-trng-health")) test_get_random_trng_health();
    if (only && !strcmp(only, "random-trng-pool")) test_get_random_trng_pool();
#endif
    if (!only || !strcmp(only, "udp-peer")) test_udp_peer();
    if (!only || !strcmp(only, "udp-local-any")) test_udp_local_any_host_is_receive_only();
    if (!only || !strcmp(only, "udp-local-flags")) test_udp_local_flags_follow_sockets();
    printf("Network target: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
