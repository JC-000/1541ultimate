/*
 * shortreq_test.c
 *
 * rpc_request_too_short() of the control module (cut out of its rpc_dispatch.c as it is): a
 * CMD_GET_RANDOM frame that does not hold its length is too short, so the dispatcher answers it
 * ESP_ERR_INVALID_ARG instead of running it from the stale rest of its buffer. A frame that
 * holds it is taken.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "rpc_calls.h"

typedef struct { uint8_t data[1600]; int bufnr; int size; } command_buf_t;

#include "shortreq_extract.c"

static int failures;
#define CHECK(cond, what) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __func__, __LINE__, what); failures++; } } while (0)

int main(void)
{
    static command_buf_t buf;
    rpc_header_t *hdr = (rpc_header_t *)buf.data;

    memset(buf.data, 0, sizeof(buf.data));
    hdr->command = CMD_GET_RANDOM;
    for (int size = 0; size < (int)sizeof(rpc_get_random_req); size++) {
        buf.size = size;
        CHECK(rpc_request_too_short(&buf), "a GET_RANDOM frame without its length is too short");
    }
    buf.size = sizeof(rpc_get_random_req);
    CHECK(!rpc_request_too_short(&buf), "a GET_RANDOM frame with its length is taken");
    buf.size = sizeof(rpc_get_random_req) + 10;
    CHECK(!rpc_request_too_short(&buf), "and so is a longer one");

    if (failures) {
        printf("shortreq: %d check(s) failed\n", failures);
        return 1;
    }
    printf("shortreq: all checks passed\n");
    return 0;
}
