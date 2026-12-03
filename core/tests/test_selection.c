/* SPDX-License-Identifier: MIT */
#include "transport.h"
#include <assert.h>
#include <string.h>

int main(void) {
    struct upstream servers[3] = {0};
    struct pool_choice choice = {0}, reserve = {0};
    servers[0].health.latency_ms = 80;
    servers[1].health.latency_ms = 30;
    servers[2].health.latency_ms = 78;
    for (unsigned round = 0; round < 3; round++) {
        for (size_t i = 0; i < 3; i++)
            upstream_select(&choice, servers, 3, i, 30000 * round);
        assert(choice.index == 0);
    }
    upstream_select(&choice, servers, 3, 1, 90000);
    assert(choice.index == 1 && !strcmp(choice.reason, "latency"));
    servers[0].health.latency_ms = 1;
    for (unsigned i = 0; i < 12; i++)
        upstream_select(&choice, servers, 3, 0, 100000 + i);
    assert(choice.index == 1);
    upstream_select(&choice, servers, 3, 0, 210000);
    assert(choice.index == 0);
    servers[0].health.failed = true;
    upstream_select(&choice, servers, 3, SIZE_MAX, 210001);
    assert(choice.index == 1 && !strcmp(choice.reason, "failure"));
    servers[1].health.failed = servers[2].health.failed = true;
    upstream_select(&choice, servers, 3, SIZE_MAX, 210002);
    assert(choice.index == 1);
    upstream_select(&reserve, NULL, 0, SIZE_MAX, 210003);
    assert(reserve.index == 0 && !reserve.reason);
    struct upstream backups[2] = {0};
    backups[0].health.latency_ms = 80;
    backups[1].health.latency_ms = 72;
    for (unsigned round = 0; round < 6; round++) {
        upstream_select(&reserve, backups, 2, 0, round * 30000);
        upstream_select(&reserve, backups, 2, 1, round * 30000);
    }
    assert(reserve.index == 0 && !reserve.reason);
    backups[1].health.latency_ms = 12;
    for (unsigned round = 6; round < 12; round++)
        upstream_select(&reserve, backups, 2, 1, round * 30000);
    assert(reserve.index == 1 && !strcmp(reserve.reason, "latency"));
    assert(choice.index == 1 && !strcmp(choice.reason, "failure"));
    return 0;
}
