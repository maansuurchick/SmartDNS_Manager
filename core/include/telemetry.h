/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_TELEMETRY_H
#define SMARTDNS_TELEMETRY_H
#include "core.h"
#include <json-c/json.h>
#include <time.h>
struct telemetry_bucket {
    time_t minute;
    uint64_t total, local, cache, remote, errors;
};
struct ai_failures {
    uint64_t times[3];
    char name[DNS_MAX_NAME];
    uint16_t type;
};
void ai_note_reply(struct ai_failures **, const struct dns_question *, int, uint64_t);
bool ai_recent_failures(const struct ai_failures *, uint64_t);
struct telemetry {
    struct json_object *events[512];
    struct telemetry_bucket buckets[1440];
    uint64_t sequence, total, errors, local, cached, remote;
    uint64_t type_a, type_aaaa, type_other;
    uint64_t paths[8],types[18];
    double duration;
    size_t next, used;
    bool logging;
    time_t started;
};
void telemetry_init(struct telemetry *t);
void telemetry_clear(struct telemetry *t);
struct json_object *telemetry_event(const uint8_t *query, size_t query_size,
    const uint8_t *answer, size_t size, const char *path, const char *rule,
    const char *source, const char *group, const char *upstream,
    const char *peer, bool diagnostic, double milliseconds);
void telemetry_record(struct telemetry *t, struct json_object *event);
struct json_object *telemetry_snapshot(struct telemetry *t, int limit, int offset,
                                      const char *search, const char *path);
void json_string(struct json_object *object, const char *key, const char *value);
void json_number(struct json_object *object, const char *key, int64_t value);
void json_timestamp(struct json_object *object, const char *key, time_t value);
#endif
