/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_CORE_H
#define SMARTDNS_CORE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNS_MAX_PACKET 65535
#define DNS_MAX_NAME 254
#define DNS_AI_SERVICE_MASK 7U
#define DNS_AI_PROFILE_COUNT 40U
#define DNS_AI_STATE_LIMIT (384U << 10)
unsigned dns_ai_profile(const char *text);

struct dns_question {
    char name[DNS_MAX_NAME];
    uint16_t type, class_id;
    size_t end;
};
uint16_t dns_u16(const uint8_t *p);
uint32_t dns_u32(const uint8_t *p);
void dns_put16(uint8_t *p, uint16_t n);
void dns_put32(uint8_t *p, uint32_t n);
/* With no output buffer, validate the wire name without converting its labels to text. */
int dns_name(const uint8_t *packet, size_t length, size_t *offset,
             char name[DNS_MAX_NAME]);
int dns_question(const uint8_t *packet, size_t length, struct dns_question *q);
size_t dns_make_question(uint8_t packet[512], const char *name, uint16_t type, uint16_t id);
int dns_age(uint8_t *packet, size_t length, uint32_t age, uint32_t *ttl);
int dns_validate(const uint8_t *packet,size_t length);
size_t dns_udp_limit(const uint8_t *packet,size_t length);
bool dns_service_marker(const char *name);
bool dns_public_address(const char *address);

struct host_row {
    char *name;
    uint8_t address[16];
    uint8_t family;
};
struct host_meta {
    char *name, *value;
    char kind;
};
struct host_table {
    struct host_row *rows;
    size_t count;
    struct host_meta *meta;
    size_t meta_count;
    char *text;
    bool local_disabled;
    uint64_t ai_profiles;
    char *ai_routes[DNS_AI_PROFILE_COUNT];
};
int hosts_load(const char *path, struct host_table *out, char *error, size_t capacity);
void hosts_free(struct host_table *table);
/* 1 = local reply, 0 = upstream required, -1 = malformed packet or no space. */
int hosts_answer(const struct host_table *table, const uint8_t *query, size_t length,
                 uint8_t *reply, size_t capacity, size_t *reply_length,
                 const char **rule, const char **exclusion);
const char *hosts_metadata(const struct host_table *table, const char *name, char kind);
const char *hosts_exclusion(const struct host_table *table,const char *name);
const char *hosts_route(const struct host_table *table, const char *name, const char **group);
#endif
