/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_CACHE_H
#define SMARTDNS_CACHE_H
#include "core.h"
#include <time.h>
struct cache_item {
    uint8_t *wire;
    size_t size, key_size;
    uint64_t hash;
    time_t created, expires;
    char *upstream;
    const char *origin;
};
struct dns_cache {
    struct cache_item *items;
    size_t capacity, cursor, used;
};
int cache_init(struct dns_cache *cache, size_t capacity);
void cache_clear(struct dns_cache *cache);
void cache_free(struct dns_cache *cache);
void cache_prune(struct dns_cache *cache,time_t now);
void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream);
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream);
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now);
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl);
#endif
