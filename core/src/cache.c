/* SPDX-License-Identifier: MIT */
#include "cache.h"
#include <stdlib.h>
#include <string.h>

/* Ignore the transaction ID, retain all other question flags and EDNS options. */
static uint64_t key_hash(const uint8_t *data, size_t length) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 2; i < length; i++) {
        hash ^= data[i]; hash *= UINT64_C(1099511628211);
    }
    return hash;
}
int cache_init(struct dns_cache *cache, size_t capacity) {
    memset(cache, 0, sizeof(*cache));
    if (!capacity) return 0;
    if (capacity > 1000000) return -1;
    cache->items = calloc(capacity, sizeof(*cache->items));
    if (!cache->items) return -1;
    cache->capacity = capacity;
    return 0;
}
void cache_clear(struct dns_cache *cache) {
    for (size_t i = 0; i < cache->capacity; i++) {
        free(cache->items[i].wire);
        free(cache->items[i].upstream);
        memset(&cache->items[i], 0, sizeof(cache->items[i]));
    }
    cache->used = cache->cursor = 0;
}
void cache_prune(struct dns_cache *cache,time_t now) {
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->wire && (now<item->created || now>=item->expires)) {
            free(item->wire); free(item->upstream);
            memset(item,0,sizeof(*item)); cache->used--;
        }
    }
}
void cache_free(struct dns_cache *cache) {
    cache_clear(cache); free(cache->items); memset(cache, 0, sizeof(*cache));
}
static struct cache_item *find(struct dns_cache *cache, const uint8_t *query,
                               size_t size, uint64_t hash) {
    if (!cache->capacity || size < 12) return NULL;
    /* Four-way bounded lookup avoids linear scans at the default 4096 entries. */
    for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
        struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
        if (item->wire && item->hash == hash && item->key_size == size &&
            !memcmp(item->wire+2, query+2, size-2)) return item;
    }
    return NULL;
}
void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (!item) return;
    free(item->upstream);
    item->upstream=strdup(upstream ? upstream : "");
    item->origin=origin;
}
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    *origin=item && item->origin ? item->origin : "";
    *upstream=item && item->upstream ? item->upstream : "";
}
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now) {
    struct cache_item *item = find(cache, query, length, key_hash(query, length));
    if (!item || now < item->created || now >= item->expires) return 0;
    size_t size = item->size-item->key_size;
    memcpy(answer, item->wire+item->key_size, size);
    uint32_t ttl;
    if (dns_age(answer, size, (uint32_t)(now-item->created), &ttl)) return 0;
    dns_put16(answer, dns_u16(query));
    *answer_length = size;
    return 1;
}
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl) {
    if (!cache->capacity || length < 12 || answer_length < 12 ||
        length > DNS_MAX_PACKET || answer_length > DNS_MAX_PACKET) return 0;
    unsigned flags = dns_u16(answer+2), rcode = flags & 15;
    if ((flags & 0x0200) || (rcode != 0 && rcode != 3)) return 0;
    uint8_t *data = malloc(length+answer_length);
    if (!data) return -1;
    memcpy(data, query, length); memcpy(data+length, answer, answer_length);
    uint32_t ttl;
    if (dns_age(data+length, answer_length, 0, &ttl) || !ttl) { free(data); return 0; }
    if (ttl > max_ttl) ttl = max_ttl;
    if (!ttl) { free(data); return 0; }
    uint64_t hash = key_hash(query, length);
    struct cache_item *victim = find(cache, query, length, hash);
    if (!victim) {
        for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
            struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
            if (!victim || !item->wire || item->expires < victim->expires) victim = item;
            if (!item->wire || item->expires <= now) break;
        }
    }
    if (!victim) { free(data); return -1; }
    if (!victim->wire) cache->used++;
    free(victim->wire);
    free(victim->upstream);
    *victim = (struct cache_item){.wire=data,.size=length+answer_length,.key_size=length,
                                .hash=hash,.created=now,.expires=now+ttl};
    return 1;
}
