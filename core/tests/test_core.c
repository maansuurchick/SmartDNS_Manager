/* SPDX-License-Identifier: MIT */
#include "core.h"
#include "cache.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t question(uint8_t *packet, const char *name, uint16_t type) {
    memset(packet, 0, 512);
    dns_put16(packet, 123); dns_put16(packet+2, 256); dns_put16(packet+4, 1);
    size_t pos = 12;
    for (const char *start = name; *start;) {
        const char *dot = strchr(start, '.');
        size_t n = dot ? (size_t)(dot-start) : strlen(start);
        packet[pos++] = (uint8_t)n;
        memcpy(packet+pos, start, n); pos += n;
        start += n; if (*start) start++;
    }
    packet[pos++] = 0; dns_put16(packet+pos, type); dns_put16(packet+pos+2, 1);
    return pos+4;
}
int main(void) {
    char path[] = "/tmp/smartdns-c11-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *file = fdopen(fd, "w");
    assert(file);
    fputs("# smartdns-owner dual.test subscription\n"
          "# smartdns-group dual.test auto:001\n"
          "# smartdns-group *.test zone\n"
          "# smartdns-group-dns zone tls://dns.example\n"
          "# smartdns-exclude allowed.deep.test\n"
          "# smartdns-exclude *.except.deep.test\n"
          "1.1.1.1 dual.test\n2606:4700:4700::1111 dual.test\n"
          "9.9.9.9 *.deep.test\n8.8.8.8 *.test\n", file);
    assert(fclose(file) == 0);
    struct host_table table = {0};
    char error[256] = {0};
    assert(hosts_load(path, &table, error, sizeof(error)) == 0);
    assert(!strcmp(hosts_metadata(&table, "dual.test", 'o'), "subscription"));
    const char *group = NULL;
    assert(!strcmp(hosts_route(&table, "site.test", &group), "tls://dns.example"));
    assert(!strcmp(group, "zone"));
    assert(!hosts_route(&table, "test", &group));
    const struct { const char *name; uint16_t type; int handled; unsigned answers; } cases[] = {
        {"dual.test", 1, 1, 1}, {"dual.test", 28, 1, 1}, {"dual.test", 65, 1, 0},
        {"one.deep.test", 1, 1, 1}, {"deep.test", 1, 1, 1},
        {"allowed.deep.test", 1, 0, 0}, {"x.except.deep.test", 28, 0, 0},
        {"test", 1, 0, 0}, {"outside.example", 1, 0, 0},
    };
    uint8_t query[512], answer[512];
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        size_t n = question(query, cases[i].name, cases[i].type), size = 0;
        const char *rule, *exclude;
        int found = hosts_answer(&table, query, n, answer, sizeof(answer), &size, &rule, &exclude);
        assert(found == cases[i].handled);
        if (found) {
            assert(dns_u16(answer+6) == cases[i].answers);
            uint32_t ttl;
            assert(dns_age(answer, size, 5, &ttl) == 0);
            if (cases[i].answers) assert(ttl == 60);
        }
    }
    for (size_t n = 0; n < 12; n++) {
        struct dns_question q;
        assert(dns_question(query, n, &q) == -1);
    }
    query[12] = 0xc0; query[13] = 12;
    struct dns_question q;
    assert(dns_question(query, 14, &q) == -1);
    file = fopen(path, "w");
    assert(file); fputs("bad-address bad.test\n", file); fclose(file);
    struct host_table rejected = {0};
    assert(hosts_load(path, &rejected, error, sizeof(error)) == -1);
    assert(table.count == 4);
    hosts_free(&table); unlink(path);
    struct dns_cache cache;
    assert(cache_init(&cache, 2) == 0);
    size_t query_size = question(query, "cache.test", 1);
    memcpy(answer, query, query_size);
    dns_put16(answer+2, 0x8180); dns_put16(answer+6, 1);
    size_t pos = query_size;
    dns_put16(answer+pos, 0xc00c); dns_put16(answer+pos+2, 1);
    dns_put16(answer+pos+4, 1); dns_put32(answer+pos+6, 60);
    dns_put16(answer+pos+10, 4); memset(answer+pos+12, 1, 4);
    assert(cache_store(&cache, query, query_size, answer, pos+16, 100, 86400) == 1);
    dns_put16(query, 456);
    size_t cached_size = 0;
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 110) == 1);
    assert(dns_u16(answer) == 456 && dns_u32(answer+pos+6) == 50);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 160) == 0);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 99) == 0);
    cache_clear(&cache);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 110) == 0);

    /* A negative AAAA reply with a literal dot in one SOA mailbox label. */
    static const uint8_t negative_aaaa[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x06, 0x6e, 0x6f, 0x74, 0x69, 0x66, 0x79, 0x04, 0x61, 0x74, 0x6f, 0x6c,
        0x02, 0x72, 0x75, 0x00, 0x00, 0x1c, 0x00, 0x01, 0xc0, 0x13, 0x00, 0x06,
        0x00, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x2b, 0x06, 0x6e, 0x73, 0x33,
        0x2d, 0x6c, 0x32, 0x03, 0x6e, 0x69, 0x63, 0xc0, 0x18, 0x07, 0x69, 0x74,
        0x2e, 0x61, 0x74, 0x6f, 0x6c, 0xc0, 0x13, 0x78, 0x3a, 0x6b, 0x06, 0x00,
        0x00, 0x05, 0xa0, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x12, 0x75, 0x00, 0x00,
        0x00, 0x02, 0x58,
    };
    struct dns_question negative_question;
    assert(!dns_question(negative_aaaa, sizeof(negative_aaaa), &negative_question));
    assert(negative_question.type == 28 && dns_u16(negative_aaaa + 6) == 0);
    assert(!dns_validate(negative_aaaa, sizeof(negative_aaaa)));
    memcpy(query, negative_aaaa, negative_question.end);
    dns_put16(query + 2, 0x0100);
    dns_put16(query + 8, 0);
    assert(cache_store(&cache, query, negative_question.end, negative_aaaa,
                       sizeof(negative_aaaa), 100, 86400) == 1);
    assert(cache_get(&cache, query, negative_question.end, answer, &cached_size, 105) == 1);
    assert(dns_u32(answer + negative_question.end + 6) == 185);
    assert(!cache_get(&cache, query, negative_question.end, answer, &cached_size, 290));
    assert(dns_validate(negative_aaaa, sizeof(negative_aaaa) - 1) == -1);
    cache_free(&cache);
    assert(hosts_load("builtin", &table, error, sizeof(error)) == 0);
    assert(table.count > 0);
    hosts_free(&table);
    puts("C11 DNS wire, IPv4/IPv6 HOSTS, wildcard precedence, exclusions and invalid reload passed");
    return 0;
}
