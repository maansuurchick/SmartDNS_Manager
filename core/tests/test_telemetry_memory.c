/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SDM_CLANG_ASAN 1
#endif
#endif

static long resident_kib(void) {
    FILE *file = fopen("/proc/self/status", "r");
    if (!file) return -1;
    char line[256]; long rss = -1;
    while (fgets(line, sizeof(line), file))
        if (sscanf(line, "VmRSS: %ld", &rss) == 1) break;
    fclose(file); return rss;
}
int main(void) {
    struct telemetry t;
    telemetry_init(&t);
    t.logging = true;
    for (unsigned i = 0; i < 512; i++) {
        struct json_object *event = json_object_new_object();
        char domain[64]; snprintf(domain, sizeof(domain), "domain-%u.test", i);
        json_string(event,"domain",domain); json_string(event,"peer","192.168.1.1");
        json_string(event,"path","cache"); json_string(event,"rcode","NOERROR");
        json_string(event,"type","A");
        telemetry_record(&t,event); json_object_put(event);
    }
    long baseline = -1;
    for (unsigned i = 0; i < 5100; i++) {
        struct json_object *snapshot = telemetry_snapshot(&t,50,0,"","");
        const char *wire = json_object_to_json_string_ext(snapshot, JSON_C_TO_STRING_PLAIN);
        if (!wire || strlen(wire) < 1000) return 2;
        struct json_object *parsed = json_tokener_parse(wire);
        if (!parsed) return 3;
        json_object_put(parsed); json_object_put(snapshot);
        if (i == 999) baseline = resident_kib();
    }
    long final = resident_kib();
    telemetry_clear(&t);
    long allowance = 1024;
#if defined(__SANITIZE_ADDRESS__) || defined(SDM_CLANG_ASAN)
    /* ASan's allocation metadata/shadow pages are outside the release heap. */
    allowance = 4096;
#endif
    if (baseline < 0 || final < 0 || final - baseline > allowance) {
        fprintf(stderr,"Repeated JSON snapshots grow RSS: %ld -> %ld KiB\n",baseline,final);
        return 1;
    }
    printf("5100 JSON snapshots: RSS %ld -> %ld KiB; stable\n",baseline,final);
    return 0;
}
