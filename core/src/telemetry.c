/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool ai_recent_failures(const struct ai_failures *f, uint64_t now) {
    return f && f->times[0] && f->times[2] - f->times[0] <= 60000 &&
           now - f->times[2] <= 60000;
}

void ai_note_reply(struct ai_failures **slot, const struct dns_question *q, int rcode, uint64_t now) {
    if (q->class_id != 1 || (q->type != 1 && q->type != 28 && q->type != 64 && q->type != 65))
        return;
    struct ai_failures *f = *slot;
    if (rcode != -1 && rcode != 2 && rcode != 5) {
        if (f && (now - f->times[2] > 60000 ||
                  (q->type == f->type && !strcmp(q->name, f->name)))) {
            free(f);
            *slot = NULL;
        }
        return;
    }
    if (strpbrk(q->name, "*:/") || !*q->name) return;
    if (!f && !(f = *slot = calloc(1, sizeof(*f)))) return;
    f->times[0] = f->times[1];
    f->times[1] = f->times[2];
    f->times[2] = now;
    snprintf(f->name, sizeof(f->name), "%s", q->name);
    f->type = q->type;
}

void json_string(struct json_object *o, const char *key, const char *value) {
    json_object_object_add(o,key,json_object_new_string(value ? value : ""));
}
void json_number(struct json_object *o, const char *key, int64_t value) {
    json_object_object_add(o,key,json_object_new_int64(value));
}
void json_timestamp(struct json_object *o, const char *key, time_t value) {
    if (!value) { json_string(o,key,"0001-01-01T00:00:00Z"); return; }
    struct tm tm;
    char text[32];
    if (!gmtime_r(&value,&tm) || !strftime(text,sizeof(text),"%Y-%m-%dT%H:%M:%SZ",&tm)) text[0]=0;
    json_string(o,key,text);
}
void telemetry_init(struct telemetry *t) {
    memset(t,0,sizeof(*t)); t->started=time(NULL);
}
void telemetry_clear(struct telemetry *t) {
    for (size_t i=0;i<512;i++) {
        if (t->events[i]) json_object_put(t->events[i]);
        t->events[i]=NULL;
    }
    t->next=t->used=0;
}
static const char *path_names[]={"hosts","cache","upstream","fallback","gateway","gateway_fallback","ntp","group"};
static const char *type_names[]={"A","AAAA","PTR","HTTPS","SVCB","MX","CNAME","NS","SOA",
    "TXT","SRV","DS","DNSKEY","RRSIG","CAA","ANY","OPT","OTHER"};
static const uint16_t type_numbers[]={1,28,12,65,64,15,5,2,6,16,33,43,48,46,257,255,41};
static const char *type_name(uint16_t type) {
    for (size_t i=0;i<sizeof(type_numbers)/sizeof(type_numbers[0]);i++)
        if (type_numbers[i]==type) return type_names[i];
    return "OTHER";
}
struct json_object *telemetry_event(const uint8_t *query,size_t query_size,
    const uint8_t *answer,size_t size,const char *path,const char *rule,
    const char *source,const char *group,const char *upstream,
    const char *peer,bool diagnostic,double milliseconds) {
    struct dns_question q;
    if (dns_question(query,query_size,&q)) return NULL;
    struct json_object *event=json_object_new_object();
    if (!event) return NULL;
    json_timestamp(event,"time",time(NULL));
    json_string(event,"domain",q.name); json_string(event,"type",type_name(q.type));
    json_string(event,"path",path); json_string(event,"rule",rule);
    json_string(event,"source",source); json_string(event,"group",group);
    json_string(event,"upstream",upstream); json_string(event,"peer",peer);
    json_object_object_add(event,"diagnostic",json_object_new_boolean(diagnostic));
    json_object_object_add(event,"milliseconds",json_object_new_double(milliseconds));
    unsigned code=size>=12 ? dns_u16(answer+2)&15 : 2;
    const char *names[]={"NOERROR","FORMERR","SERVFAIL","NXDOMAIN","NOTIMP","REFUSED"};
    json_string(event,"rcode",code<6 ? names[code] : "OTHER");
    struct json_object *answers=json_object_new_array();
    json_object_object_add(event,"answers",answers);
    struct dns_question reply;
    if (size<12 || dns_question(answer,size,&reply)) return event;
    size_t pos=reply.end;
    for (unsigned i=0;i<dns_u16(answer+6) && json_object_array_length(answers)<16;i++) {
        char name[DNS_MAX_NAME],ip[INET6_ADDRSTRLEN];
        if (dns_name(answer,size,&pos,name) || pos+10>size) break;
        unsigned type=dns_u16(answer+pos),length=dns_u16(answer+pos+8);
        pos+=10;
        if (pos+length>size) break;
        if ((type==1 && length==4) || (type==28 && length==16)) {
            if (inet_ntop(type==1 ? AF_INET : AF_INET6,answer+pos,ip,sizeof(ip)))
                json_object_array_add(answers,json_object_new_string(ip));
        } else if (type==5) {
            size_t target=pos;
            if (!dns_name(answer,size,&target,name)) {
                char cname[DNS_MAX_NAME+7];
                snprintf(cname,sizeof(cname),"CNAME %s",name);
                json_object_array_add(answers,json_object_new_string(cname));
            }
        }
        pos+=length;
    }
    return event;
}
void telemetry_record(struct telemetry *t,struct json_object *event) {
    if (!event) return;
    bool diagnostic=json_object_get_boolean(json_object_object_get(event,"diagnostic"));
    const char *domain=json_object_get_string(json_object_object_get(event,"domain"));
    bool marker=domain && dns_service_marker(domain);
    if (marker) return;
    json_number(event,"id",++t->sequence);
    if (!diagnostic && !marker) {
        const char *path=json_object_get_string(json_object_object_get(event,"path"));
        const char *code=json_object_get_string(json_object_object_get(event,"rcode"));
        const char *type=json_object_get_string(json_object_object_get(event,"type"));
        t->total++;
        t->duration+=json_object_get_double(json_object_object_get(event,"milliseconds"));
        bool failed=!strcmp(code,"SERVFAIL") || !strcmp(code,"REFUSED") || !strcmp(code,"FORMERR");
        bool local=!strcmp(path,"hosts"),cached=!strcmp(path,"cache");
        t->errors+=failed; t->local+=local; t->cached+=cached; t->remote+=!local&&!cached;
        t->type_a+=!strcmp(type,"A"); t->type_aaaa+=!strcmp(type,"AAAA");
        t->type_other+=strcmp(type,"A")!=0 && strcmp(type,"AAAA")!=0;
        for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
            if (!strcmp(path,path_names[i])) t->paths[i]++;
        for (size_t i=0;i<18;i++) if (!strcmp(type,type_names[i])) t->types[i]++;
        time_t minute=time(NULL)/60;
        struct telemetry_bucket *b=&t->buckets[(size_t)minute%1440];
        if (b->minute!=minute) { memset(b,0,sizeof(*b)); b->minute=minute; }
        b->total++; b->errors+=failed; b->local+=local; b->cache+=cached; b->remote+=!local&&!cached;
    }
    if (t->logging) {
        if (t->events[t->next]) json_object_put(t->events[t->next]);
        t->events[t->next]=json_object_get(event);
        t->next=(t->next+1)%512;
        if (t->used<512) t->used++;
    }
}
struct json_object *telemetry_snapshot(struct telemetry *t,int limit,int offset,
                                      const char *search,const char *path) {
    struct json_object *out=json_object_new_object(), *rows=json_object_new_array();
    struct json_object *paths=json_object_new_object(), *types=json_object_new_object();
    struct json_object *buckets=json_object_new_array(), *top=json_object_new_object();
    json_object_object_add(out,"rows",rows); json_object_object_add(out,"paths",paths);
    json_object_object_add(out,"types",types); json_object_object_add(out,"buckets",buckets);
    json_object_object_add(out,"top_domains",top);
    json_timestamp(out,"started",t->started);
    json_number(out,"uptime_seconds",time(NULL)-t->started);
    json_number(out,"total",t->total); json_number(out,"errors",t->errors);
    json_number(out,"capacity",512); json_number(out,"retained",t->used);
    json_number(out,"offset",offset); json_number(out,"limit",limit);
    json_object_object_add(out,"logging",json_object_new_boolean(t->logging));
    json_object_object_add(out,"mean_ms",json_object_new_double(t->total ? t->duration/t->total : 0));
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        json_number(paths,path_names[i],t->paths[i]);
    for (size_t i=0;i<18;i++) if (t->types[i]) json_number(types,type_names[i],t->types[i]);
    int count=0;
    for (size_t i=0;limit>0 && i<t->used;i++) {
        struct json_object *event=t->events[(t->next+511-i)%512];
        const char *domain=json_object_get_string(json_object_object_get(event,"domain"));
        const char *peer=json_object_get_string(json_object_object_get(event,"peer"));
        const char *event_path=json_object_get_string(json_object_object_get(event,"path"));
        if (!json_object_get_boolean(json_object_object_get(event,"diagnostic"))) {
            int64_t n=json_object_get_int64(json_object_object_get(top,domain));
            json_number(top,domain,n+1);
        }
        if ((*search && !strstr(domain,search) && !strstr(peer,search)) ||
            (*path && strcmp(path,event_path))) continue;
        if (count>=offset && json_object_array_length(rows)<(size_t)limit) {
            struct json_object *copy=NULL;
            if (!json_object_deep_copy(event,&copy,NULL)) json_object_array_add(rows,copy);
        }
        count++;
    }
    json_number(out,"filtered",count);
    time_t now=time(NULL)/60;
    for (int i=1439;i>=0;i--) {
        const struct telemetry_bucket *b=&t->buckets[(size_t)(now-i)%1440];
        if (b->minute!=now-i || !b->total) continue;
        struct json_object *o=json_object_new_object();
        json_number(o,"minute",b->minute); json_number(o,"total",b->total);
        json_number(o,"local",b->local); json_number(o,"cache",b->cache);
        json_number(o,"remote",b->remote); json_number(o,"errors",b->errors);
        json_object_array_add(buckets,o);
    }
    return out;
}
