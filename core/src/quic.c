/* SPDX-License-Identifier: MIT
 * ngtcp2 callback integration is based on its MIT simple-client example.
 * The original copyright notice is in LICENSE.ngtcp2-example.
 */
#include "transport.h"
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct stream_request {
    struct stream_request *next;
    int64_t id;
    uint8_t *tx, *rx;
    size_t tx_size, sent, rx_size, rx_capacity;
    bool complete, closed, released;
};
struct quic_state {
    ngtcp2_crypto_conn_ref reference;
    ngtcp2_conn *conn;
    ngtcp2_crypto_ossl_ctx *crypto;
    SSL *ssl;
    int fd;
    struct sockaddr_storage local, remote;
    socklen_t local_size, remote_size;
    struct stream_request *requests, *active;
    size_t pending;
};
static uint64_t timestamp(void) { return dns_now_ms()*NGTCP2_MILLISECONDS; }
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *reference) {
    struct quic_state *state=reference->user_data;
    return state->conn;
}
static void random_bytes(uint8_t *data,size_t size,const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    if (RAND_bytes(data,(int)size)!=1) abort();
}
static int connection_id(ngtcp2_conn *conn,ngtcp2_cid *cid,uint8_t *token,size_t size,void *user) {
    (void)conn; (void)user;
    if (RAND_bytes(cid->data,(int)size)!=1 ||
        RAND_bytes(token,NGTCP2_STATELESS_RESET_TOKENLEN)!=1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen=size; return 0;
}
static int receive_stream(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t offset,
                          const uint8_t *data,size_t size,void *user,void *stream_user) {
    (void)user;
    struct stream_request *request=stream_user;
    if (!request || id!=request->id || offset!=request->rx_size ||
        size>DNS_MAX_PACKET+2-request->rx_size) return NGTCP2_ERR_CALLBACK_FAILURE;
    size_t needed=request->rx_size+size;
    if (needed>request->rx_capacity) {
        size_t capacity=needed<512 ? 512 : needed;
        void *buffer=realloc(request->rx,capacity);
        if (!buffer) return NGTCP2_ERR_CALLBACK_FAILURE;
        request->rx=buffer; request->rx_capacity=capacity;
    }
    if (size) memcpy(request->rx+request->rx_size,data,size);
    request->rx_size+=size;
    ngtcp2_conn_extend_max_stream_offset(conn,id,size);
    ngtcp2_conn_extend_max_offset(conn,size);
    if (flags&NGTCP2_STREAM_DATA_FLAG_FIN) request->complete=true;
    return 0;
}
static int stream_closed(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t error,
                         void *user,void *stream_user) {
    (void)conn; (void)flags; (void)id; (void)error; (void)user;
    struct stream_request *request=stream_user;
    if (request) request->closed=true;
    return 0;
}
static void collect_requests(struct quic_state *state) {
    struct stream_request **cursor=&state->requests;
    while (*cursor) {
        struct stream_request *request=*cursor;
        if (request==state->active || !request->released || !request->closed) {
            cursor=&request->next;
            continue;
        }
        *cursor=request->next;
        free(request->tx); free(request->rx); free(request);
        state->pending--;
    }
}
void doq_close(void *opaque) {
    struct quic_state *state=opaque;
    if (!state) return;
    if (state->conn) ngtcp2_conn_del(state->conn);
    if (state->crypto) ngtcp2_crypto_ossl_ctx_del(state->crypto);
    SSL_free(state->ssl);
    if (state->fd>=0) close(state->fd);
    struct stream_request *request=state->requests;
    while (request) {
        struct stream_request *next=request->next;
        free(request->tx); free(request->rx); free(request);
        request=next;
    }
    free(state);
}
static struct quic_state *create_connection(struct upstream *server,const char *ip) {
    struct quic_state *state=calloc(1,sizeof(*state));
    if (!state) return NULL;
    state->fd=-1;
    struct addrinfo hints={0},*address=NULL;
    hints.ai_flags=AI_NUMERICHOST|AI_NUMERICSERV; hints.ai_socktype=SOCK_DGRAM;
    if (getaddrinfo(ip,server->port,&hints,&address)) goto failed;
    state->remote_size=address->ai_addrlen;
    memcpy(&state->remote,address->ai_addr,address->ai_addrlen);
    state->fd=socket(address->ai_family,SOCK_DGRAM,0);
    freeaddrinfo(address);
    if (state->fd<0 || fcntl(state->fd,F_SETFL,O_NONBLOCK) ||
        connect(state->fd,(struct sockaddr *)&state->remote,state->remote_size)) goto failed;
    state->local_size=sizeof(state->local);
    if (getsockname(state->fd,(struct sockaddr *)&state->local,&state->local_size)) goto failed;
    state->ssl=SSL_new(transport_tls_context());
    if (!state->ssl || ngtcp2_crypto_ossl_ctx_new(&state->crypto,state->ssl) ||
        ngtcp2_crypto_ossl_configure_client_session(state->ssl)) goto failed;
    state->reference.get_conn=get_conn; state->reference.user_data=state;
    SSL_set_app_data(state->ssl,&state->reference);
    SSL_set_connect_state(state->ssl);
    const uint8_t alpn[]={3,'d','o','q'};
    if (SSL_set_alpn_protos(state->ssl,alpn,sizeof(alpn))) goto failed;
    uint8_t numeric[16];
    if (inet_pton(AF_INET,server->host,numeric)==1 || inet_pton(AF_INET6,server->host,numeric)==1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(state->ssl),server->host)) goto failed;
    } else if (!SSL_set1_host(state->ssl,server->host) ||
               !SSL_set_tlsext_host_name(state->ssl,server->host)) goto failed;
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    ngtcp2_callbacks callbacks={0};
    callbacks.client_initial=ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data=ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt=ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt=ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask=ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data=receive_stream;
    callbacks.stream_close=stream_closed;
    callbacks.recv_retry=ngtcp2_crypto_recv_retry_cb;
    callbacks.rand=random_bytes;
    callbacks.get_new_connection_id=connection_id;
    callbacks.update_key=ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx=ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx=ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data=ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation=ngtcp2_crypto_version_negotiation_cb;
    ngtcp2_cid destination={0},source={0};
    destination.datalen=NGTCP2_MIN_INITIAL_DCIDLEN; source.datalen=8;
    if (RAND_bytes(destination.data,(int)destination.datalen)!=1 ||
        RAND_bytes(source.data,(int)source.datalen)!=1) goto failed;
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts=timestamp();
    settings.handshake_timeout=2*NGTCP2_SECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local=DNS_MAX_PACKET+2;
    params.initial_max_data=2*(DNS_MAX_PACKET+2);
    params.max_idle_timeout=30*NGTCP2_SECONDS;
    params.active_connection_id_limit=2;
    if (ngtcp2_conn_client_new(&state->conn,&destination,&source,&path,NGTCP2_PROTO_VER_V1,
                              &callbacks,&settings,&params,NULL,state)) goto failed;
    ngtcp2_conn_set_tls_native_handle(state->conn,state->crypto);
    if (!server->short_idle) ngtcp2_conn_set_keep_alive_timeout(state->conn,10*NGTCP2_SECONDS);
    return state;
failed:
    doq_close(state); return NULL;
}
static int write_packets(struct quic_state *state,uint64_t deadline) {
    for (unsigned i=0;i<64;i++) {
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info info={0};
        uint8_t packet[1280];
        struct stream_request *request=state->active;
        ngtcp2_vec data={NULL,0};
        int64_t id=-1;
        uint32_t flags=0;
        if (request && request->id>=0 && request->sent<request->tx_size) {
            data.base=request->tx+request->sent;
            data.len=request->tx_size-request->sent;
            id=request->id; flags=NGTCP2_WRITE_STREAM_FLAG_FIN;
        }
        ngtcp2_ssize consumed=-1;
        ngtcp2_ssize size=ngtcp2_conn_writev_stream(state->conn,&path.path,&info,
            packet,sizeof(packet),&consumed,flags,id,&data,data.len ? 1 : 0,timestamp());
        if (size<0) return -1;
        if (consumed>0 && request) request->sent+=(size_t)consumed;
        if (!size) return 0;
        for (;;) {
            ssize_t sent=send(state->fd,packet,(size_t)size,0);
            if (sent==size) break;
            if (sent<0 && errno==EINTR) continue;
            if (sent<0 && (errno==EAGAIN || errno==EWOULDBLOCK) &&
                !dns_wait(state->fd,POLLOUT,deadline)) continue;
            return -1;
        }
    }
    return 0;
}
static int read_packets(struct quic_state *state) {
    uint8_t packet[65536];
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    for (unsigned i=0;i<64;i++) {
        ssize_t size=recv(state->fd,packet,sizeof(packet),0);
        if (size<0 && errno==EINTR) continue;
        if (size<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
        if (size<=0) return -1;
        ngtcp2_pkt_info info={0};
        if (ngtcp2_conn_read_pkt(state->conn,&path,&info,packet,(size_t)size,timestamp())) return -1;
    }
    return 0;
}
void doq_maintain(struct upstream *server) {
    struct quic_state *state=server->quic;
    if (!state) return;
    if (read_packets(state) ||
        (ngtcp2_conn_get_expiry(state->conn)<=timestamp() &&
         ngtcp2_conn_handle_expiry(state->conn,timestamp())) ||
        write_packets(state,dns_now_ms()+20)) {
        doq_close(state); server->quic=NULL;
        return;
    }
    collect_requests(state);
}
int doq_exchange(struct upstream *server,const char *ip,const uint8_t *query,size_t length,
                 uint8_t *answer,size_t *answer_length,uint64_t deadline) {
    struct quic_state *state=server->quic;
    if (state && (state->pending>=64 || ngtcp2_conn_get_expiry(state->conn)<=timestamp())) {
        if (state->pending>=64 || ngtcp2_conn_handle_expiry(state->conn,timestamp())) {
            doq_close(state); server->quic=NULL; state=NULL;
        }
    }
    if (!state) {
        state=create_connection(server,ip);
        if (!state) return -1;
        server->quic=state;
    }
    struct stream_request *request=calloc(1,sizeof(*request));
    if (!request) return -1;
    request->tx=malloc(length+2);
    if (!request->tx) { free(request); return -1; }
    request->id=-1; request->tx_size=length+2;
    dns_put16(request->tx,(uint16_t)length); memcpy(request->tx+2,query,length);
    dns_put16(request->tx+2,0);
    request->next=state->requests; state->requests=request;
    state->pending++; state->active=request;
    while (!request->complete && !request->closed && dns_now_ms()<deadline && !dns_cancelled()) {
        if (request->id<0) {
            int result=ngtcp2_conn_open_bidi_stream(state->conn,&request->id,request);
            if (result && result!=NGTCP2_ERR_STREAM_ID_BLOCKED) goto failed;
        }
        if (write_packets(state,deadline)) goto failed;
        uint64_t now=timestamp(),expiry=ngtcp2_conn_get_expiry(state->conn);
        if (expiry<=now) {
            if (ngtcp2_conn_handle_expiry(state->conn,now)) goto failed;
            continue;
        }
        uint64_t wait=(expiry-now)/NGTCP2_MILLISECONDS;
        if (wait>50) wait=50;
        uint64_t current=dns_now_ms();
        if (current>=deadline) break;
        uint64_t remaining=deadline-current;
        if (wait>remaining) wait=remaining;
        struct pollfd fd={state->fd,POLLIN,0};
        int ready=poll(&fd,1,(int)wait);
        if (ready<0 && errno!=EINTR) goto failed;
        if (ready>0 && read_packets(state)) goto failed;
        collect_requests(state);
    }
    if (!request->complete || request->rx_size<14 ||
        dns_u16(request->rx)!=request->rx_size-2 || dns_u16(request->rx+2)!=0) goto failed;
    *answer_length=request->rx_size-2;
    memcpy(answer,request->rx+2,*answer_length);
    dns_put16(answer,dns_u16(query));
    request->released=true; state->active=NULL;
    /* Flush the FIN acknowledgement before the connection becomes idle. */
    if (write_packets(state,deadline)) goto failed;
    collect_requests(state);
    return 0;
failed:
    doq_close(state); server->quic=NULL; return -1;
}
