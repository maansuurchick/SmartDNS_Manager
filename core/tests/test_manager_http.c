/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include "../../manager/src/net.c"

static void check(const char *response, const char *expected) {
  int pair[2], code = 0;
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(write(pair[0], response, strlen(response)) == (ssize_t)strlen(response));
  close(pair[0]);
  struct buffer body = {0};
  int result = http_receive(pair[1], NULL, dns_now_ms() + 1000, &body,
                            NULL, &code, 1024, false);
  if (expected) {
    assert(!result && code == 200 && body.size == strlen(expected));
    assert(!memcmp(body.data, expected, body.size));
  } else {
    assert(result);
  }
  free(body.data);
  close(pair[1]);
}
int main(void) {
  const char upper[] = "\xef\xbb\xbf \r\n<HTML lang=\"ru\">";
  const char doctype[] = " \t<!DOCTYPE HTML PUBLIC \"fixture\">";
  const char commented[] = "# <html> in a comment\n1.1.1.1 example.test\n";
  assert(html_response(upper, sizeof(upper) - 1));
  assert(html_response(doctype, sizeof(doctype) - 1));
  assert(!html_response(commented, sizeof(commented) - 1));
  assert(!html_response("<htmlish>", sizeof("<htmlish>") - 1));
  struct upstream upstream;
  assert(upstream_init(&upstream, "https://resolver.example?x/path"));
  assert(upstream_init(&upstream, "h3://resolver.example?x/path"));
  assert(!upstream_init(&upstream, "https://resolver.example/dns-query?x=1"));
  assert(!strcmp(upstream.host, "resolver.example") &&
         !strcmp(upstream.path, "/dns-query?x=1"));
  upstream_free(&upstream);
  assert(!m_source_url("https://resolver.example?x=1", &upstream));
  assert(!strcmp(upstream.path, "/?x=1"));
  upstream_free(&upstream);
  check("HTTP/1.1 200 OK\r\n\r\nrow\r\nContent-Length: 1\r\n",
        "row\r\nContent-Length: 1\r\n");
  check("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ntest", NULL);
  const char prefix[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  char wire[256];
  snprintf(wire, sizeof(wire), "%s3\r\none\r\n3;ext=x\r\ntwo\r\n0\r\nTag: end\r\n\r\n", prefix);
  check(wire, "onetwo");
  snprintf(wire, sizeof(wire), "%s3\r\none\r\n0\r\n", prefix);
  check(wire, NULL);
  snprintf(wire, sizeof(wire), "%s0\r\n\r\n", prefix);
  check(wire, "");
  return 0;
}
