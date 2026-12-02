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
