// Passive keepalive: data that gets no answer within 10 s is acknowledged with an empty packet.
// Without it the other end takes the session for dead after 15 s and starts a new handshake.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/inet_chksum.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "crypto.h"
#include "wireguard.h"
#include "wireguard-platform.h"
#include "wireguardif.h"

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", test, __LINE__, #c); failed = 1; } } while (0)
#define KEEPALIVE_LEN 32

static const char *test;
static int failed;
static uint32_t now = 1000;

u32_t sys_now(void) { return now; }
uint32_t wireguard_sys_now() { return now; }
esp_err_t wireguard_platform_init() { return ESP_OK; }
bool wireguard_is_under_load() { return false; }
void wireguard_random_bytes(void *bytes, size_t size) { for (uint8_t *b = bytes; size--;) *b++ = rand(); }
void wireguard_tai64n_now(uint8_t *out) {
	static uint32_t n;
	memset(out, 0, 12);
	U32TO8_BIG(out + 8, ++n);
}

// Not a curve, but both ends still arrive at the same secret, which is all these tests need.
int crypto_scalarmult_curve25519(unsigned char *q, const unsigned char *n, const unsigned char *p) {
	for (int i = 0; i < 32; i++) q[i] = n[i] ^ p[i];
	return 0;
}

struct end { struct udp_pcb pcb; struct netif netif; int sent[3]; uint32_t last; };  // sent: handshake, keepalive, data
static struct end board, hub;
static int pcbs;

struct udp_pcb *udp_new_ip_type(u8_t type) { return pcbs++ ? &hub.pcb : &board.pcb; }
err_t udp_bind(struct udp_pcb *pcb, const ip_addr_t *ip, u16_t port) { return ERR_OK; }
void udp_bind_netif(struct udp_pcb *pcb, const struct netif *netif) {}
void udp_recv(struct udp_pcb *pcb, udp_recv_fn fn, void *arg) { pcb->recv = fn; pcb->recv_arg = arg; }
void udp_remove(struct udp_pcb *pcb) {}
void udp_disconnect(struct udp_pcb *pcb) {}
void udp_init(void) {}
void udp_input(struct pbuf *p, struct netif *in) { pbuf_free(p); }
void udp_netif_ip_addr_changed(const ip_addr_t *o, const ip_addr_t *n) {}

static struct { struct end *to; struct pbuf *p; } wire[8];
static int queued;

err_t udp_sendto_if(struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *ip, u16_t port, struct netif *netif) {
	struct end *from = pcb == &board.pcb ? &board : &hub;
	from->sent[((uint8_t *) p->payload)[0] != 4 ? 0 : p->tot_len == KEEPALIVE_LEN ? 1 : 2]++;
	from->last = now;
	wire[queued].to = from == &board ? &hub : &board;
	wire[queued++].p = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
	return ERR_OK;
}

static void deliver(void) {
	ip_addr_t ip;
	IP_ADDR4(&ip, 192, 0, 2, 1);
	for (int i = 0; i < queued; i++) wire[i].to->pcb.recv(wire[i].to->pcb.recv_arg, &wire[i].to->pcb, wire[i].p, &ip, 51820);
	queued = 0;
}

static void run(uint32_t ms) {
	for (uint32_t end = now + ms; now < end;) {
		now += 100;
		sys_check_timeouts();
		deliver();
	}
}

static void send_data(struct end *from) {
	struct pbuf *p = pbuf_alloc(PBUF_IP, IP_HLEN + 12, PBUF_RAM);
	struct ip_hdr *ip = p->payload;
	ip4_addr_t dst;
	IP4_ADDR(&dst, 192, 0, 2, 99);
	memset(ip, 0, p->tot_len);
	IPH_VHL_SET(ip, 4, IP_HLEN / 4);
	IPH_LEN_SET(ip, lwip_htons(p->tot_len));
	IPH_TTL_SET(ip, 64);
	IPH_PROTO_SET(ip, 253);
	ip4_addr_copy(ip->dest, dst);
	IPH_CHKSUM_SET(ip, inet_chksum(ip, IP_HLEN));
	if (from->netif.output(&from->netif, p, &dst) != ERR_OK) { printf("FAIL %s: send_data\n", test); failed = 1; }
	pbuf_free(p);
	deliver();
}

static err_t base_init(struct netif *netif) { return ERR_OK; }

static void add_device(struct end *e, uint8_t seed) {
	struct wireguardif_init_data init = {0};
	uint8_t key[32];
	char b64[45];
	size_t len = sizeof(b64);
	memset(key, seed, sizeof(key));
	wireguard_base64_encode(key, sizeof(key), b64, &len);
	init.private_key = b64;
	memset(e, 0, sizeof(*e));
	netif_add_noaddr(&e->netif, &init, wireguardif_init, ip_input);
	netif_set_up(&e->netif);
}

static void add_peer(struct end *e, struct end *other, int keepalive) {
	struct wireguardif_peer peer;
	char b64[45];
	size_t len = sizeof(b64);
	u8_t index;
	wireguard_base64_encode(((struct wireguard_device *) other->netif.state)->public_key, 32, b64, &len);
	wireguardif_peer_init(&peer);
	peer.public_key = b64;
	peer.keep_alive = keepalive;
	IP_ADDR4(&peer.endpoint_ip, 192, 0, 2, 1);
	wireguardif_add_peer(&e->netif, &peer, &index);  // allowed IPs stay 0.0.0.0/0
}

// A fresh session that the board started, 1 s old and with nothing left to answer.
static void start(const char *name, int keepalive) {
	static struct netif base;
	test = name;
	if (netif_default == NULL) {
		lwip_init();
		netif_add_noaddr(&base, NULL, base_init, ip_input);
		netif_set_default(&base);
	} else {
		struct end *ends[] = {&board, &hub};
		for (int i = 0; i < 2; i++) {
			wireguardif_shutdown(&ends[i]->netif);
			wireguardif_fini(&ends[i]->netif);
			netif_remove(&ends[i]->netif);
		}
	}
	pcbs = 0;
	add_device(&board, 0x48);
	add_device(&hub, 0x50);
	add_peer(&board, &hub, keepalive);
	add_peer(&hub, &board, 0);
	wireguardif_connect(&board.netif, 0);
	run(1000);
	CHECK(board.sent[0] == 1 && hub.sent[0] == 1);
	memset(board.sent, 0, sizeof(board.sent));
	memset(hub.sent, 0, sizeof(hub.sent));
}

int main(void) {
	uint32_t t;

	start("unanswered data is acknowledged after 10 s, before the sender gives up at 15 s", 25);
	t = now;
	send_data(&hub);
	run(9900);
	CHECK(board.sent[1] == 0);
	run(1000);
	CHECK(board.sent[1] == 1 && board.last - t >= 10000 && board.last - t < 11000);
	run(13000);
	CHECK(board.sent[1] == 1);

	start("an acknowledgement is not acknowledged", 0);
	send_data(&hub);
	run(40000);
	CHECK(board.sent[1] == 1);
	CHECK(hub.sent[1] == 0);

	start("an answer replaces the acknowledgement", 0);
	send_data(&hub);
	run(5000);
	send_data(&board);
	run(8000);
	CHECK(board.sent[1] == 0 && board.sent[2] == 1);

	start("the 10 s run from the first unanswered packet", 0);
	t = now;
	send_data(&hub);
	run(6000);
	send_data(&hub);
	run(5000);
	CHECK(board.sent[1] == 1 && board.last - t < 11000);

	start("data sent before the packet came in does not count as an answer", 0);
	send_data(&board);
	run(1000);
	send_data(&hub);
	run(11000);
	CHECK(board.sent[1] == 1);

	start("a handshake response replaces the acknowledgement", 0);
	send_data(&hub);
	run(5000);
	((struct wireguard_device *) hub.netif.state)->peers[0].send_handshake = true;
	run(7000);
	CHECK(board.sent[0] == 1 && board.sent[1] == 0);

	start("a quiet tunnel without persistent keepalive stays quiet", 0);
	run(60000);
	CHECK(board.sent[1] == 0 && hub.sent[1] == 0);

	if (!failed) printf("ok\n");
	return failed;
}
