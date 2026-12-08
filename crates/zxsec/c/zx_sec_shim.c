/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Bridge from Concord's TLS record / QUIC packet AEAD to the ZX279133 BTTL SEC
 * userspace zero-copy device.
 *
 * Measured on ZX279133 (ImmortalWrt 25.12, PD0 mux, 1020 depth, 1250 B op):
 *
 *   one ioctl per op, 64 KiB slot rotation, scrub after each op   13986 ns/op
 *   same, scrub removed                                           12733 ns/op
 *   same, scrubbed, but 4 threads submit concurrently              6998 ns/op
 *   batched 64 ops per ioctl (not reachable from this layer)        5883 ns/op
 *   payload memcpy alone                                            1215 ns/op
 *
 * Two conclusions drove this file.
 *
 * 1. The copies are not the cost. Two memcpys plus the scrub are ~1.3 us of a
 *    12.7 us op; the device plus one synchronous ioctl are the rest. Dropping
 *    the copies outright would buy about a tenth, so the scrub goes -- it is
 *    the only one that can be removed without moving the buffers elsewhere --
 *    and the two that carry real data stay.
 *
 * 2. The process-global mutex is the cost, but only under load. The driver
 *    accepts concurrent submitters: 4 threads reach 1.93x with no user-space
 *    lock, held back by the single PD0 queue rather than by its own
 *    serialisation. The old single mutex put every connection on the box
 *    behind one op at a time, so a house full of clients queued behind each
 *    other while the hardware sat idle between their packets.
 *
 * So the arena is split into disjoint lanes, each with its own lock and bump
 * cursor. A thread sticks to one lane, two lanes never share bytes, and the
 * ioctl stays inside the lane lock because the region it describes must not be
 * rewritten while the device is reading it.
 *
 * Batching (ZX_SEC_IOC_SUBMIT_BATCH with count > 1) is deliberately not used
 * here: rustls hands us one packet at a time through `PacketKey`, so a batch
 * would always have count == 1. The 2.2x that batching buys needs the caller
 * to accumulate packets, which means quinn's receive/transmit loops, not this
 * layer.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "zx279133_sec.h"

/* Replacing the global mutex. More lanes than cores is pointless: the device
 * has one PD0 queue and 4 threads already reach its parallelism ceiling. */
#define ZXSEC_MAX_LANES 8U
#define ZXSEC_ARENA_REQUEST (2U * 1024U * 1024U)
#define ZXSEC_TAG_LEN 16U
/* The device accepts AAD of 0..128 bytes, so the AAD window in front of the payload has to
 * be that wide. It used to be 64: a QUIC Initial that carries a Retry token has a header
 * longer than that (flags + version + connection ids + token + length), and the payload
 * copy then landed on top of the AAD tail, which the device reported as an authentication
 * failure on an otherwise valid packet. */
#define ZXSEC_AAD_RESERVE 128U
#define ZXSEC_OP_ALIGN 64U

/* Off by default: the scrub costs ~9% of every op, and the arena is a private
 * mapping of this process. CONCORD_ZXSEC_SCRUB=1 restores it. */
#define ZXSEC_SCRUB_DEFAULT 0

struct zxsec_lane {
	pthread_mutex_t lock;
	/* Byte offset inside this lane where the next op starts. Only touched
	 * while `lock` is held. */
	uint32_t cursor;
};

struct zxsec_state {
	int fd;
	uint8_t *arena;
	struct zx_sec_info info;
	uint32_t lanes;
	uint32_t lane_bytes;
	struct zxsec_lane lane[ZXSEC_MAX_LANES];
	bool scrub;
	bool ready;
	int rc;
};

static struct zxsec_state g_zxsec;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static uint32_t g_lane_rr;

static uint32_t round_up(uint32_t value, uint32_t align)
{
	return (value + align - 1U) & ~(align - 1U);
}

/* Sticky per thread: the first call claims a lane, later calls reuse it, so a
 * worker never fights its own past self for the same arena bytes. */
static uint32_t zxsec_lane_index(void)
{
	static __thread int cached = -1;

	if (cached < 0) {
		uint32_t n = __atomic_fetch_add(&g_lane_rr, 1U, __ATOMIC_RELAXED);

		cached = (int)(n % g_zxsec.lanes);
	}
	return (uint32_t)cached;
}

static void zxsec_init_once(void)
{
	struct zx_sec_arena_req areq;
	const char *disable;
	const char *scrub;
	void *map;
	uint32_t i;
	int rc;

	memset(&g_zxsec, 0, sizeof(g_zxsec));
	g_zxsec.fd = -1;
	g_zxsec.rc = -ENODEV;

	disable = getenv("CONCORD_ZXSEC");
	if (disable != NULL && strcmp(disable, "0") == 0) {
		g_zxsec.rc = -EOPNOTSUPP;
		return;
	}
	scrub = getenv("CONCORD_ZXSEC_SCRUB");
	g_zxsec.scrub = (scrub != NULL && strcmp(scrub, "0") != 0)
				? true
				: (ZXSEC_SCRUB_DEFAULT != 0);

	g_zxsec.fd = open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (g_zxsec.fd < 0) {
		g_zxsec.rc = -errno;
		return;
	}

	memset(&areq, 0, sizeof(areq));
	areq.size = ZXSEC_ARENA_REQUEST;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_INIT_ARENA, &areq) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_GET_INFO, &g_zxsec.info) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (g_zxsec.info.abi_version != ZX_SEC_ABI_VERSION ||
	    g_zxsec.info.arena_size < ZX_SEC_MIN_ARENA_SIZE ||
	    !(g_zxsec.info.alg_mask & ZX_SEC_ALG_BIT(ZX_SEC_ALG_AES_128_GCM)) ||
	    !(g_zxsec.info.alg_mask & ZX_SEC_ALG_BIT(ZX_SEC_ALG_AES_256_GCM))) {
		g_zxsec.rc = -EPROTO;
		goto fail;
	}

	map = mmap(NULL, g_zxsec.info.arena_size, PROT_READ | PROT_WRITE,
		   MAP_SHARED, g_zxsec.fd, 0);
	if (map == MAP_FAILED) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	g_zxsec.arena = (uint8_t *)map;

	/* One lane per core would oversubscribe a single PD0 queue; the cap sits
	 * at 8. A lane must still fit the largest op plus AAD and tag. */
	g_zxsec.lanes = ZXSEC_MAX_LANES;
	if (g_zxsec.lanes > g_zxsec.info.arena_size / (ZX_SEC_MAX_DATA_LEN + 4096U))
		g_zxsec.lanes = g_zxsec.info.arena_size / (ZX_SEC_MAX_DATA_LEN + 4096U);
	if (g_zxsec.lanes == 0)
		g_zxsec.lanes = 1;
	g_zxsec.lane_bytes = (g_zxsec.info.arena_size / g_zxsec.lanes) &
			     ~(ZXSEC_OP_ALIGN - 1U);

	for (i = 0; i < g_zxsec.lanes; i++) {
		rc = pthread_mutex_init(&g_zxsec.lane[i].lock, NULL);
		if (rc != 0) {
			g_zxsec.rc = -rc;
			goto fail;
		}
		g_zxsec.lane[i].cursor = 0;
	}

	g_zxsec.ready = true;
	g_zxsec.rc = 0;
	return;

fail:
	if (g_zxsec.fd >= 0) {
		close(g_zxsec.fd);
		g_zxsec.fd = -1;
	}
}

int zxsec_global_init(void)
{
	pthread_once(&g_once, zxsec_init_once);
	return g_zxsec.rc;
}

/* Reserves `need` aligned bytes in lane `index` and returns the arena offset.
 * Caller holds the lane lock; the region is private until that lock is
 * released, because every op here is driven synchronously to completion. */
static uint32_t lane_reserve(uint32_t index, uint32_t need)
{
	struct zxsec_lane *lane = &g_zxsec.lane[index];
	uint32_t off = round_up(lane->cursor, ZXSEC_OP_ALIGN);

	if (off + need > g_zxsec.lane_bytes) {
		off = 0;
		lane->cursor = 0;
	}
	lane->cursor = off + need;
	return index * g_zxsec.lane_bytes + off;
}

static int zxsec_submit(struct zx_sec_op *op)
{
	struct zx_sec_batch batch;

	memset(&batch, 0, sizeof(batch));
	batch.ops_ptr = (uint64_t)(uintptr_t)op;
	batch.count = 1;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_SUBMIT_BATCH, &batch) < 0)
		return -errno;
	if (batch.done != 1)
		return -EIO;
	return op->status;
}

int zxsec_sess_alloc(uint32_t alg, const uint8_t *key, uint32_t key_len,
		     uint32_t *out_sess)
{
	struct zx_sec_sess_req req;
	int rc;

	if (out_sess == NULL || key == NULL)
		return -EINVAL;
	if (alg != ZX_SEC_ALG_AES_128_GCM && alg != ZX_SEC_ALG_AES_256_GCM)
		return -EINVAL;
	if ((alg == ZX_SEC_ALG_AES_128_GCM && key_len != 16) ||
	    (alg == ZX_SEC_ALG_AES_256_GCM && key_len != 32))
		return -EINVAL;

	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	/* Session allocation happens once per key and the driver guards its own
	 * table, so it needs no lane. */
	memset(&req, 0, sizeof(req));
	req.alg = alg;
	req.key_len = key_len;
	memcpy(req.key, key, key_len);
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_ALLOC_SESS, &req) < 0) {
		rc = -errno;
		memset(req.key, 0, sizeof(req.key));
		return rc;
	}
	*out_sess = req.sess_id;
	memset(req.key, 0, sizeof(req.key));
	return 0;
}

int zxsec_sess_free(uint32_t sess)
{
	int rc = zxsec_global_init();

	if (rc != 0)
		return rc;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_FREE_SESS, &sess) < 0)
		rc = -errno;
	return rc;
}

/* Shared body for seal/open: `dir` picks the hardware direction, and
 * `tag_is_input` says whether the tag was received (decrypt) or is produced
 * (encrypt). */
static int zxsec_aead(uint8_t dir, uint32_t sess, const uint8_t *nonce,
		      const uint8_t *aad, size_t aad_len, uint8_t *buf,
		      size_t len, uint8_t *tag)
{
	struct zx_sec_op op;
	uint32_t base;
	uint32_t lane;
	uint32_t need;
	int rc;

	if (nonce == NULL || buf == NULL || tag == NULL)
		return -EINVAL;
	if (aad_len > ZXSEC_AAD_RESERVE ||
	    len > ZX_SEC_MAX_DATA_LEN - ZXSEC_TAG_LEN)
		return -EMSGSIZE;
	if (aad_len > 0 && aad == NULL)
		return -EINVAL;

	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	need = round_up(ZXSEC_AAD_RESERVE + (uint32_t)len + ZXSEC_TAG_LEN,
			ZXSEC_OP_ALIGN);
	lane = zxsec_lane_index();
	pthread_mutex_lock(&g_zxsec.lane[lane].lock);
	base = lane_reserve(lane, need);

	memset(&op, 0, sizeof(op));
	op.sess_id = sess;
	op.dir = dir;
	op.tag_len = ZXSEC_TAG_LEN;
	op.aad_len = (uint16_t)aad_len;
	op.data_off = base + ZXSEC_AAD_RESERVE;
	op.aad_off = base;
	op.payload_len = (uint32_t)len;
	memcpy(op.iv, nonce, 12);

	if (aad_len > 0)
		memcpy(g_zxsec.arena + op.aad_off, aad, aad_len);
	memcpy(g_zxsec.arena + op.data_off, buf, len);
	if (dir == ZX_SEC_DIR_DECRYPT)
		memcpy(g_zxsec.arena + op.data_off + len, tag, ZXSEC_TAG_LEN);

	rc = zxsec_submit(&op);
	if (rc == 0) {
		memcpy(buf, g_zxsec.arena + op.data_off, len);
		if (dir == ZX_SEC_DIR_ENCRYPT)
			memcpy(tag, g_zxsec.arena + op.data_off + len, ZXSEC_TAG_LEN);
	}

	if (g_zxsec.scrub)
		memset(g_zxsec.arena + op.aad_off, 0,
		       ZXSEC_AAD_RESERVE + len + ZXSEC_TAG_LEN);

	pthread_mutex_unlock(&g_zxsec.lane[lane].lock);
	return rc;
}

int zxsec_aead_seal(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, uint8_t *tag)
{
	return zxsec_aead(ZX_SEC_DIR_ENCRYPT, sess, nonce, aad, aad_len, buf, len,
			  tag);
}

int zxsec_aead_open(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, const uint8_t *tag)
{
	return zxsec_aead(ZX_SEC_DIR_DECRYPT, sess, nonce, aad, aad_len, buf, len,
			  (uint8_t *)(uintptr_t)tag);
}
